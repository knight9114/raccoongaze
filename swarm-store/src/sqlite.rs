use std::{collections::{BTreeSet, HashMap}, sync::Arc};

use sqlx::{AssertSqlSafe, Row, Sqlite, SqlitePool, Transaction};
use tokio::sync::{Mutex, MutexGuard};
use uuid::Uuid;

use swarm_core::{
    config::{
        effective::{EffectivePlannerConfig, EffectiveWorkerConfig},
        host::HostProfile,
        policy::AdminPolicy,
        primitives::{AgentRole, HostProfileHash, PolicyVersion, ToolCategory},
        resolver::{
            resolve_planner_config, resolve_scalar, resolve_worker_config, validate_admin_policy,
        },
        turns::{ProblemSpec, TaskSpec},
    }, hash::hash_host_profile, protocol::{
        AuditDecision, MessageId, NodeId, PlannerDecision, PlannerOutput, ProblemId, SseEvent,
        TaskId, TokenUsage,
    }, state::{
        Effect, PlannerInboxItem, PlannerStatus, PlannerTurnOutcome, ProblemAggregate, ProblemEvent, ProblemStatus, ProposedTask, TaskDenialReason, TaskFailureReason, TaskState, TransitionError,
    },
};

use crate::{
    AuditEventRecord, CollaboratorRecord, NodeSummary, PlannerTurnContext, PolicyVersionSummary, ProblemAccessInfo, ProblemDetailView, ProblemMessageRecord, ProblemSummary, TaskExecutionContext, TaskView, UsageBreakdownRow, UsageQuery, UsageReport, errors::StoreError, store::{
        AuditEventResult, AuditPhase, ClaimedPlannerTurn, NewAuditEvent, OutboxEnvelope,
        PendingNodeWork, PlannerTurnResult, SwarmStore, WorkerClaimOutcome, WorkerCompletion,
    },
};

#[derive(Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
    write_gate: Arc<Mutex<()>>,
}

impl SqliteStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            pool,
            write_gate: Arc::new(Mutex::new(())),
        }
    }

    async fn begin_write(
        &self,
    ) -> Result<(MutexGuard<'_, ()>, Transaction<'static, Sqlite>), StoreError> {
        let guard = self.write_gate.lock().await;
        let tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        Ok((guard, tx))
    }
}

impl SwarmStore for SqliteStore {
    async fn publish_policy(
        &self,
        mut policy: AdminPolicy,
        created_by: &str,
        expected_version: Option<u64>,
    ) -> Result<(AdminPolicy, OutboxEnvelope), StoreError> {
        let (_write_guard, mut tx) = self.begin_write().await?;
        let created_by = created_by.trim().to_ascii_lowercase();

        let current_ver: i64 =
            sqlx::query_scalar("SELECT COALESCE(MAX(version), 0) FROM admin_policies")
                .fetch_one(&mut *tx)
                .await?;

        if let Some(expected) = expected_version
            && current_ver as u64 != expected
        {
            return Err(StoreError::PolicyVersionConflict {
                expected_version: expected,
                current_version: current_ver as u64,
            });
        }

        let next_ver = current_ver + 1;
        policy.version = PolicyVersion(next_ver as u64);
        validate_admin_policy(&policy)?;
        let policy_json = serde_json::to_string(&policy)?;

        sqlx::query(
            "INSERT INTO admin_policies (version, policy_json, created_by) VALUES (?, ?, ?)",
        )
        .bind(next_ver)
        .bind(&policy_json)
        .bind(created_by)
        .execute(&mut *tx)
        .await?;

        let outbox = insert_outbox(
            &mut tx,
            None,
            None,
            SseEvent::PolicyUpdated {
                version: policy.version,
            },
        )
        .await?;

        tx.commit().await?;
        Ok((policy, outbox))
    }

    async fn latest_policy(&self) -> Result<AdminPolicy, StoreError> {
        let mut conn = self.pool.acquire().await?;
        load_latest_policy(&mut conn).await
    }

    async fn list_policy_versions(
        &self,
        limit: i64,
    ) -> Result<Vec<PolicyVersionSummary>, StoreError> {
        let clamped = limit.clamp(1, 200);
        let rows = sqlx::query(
            "SELECT version, created_by, created_at
             FROM admin_policies
             ORDER BY version DESC
             LIMIT ?1",
        )
        .bind(clamped)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(PolicyVersionSummary {
                version: PolicyVersion(row.try_get::<i64, _>("version")? as u64),
                created_by: row.try_get("created_by")?,
                created_at: row.try_get("created_at")?,
            });
        }
        Ok(out)
    }

    async fn get_policy_version(&self, version: PolicyVersion) -> Result<AdminPolicy, StoreError> {
        let json: Option<String> =
            sqlx::query_scalar("SELECT policy_json FROM admin_policies WHERE version = ?1")
                .bind(version.0 as i64)
                .fetch_optional(&self.pool)
                .await?;

        let json =
            json.ok_or_else(|| StoreError::NotFound(format!("admin_policy v{}", version.0)))?;
        Ok(serde_json::from_str(&json)?)
    }

    async fn rollback_policy(
        &self,
        target_version: PolicyVersion,
        created_by: &str,
        expected_version: Option<u64>,
    ) -> Result<(AdminPolicy, OutboxEnvelope), StoreError> {
        let (_write_guard, mut tx) = self.begin_write().await?;
        let created_by = created_by.trim().to_ascii_lowercase();

        let current_ver: i64 =
            sqlx::query_scalar("SELECT COALESCE(MAX(version), 0) FROM admin_policies")
                .fetch_one(&mut *tx)
                .await?;

        if let Some(expected) = expected_version
            && current_ver as u64 != expected
        {
            return Err(StoreError::PolicyVersionConflict {
                expected_version: expected,
                current_version: current_ver as u64,
            });
        }

        let target_json: Option<String> =
            sqlx::query_scalar("SELECT policy_json FROM admin_policies WHERE version = ?1")
                .bind(target_version.0 as i64)
                .fetch_optional(&mut *tx)
                .await?;
        let target_json = target_json
            .ok_or_else(|| StoreError::NotFound(format!("admin_policy v{}", target_version.0)))?;

        let mut restored: AdminPolicy = serde_json::from_str(&target_json)?;
        let next_ver = current_ver + 1;
        restored.version = PolicyVersion(next_ver as u64);
        validate_admin_policy(&restored)?;
        let policy_json = serde_json::to_string(&restored)?;

        sqlx::query(
            "INSERT INTO admin_policies (version, policy_json, created_by) VALUES (?, ?, ?)",
        )
        .bind(next_ver)
        .bind(&policy_json)
        .bind(created_by)
        .execute(&mut *tx)
        .await?;

        let outbox = insert_outbox(
            &mut tx,
            None,
            None,
            SseEvent::PolicyUpdated {
                version: restored.version,
            },
        )
        .await?;

        tx.commit().await?;
        Ok((restored, outbox))
    }

    async fn register_node(
        &self,
        node_id: &NodeId,
        owner_email: &str,
        profile: &HostProfile,
    ) -> Result<HostProfileHash, StoreError> {
        let owner_norm = owner_email.trim().to_ascii_lowercase();
        let profile_hash = hash_host_profile(profile)?;
        let profile_json = serde_json::to_string(profile)?;

        let (_write_guard, mut tx) = self.begin_write().await?;

        if let Some(existing_owner) =
            sqlx::query_scalar::<_, String>("SELECT owner_email FROM nodes WHERE node_id = ?1")
                .bind(&node_id.0)
                .fetch_optional(&mut *tx)
                .await?
        {
            let existing_norm = existing_owner.trim().to_ascii_lowercase();
            if !existing_norm.is_empty() && existing_norm != owner_norm {
                return Err(StoreError::NodeOwnershipConflict {
                    node_id: node_id.0.clone(),
                });
            }
        }

        sqlx::query(
            "INSERT OR IGNORE INTO host_profiles (profile_hash, node_id, profile_json)
             VALUES (?, ?, ?)",
        )
        .bind(&profile_hash.0)
        .bind(&node_id.0)
        .bind(&profile_json)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO nodes (node_id, username, hostname, owner_email, current_profile_hash)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(node_id) DO UPDATE SET
                username = excluded.username,
                hostname = excluded.hostname,
                owner_email = CASE
                    WHEN nodes.owner_email = '' THEN excluded.owner_email
                    ELSE nodes.owner_email
                END,
                current_profile_hash = excluded.current_profile_hash,
                last_seen_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
        )
        .bind(&node_id.0)
        .bind(&profile.username)
        .bind(&profile.hostname)
        .bind(&owner_norm)
        .bind(&profile_hash.0)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(profile_hash)
    }

    async fn apply_problem_event(
        &self,
        problem_id: &ProblemId,
        expected_revision: Option<u64>,
        event: ProblemEvent,
    ) -> Result<(ProblemAggregate, Vec<OutboxEnvelope>), StoreError> {
        let (_write_guard, mut tx) = self.begin_write().await?;

        let mut agg = load_problem_aggregate(&mut tx, problem_id).await?;
        let loaded_rev = agg.revision;

        if let Some(expected) = expected_revision
            && loaded_rev != expected
        {
            return Err(StoreError::OptimisticLockConflict {
                problem_id: problem_id.clone(),
                expected_revision: expected,
            });
        }

        let effects = agg.apply(event)?;
        if agg.revision == loaded_rev {
            return Ok((agg, Vec::new()));
        }
        save_problem_aggregate(&mut tx, &agg, loaded_rev).await?;
        let outbox = persist_effects_to_outbox(&mut tx, &agg, &effects).await?;

        tx.commit().await?;
        Ok((agg, outbox))
    }

    async fn claim_worker_task(
        &self,
        problem_id: &ProblemId,
        task_id: &TaskId,
    ) -> Result<WorkerClaimOutcome, StoreError> {
        let (_write_guard, mut tx) = self.begin_write().await?;

        let policy = load_latest_policy(&mut tx).await?;
        let (mut agg, problem_spec) = load_problem_with_spec(&mut tx, problem_id).await?;
        let loaded_rev = agg.revision;
        let task_record = agg
            .tasks
            .get(task_id)
            .ok_or_else(|| TransitionError::UnknownTaskId(task_id.clone()))?;
        if !matches!(task_record.state, TaskState::Dispatched) {
            return Err(StoreError::Transition(
                TransitionError::InvalidTaskTransition {
                    task_id: task_id.clone(),
                    state: task_record.state.clone(),
                },
            ));
        }

        let (host_profile, host_hash) =
            load_current_node_profile(&mut tx, &agg.target_node_id).await?;
        let task_spec = load_task_spec(&mut tx, problem_id, task_id).await?;

        match resolve_worker_config(
            &policy,
            &host_profile,
            host_hash.clone(),
            &problem_spec,
            &task_spec,
        ) {
            Ok(effective_config) => {
                let effects = agg.apply(ProblemEvent::WorkerStarted {
                    task_id: task_id.clone(),
                })?;

                let config_json = serde_json::to_string(&effective_config)?;
                sqlx::query(
                    "INSERT INTO task_runs
                     (task_id, problem_id, policy_version, host_profile_hash, effective_config_json)
                     VALUES (?, ?, ?, ?, ?)",
                )
                .bind(&task_id.0)
                .bind(&problem_id.0)
                .bind(policy.version.0 as i64)
                .bind(&host_hash.0)
                .bind(&config_json)
                .execute(&mut *tx)
                .await?;

                save_problem_aggregate(&mut tx, &agg, loaded_rev).await?;
                let outbox = persist_effects_to_outbox(&mut tx, &agg, &effects).await?;

                tx.commit().await?;
                Ok(WorkerClaimOutcome::Claimed {
                    effective_config: Box::new(effective_config),
                    outbox,
                })
            }
            Err(config_err) => {
                let effects = agg.apply(ProblemEvent::TaskProposalDenied {
                    task_id: task_id.clone(),
                    reason: TaskDenialReason::PolicyConfigRejected {
                        error: config_err.to_string(),
                    },
                })?;

                save_problem_aggregate(&mut tx, &agg, loaded_rev).await?;
                let outbox = persist_effects_to_outbox(&mut tx, &agg, &effects).await?;

                tx.commit().await?;
                Ok(WorkerClaimOutcome::RejectedByPolicy {
                    error: config_err.to_string(),
                    outbox,
                })
            }
        }
    }

    async fn outbox_since_for_node(
        &self,
        node_id: &NodeId,
        last_seq: i64,
        limit: i64,
        include_problem_updates: bool,
    ) -> Result<Vec<OutboxEnvelope>, StoreError> {
        let clamped = limit.clamp(1, 1000);
        let rows = sqlx::query(
            "SELECT seq, target_node_id, payload_json
             FROM outbox_events
             WHERE seq > ?1
               AND (target_node_id IS NULL OR target_node_id = ?2)
               AND (?3 = 1 OR event_kind != 'problem_updated')
             ORDER BY seq ASC
             LIMIT ?4",
        )
        .bind(last_seq)
        .bind(&node_id.0)
        .bind(include_problem_updates)
        .bind(clamped)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let seq: i64 = row.try_get("seq")?;
            let target_node_id = row
                .try_get::<Option<String>, _>("target_node_id")?
                .map(NodeId);
            let json: String = row.try_get("payload_json")?;
            out.push(OutboxEnvelope {
                seq,
                target_node_id,
                event: serde_json::from_str(&json)?,
            });
        }
        Ok(out)
    }

    async fn create_problem(
        &self,
        target_node_id: &NodeId,
        created_by: &str,
        spec: ProblemSpec,
    ) -> Result<(ProblemAggregate, Vec<OutboxEnvelope>), StoreError> {
        let (_write_guard, mut tx) = self.begin_write().await?;
        let created_by = created_by.trim().to_ascii_lowercase();

        let policy = load_latest_policy(&mut tx).await?;
        let (host_profile, host_hash) = load_current_node_profile(&mut tx, target_node_id).await?;

        // Validate ProblemSpec against latest policy + current host before inserting anything.
        let effective = resolve_planner_config(&policy, &host_profile, host_hash, &spec)?;

        let problem_id = ProblemId(Uuid::now_v7().to_string());
        let (agg, effects) = ProblemAggregate::new(
            problem_id.clone(),
            target_node_id.clone(),
            effective.max_turns(),
            effective.max_parallel_workers(),
        );

        let spec_json = serde_json::to_string(&spec)?;
        let agg_json = serde_json::to_string(&agg)?;

        sqlx::query(
            "INSERT INTO problems
             (id, target_node_id, created_by, revision, status, planner_status, spec_json, aggregate_json)
             VALUES (?, ?, ?, ?, 'active', 'wake_pending', ?, ?)",
        )
        .bind(&problem_id.0)
        .bind(&target_node_id.0)
        .bind(created_by)
        .bind(agg.revision as i64)
        .bind(&spec_json)
        .bind(&agg_json)
        .execute(&mut *tx)
        .await?;

        let outbox = persist_effects_to_outbox(&mut tx, &agg, &effects).await?;
        tx.commit().await?;

        Ok((agg, outbox))
    }

    async fn claim_planner_turn(
        &self,
        problem_id: &ProblemId,
    ) -> Result<ClaimedPlannerTurn, StoreError> {
        let (_write_guard, mut tx) = self.begin_write().await?;

        let (mut agg, problem_spec) = load_problem_with_spec(&mut tx, problem_id).await?;
        let loaded_rev = agg.revision;

        // Check state preconditions before resolving policy so stale/duplicate wakes
        // always return 409 Conflict rather than a misleading 422 ConfigError.
        if !matches!(agg.status, ProblemStatus::Active) {
            return Err(StoreError::Transition(TransitionError::ProblemNotActive));
        }
        if !matches!(agg.planner, PlannerStatus::WakePending) {
            return Err(StoreError::Transition(
                TransitionError::PlannerNotWakePending(agg.planner.clone()),
            ));
        }

        let policy = load_latest_policy(&mut tx).await?;
        let (host_profile, host_hash) =
            load_current_node_profile(&mut tx, &agg.target_node_id).await?;

        // Re-resolve fresh on every turn so mid-flight policy/host edits apply immediately.
        let effective =
            resolve_planner_config(&policy, &host_profile, host_hash.clone(), &problem_spec)?;

        let effects = agg.apply(ProblemEvent::PlannerClaimedTurn {
            effective_max_parallel_workers: effective.max_parallel_workers(),
        })?;

        let (turn_number, inbox_batch) = effects
            .iter()
            .find_map(|eff| match eff {
                Effect::DeliverPlannerBatch { turn, items, .. } => Some((*turn, items.clone())),
                _ => None,
            })
            .ok_or_else(|| {
                StoreError::NotFound(format!(
                    "PlannerClaimedTurn produced no DeliverPlannerBatch for '{}'",
                    problem_id.0
                ))
            })?;

        let config_json = serde_json::to_string(&effective)?;
        let batch_json = serde_json::to_string(&inbox_batch)?;

        sqlx::query(
            "INSERT INTO planner_turns
             (problem_id, turn_number, policy_version, host_profile_hash, effective_config_json, inbox_batch_json)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&problem_id.0)
        .bind(turn_number as i64)
        .bind(policy.version.0 as i64)
        .bind(&host_hash.0)
        .bind(&config_json)
        .bind(&batch_json)
        .execute(&mut *tx)
        .await?;

        save_problem_aggregate(&mut tx, &agg, loaded_rev).await?;
        let outbox = persist_effects_to_outbox(&mut tx, &agg, &effects).await?;
        tx.commit().await?;

        Ok(ClaimedPlannerTurn {
            problem_id: problem_id.clone(),
            turn_number,
            effective_config: Box::new(effective),
            inbox_batch,
            outbox,
        })
    }

    async fn complete_planner_turn(
        &self,
        problem_id: &ProblemId,
        turn_number: u64,
        output: PlannerOutput,
        usage: Option<TokenUsage>,
    ) -> Result<PlannerTurnResult, StoreError> {
        let (_write_guard, mut tx) = self.begin_write().await?;

        let mut agg = load_problem_aggregate(&mut tx, problem_id).await?;
        let loaded_rev = agg.revision;

        match agg.planner {
            PlannerStatus::Running { turn, .. } if turn == turn_number => {}
            PlannerStatus::Running { turn, .. } => {
                return Err(StoreError::TurnMismatch {
                    problem_id: problem_id.clone(),
                    expected_turn: turn,
                    actual_turn: turn_number,
                });
            }
            _ => {
                return Err(StoreError::Transition(
                    swarm_core::state::TransitionError::PlannerNotRunning,
                ));
            }
        }

        // Pull `audit_proposed_tasks` and model from this turn's frozen EffectivePlannerConfig.
        let frozen_config_json: String = sqlx::query_scalar(
            "SELECT effective_config_json
             FROM planner_turns
             WHERE problem_id = ? AND turn_number = ?",
        )
        .bind(&problem_id.0)
        .bind(turn_number as i64)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| {
            StoreError::NotFound(format!("planner_turn ({}, {})", problem_id.0, turn_number))
        })?;
        let frozen_config: EffectivePlannerConfig = serde_json::from_str(&frozen_config_json)?;

        let max_tasks_per_turn = (frozen_config.max_parallel_workers().saturating_mul(2)).max(8);
        if let PlannerDecision::Continue { ref new_tasks } = output.decision
            && (new_tasks.len() as u64) > max_tasks_per_turn
        {
            return Err(StoreError::InvalidPlannerOutput(format!(
                "planner proposed {} tasks in one turn, exceeding limit of {max_tasks_per_turn}",
                new_tasks.len()
            )));
        }

        let output_json = serde_json::to_string(&output)?;
        sqlx::query(
            "UPDATE planner_turns
             SET output_json = ?,
                 finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE problem_id = ? AND turn_number = ?",
        )
        .bind(&output_json)
        .bind(&problem_id.0)
        .bind(turn_number as i64)
        .execute(&mut *tx)
        .await?;

        if let Some(u) = usage {
            let user_email = load_problem_creator(&mut tx, problem_id).await?;
            insert_token_usage(
                &mut tx,
                problem_id,
                None,
                Some(turn_number as i64),
                None,
                &user_email,
                AgentRole::Planner,
                &frozen_config.model().0,
                u,
            )
            .await?;
        }

        // Persist non-blocking status messages.
        let mut non_blocking_messages = Vec::with_capacity(output.status_messages.len());
        for body in &output.status_messages {
            let msg_id = insert_message(&mut tx, problem_id, "planner", None, false, body).await?;
            non_blocking_messages.push(msg_id);
        }

        let mut created_task_ids = Vec::new();
        let outcome = match output.decision {
            PlannerDecision::Continue { new_tasks } => {
                let mut proposed = Vec::with_capacity(new_tasks.len());
                for task_spec in new_tasks {
                    let task_id = TaskId(Uuid::now_v7().to_string());
                    let task_spec_json = serde_json::to_string(&task_spec)?;

                    sqlx::query(
                        "INSERT INTO tasks (id, problem_id, created_on_turn, spec_json)
                         VALUES (?, ?, ?, ?)",
                    )
                    .bind(&task_id.0)
                    .bind(&problem_id.0)
                    .bind(turn_number as i64)
                    .bind(&task_spec_json)
                    .execute(&mut *tx)
                    .await?;

                    created_task_ids.push(task_id.clone());
                    proposed.push(ProposedTask {
                        id: task_id,
                        role: task_spec.role,
                        model: task_spec.model,
                        requested_fs_access: task_spec.requested_fs_access_mode,
                    });
                }
                PlannerTurnOutcome::Continue {
                    new_tasks: proposed,
                }
            }
            PlannerDecision::Suspend { message } => {
                let msg_id =
                    insert_message(&mut tx, problem_id, "planner", None, true, &message).await?;
                PlannerTurnOutcome::Suspend { message_id: msg_id }
            }
            PlannerDecision::Finish { summary } => {
                let msg_id =
                    insert_message(&mut tx, problem_id, "planner", None, false, &summary).await?;
                PlannerTurnOutcome::Finish { message_id: msg_id }
            }
        };

        let effects = agg.apply(ProblemEvent::PlannerTurnFinished {
            turn: turn_number,
            non_blocking_messages,
            cancel_tasks: output.cancel_tasks,
            outcome,
            audit_proposed_tasks: frozen_config.audit_proposed_tasks(),
        })?;

        save_problem_aggregate(&mut tx, &agg, loaded_rev).await?;
        let outbox = persist_effects_to_outbox(&mut tx, &agg, &effects).await?;
        tx.commit().await?;

        Ok(PlannerTurnResult {
            aggregate: agg,
            created_task_ids,
            outbox,
        })
    }

    async fn complete_worker_task(
        &self,
        problem_id: &ProblemId,
        task_id: &TaskId,
        completion: WorkerCompletion,
    ) -> Result<(ProblemAggregate, Vec<OutboxEnvelope>), StoreError> {
        let (_write_guard, mut tx) = self.begin_write().await?;

        let mut agg = load_problem_aggregate(&mut tx, problem_id).await?;
        let loaded_rev = agg.revision;

        let event = match &completion {
            WorkerCompletion::Completed { .. } => ProblemEvent::WorkerCompleted {
                task_id: task_id.clone(),
            },
            WorkerCompletion::Failed { reason, .. } => ProblemEvent::WorkerFailed {
                task_id: task_id.clone(),
                reason: reason.clone(),
            },
            WorkerCompletion::Cancelled { .. } => ProblemEvent::WorkerCancelled {
                task_id: task_id.clone(),
            },
        };

        let effects = agg.apply(event)?;
        if agg.revision == loaded_rev {
            // Benign idempotent/late event: do not overwrite task_runs or emit outbox noise.
            return Ok((agg, Vec::new()));
        }

        let usage = match completion {
            WorkerCompletion::Completed { output_text, usage } => {
                sqlx::query(
                    "UPDATE task_runs
                     SET output_text = ?,
                         audit_failed = 0,
                         finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                     WHERE task_id = ? AND problem_id = ?",
                )
                .bind(&output_text)
                .bind(&task_id.0)
                .bind(&problem_id.0)
                .execute(&mut *tx)
                .await?;
                usage
            }
            WorkerCompletion::Failed {
                reason,
                output_text,
                audit_trace,
                usage,
            } => {
                let audit_failed: i64 = if matches!(
                    reason,
                    TaskFailureReason::RuntimeAuditKilled { .. }
                        | TaskFailureReason::AuditorErrorFailClosed { .. }
                ) {
                    1
                } else {
                    0
                };
                let trace_json = audit_trace
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()?;

                sqlx::query(
                    "UPDATE task_runs
                     SET output_text = ?,
                         audit_failed = ?,
                         audit_trace_json = ?,
                         finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                     WHERE task_id = ? AND problem_id = ?",
                )
                .bind(output_text.as_deref())
                .bind(audit_failed)
                .bind(trace_json.as_deref())
                .bind(&task_id.0)
                .bind(&problem_id.0)
                .execute(&mut *tx)
                .await?;
                usage
            }
            WorkerCompletion::Cancelled { output_text, usage } => {
                sqlx::query(
                    "UPDATE task_runs
                     SET output_text = COALESCE(?, output_text),
                         finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                     WHERE task_id = ? AND problem_id = ?",
                )
                .bind(output_text.as_deref())
                .bind(&task_id.0)
                .bind(&problem_id.0)
                .execute(&mut *tx)
                .await?;
                usage
            }
        };

        if let Some(u) = usage {
            let user_email = load_problem_creator(&mut tx, problem_id).await?;
            let model_name = load_worker_model_name(&mut tx, problem_id, task_id).await?;
            insert_token_usage(
                &mut tx,
                problem_id,
                Some(task_id),
                None,
                None,
                &user_email,
                AgentRole::Worker,
                &model_name,
                u,
            )
            .await?;
        }

        save_problem_aggregate(&mut tx, &agg, loaded_rev).await?;
        let outbox = persist_effects_to_outbox(&mut tx, &agg, &effects).await?;
        tx.commit().await?;

        Ok((agg, outbox))
    }

    async fn submit_user_message(
        &self,
        problem_id: &ProblemId,
        sender_email: Option<String>,
        body: String,
        expected_revision: Option<u64>,
    ) -> Result<(MessageId, ProblemAggregate, Vec<OutboxEnvelope>), StoreError> {
        let (_write_guard, mut tx) = self.begin_write().await?;

        let policy = load_latest_policy(&mut tx).await?;
        let (mut agg, problem_spec) = load_problem_with_spec(&mut tx, problem_id).await?;
        let loaded_rev = agg.revision;

        if let Some(expected) = expected_revision
            && loaded_rev != expected
        {
            return Err(StoreError::OptimisticLockConflict {
                problem_id: problem_id.clone(),
                expected_revision: expected,
            });
        }

        // Compute refill tranche under latest AdminPolicy; if admin lowered max_planner_turns
        // below the problem's original request, fall back to the latest policy default.
        let turn_refill_amount = resolve_scalar(
            "problems.max_planner_turns",
            policy.version,
            &policy.problems.max_planner_turns,
            problem_spec.max_planner_turns,
        )
        .or_else(|_| {
            resolve_scalar(
                "problems.max_planner_turns",
                policy.version,
                &policy.problems.max_planner_turns,
                None,
            )
        })?;

        let normalized_sender = sender_email
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let message_id = insert_message(
            &mut tx,
            problem_id,
            "user",
            normalized_sender.as_deref(),
            false,
            &body,
        )
        .await?;
        let effects = agg.apply(ProblemEvent::UserMessageReceived {
            message_id: message_id.clone(),
            turn_refill_amount,
        })?;

        save_problem_aggregate(&mut tx, &agg, loaded_rev).await?;
        let outbox = persist_effects_to_outbox(&mut tx, &agg, &effects).await?;
        tx.commit().await?;

        Ok((message_id, agg, outbox))
    }

    async fn record_audit_event(
        &self,
        event: NewAuditEvent,
    ) -> Result<AuditEventResult, StoreError> {
        let (_write_guard, mut tx) = self.begin_write().await?;

        // Ensure task_id actually belongs to problem_id (prevents cross-problem audit pollution).
        let task_exists: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM tasks WHERE id = ?1 AND problem_id = ?2")
                .bind(&event.task_id.0)
                .bind(&event.problem_id.0)
                .fetch_optional(&mut *tx)
                .await?;
        if task_exists.is_none() {
            return Err(StoreError::NotFound(format!(
                "task '{}' in problem '{}'",
                event.task_id.0, event.problem_id.0
            )));
        }

        let phase_str = match event.phase {
            AuditPhase::PreTask => "pre_task",
            AuditPhase::RuntimeTool => "runtime_tool",
        };
        let tool_cat_str = event.tool_category.map(tool_category_as_str);
        let decision_json = serde_json::to_string(&event.decision)?;
        let trace_json = event
            .trace
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;

        let audit_event_id: i64 = sqlx::query_scalar(
            "INSERT INTO audit_events
             (problem_id, task_id, phase, tool_category, policy_version, host_profile_hash, decision_json, trace_json)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)
             RETURNING id",
        )
        .bind(&event.problem_id.0)
        .bind(&event.task_id.0)
        .bind(phase_str)
        .bind(tool_cat_str)
        .bind(event.policy_version.0 as i64)
        .bind(&event.host_profile_hash.0)
        .bind(&decision_json)
        .bind(trace_json.as_deref())
        .fetch_one(&mut *tx)
        .await?;

        if let Some(u) = event.usage {
            let user_email = load_problem_creator(&mut tx, &event.problem_id).await?;
            let model_name = event
                .model
                .as_ref()
                .map(|m| m.0.as_str())
                .unwrap_or("unknown");
            insert_token_usage(
                &mut tx,
                &event.problem_id,
                Some(&event.task_id),
                None,
                Some(audit_event_id),
                &user_email,
                AgentRole::Auditor,
                model_name,
                u,
            )
            .await?;
        }

        let (aggregate, outbox) = match event.phase {
            AuditPhase::PreTask => {
                let mut agg = load_problem_aggregate(&mut tx, &event.problem_id).await?;
                let loaded_rev = agg.revision;

                let state_event = match event.decision {
                    AuditDecision::Approved => ProblemEvent::TaskProposalApproved {
                        task_id: event.task_id,
                    },
                    AuditDecision::Denied { reason, .. } => ProblemEvent::TaskProposalDenied {
                        task_id: event.task_id,
                        reason: TaskDenialReason::PreAuditDenied { reason },
                    },
                };

                let effects = agg.apply(state_event)?;
                if agg.revision == loaded_rev {
                    (Some(agg), Vec::new())
                } else {
                    save_problem_aggregate(&mut tx, &agg, loaded_rev).await?;
                    let outbox = persist_effects_to_outbox(&mut tx, &agg, &effects).await?;
                    (Some(agg), outbox)
                }
            }
            AuditPhase::RuntimeTool => (None, Vec::new()),
        };

        tx.commit().await?;
        Ok(AuditEventResult {
            audit_event_id,
            aggregate,
            outbox,
        })
    }

    async fn list_nodes(&self, owner_email: Option<&str>) -> Result<Vec<NodeSummary>, StoreError> {
        let rows = sqlx::query(
            r#"
            SELECT n.node_id, n.username, n.hostname, n.current_profile_hash,
                   hp.profile_json, n.last_seen_at
            FROM nodes n
            JOIN host_profiles hp ON hp.profile_hash = n.current_profile_hash
            WHERE (?1 IS NULL OR LOWER(n.owner_email) = LOWER(?1))
            ORDER BY n.last_seen_at DESC, n.node_id ASC
            "#,
        )
        .bind(owner_email)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let profile_json: String = row.try_get("profile_json")?;
            let profile: HostProfile = serde_json::from_str(&profile_json)?;
            out.push(NodeSummary {
                node_id: NodeId(row.try_get("node_id")?),
                username: row.try_get("username")?,
                hostname: row.try_get("hostname")?,
                profile_hash: HostProfileHash(row.try_get("current_profile_hash")?),
                profile,
                updated_at: row.try_get("last_seen_at")?,
            });
        }
        Ok(out)
    }

    async fn list_problems(
        &self,
        limit: i64,
        owner_email: Option<&str>,
    ) -> Result<Vec<ProblemSummary>, StoreError> {
        let clamped = limit.clamp(1, 500);
        let rows = sqlx::query(
            r#"
            SELECT p.id, p.target_node_id, p.created_by, p.status, p.planner_status,
                   p.revision, p.created_at, p.updated_at
            FROM problems p
            JOIN nodes n ON n.node_id = p.target_node_id
            WHERE (
                ?2 IS NULL
                OR LOWER(n.owner_email) = LOWER(?2)
                OR LOWER(p.created_by) = LOWER(?2)
                OR EXISTS (
                    SELECT 1 FROM problem_collaborators pc
                    WHERE pc.problem_id = p.id
                      AND LOWER(pc.user_email) = LOWER(?2)
                )
            )
            ORDER BY p.updated_at DESC, p.id DESC
            LIMIT ?1
            "#,
        )
        .bind(clamped)
        .bind(owner_email)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(ProblemSummary {
                problem_id: ProblemId(row.try_get("id")?),
                target_node_id: NodeId(row.try_get("target_node_id")?),
                created_by: row.try_get("created_by")?,
                status: row.try_get("status")?,
                planner_status: row.try_get("planner_status")?,
                revision: row.try_get::<i64, _>("revision")? as u64,
                created_at: row.try_get("created_at")?,
                updated_at: row.try_get("updated_at")?,
            });
        }
        Ok(out)
    }

    async fn get_problem_view(
        &self,
        problem_id: &ProblemId,
    ) -> Result<ProblemDetailView, StoreError> {
        let mut tx = self.pool.begin().await?;

        let prob_row = sqlx::query(
            r#"
            SELECT target_node_id, created_by, spec_json, aggregate_json, created_at, updated_at
            FROM problems
            WHERE id = ?1
            "#,
        )
        .bind(&problem_id.0)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| StoreError::NotFound(format!("problem '{}'", problem_id.0)))?;

        let spec: ProblemSpec = serde_json::from_str(&prob_row.try_get::<String, _>("spec_json")?)?;
        let aggregate: ProblemAggregate =
            serde_json::from_str(&prob_row.try_get::<String, _>("aggregate_json")?)?;

        let msg_rows = sqlx::query(
            r#"
            SELECT id, sender, sender_email, blocking, body, created_at
            FROM messages
            WHERE problem_id = ?1
            ORDER BY rowid ASC
            "#,
        )
        .bind(&problem_id.0)
        .fetch_all(&mut *tx)
        .await?;

        let mut messages = Vec::with_capacity(msg_rows.len());
        for row in msg_rows {
            messages.push(ProblemMessageRecord {
                message_id: MessageId(row.try_get("id")?),
                sender: row.try_get("sender")?,
                sender_email: row.try_get("sender_email")?,
                blocking: row.try_get::<i64, _>("blocking")? != 0,
                body: row.try_get("body")?,
                created_at: row.try_get("created_at")?,
            });
        }

        // Per-task token usage split into worker vs auditor
        let task_usage_rows = sqlx::query(
            r#"
            SELECT task_id, role,
                   COALESCE(SUM(input_tokens), 0) AS in_toks,
                   COALESCE(SUM(output_tokens), 0) AS out_toks
            FROM token_usage_events
            WHERE problem_id = ?1 AND task_id IS NOT NULL
            GROUP BY task_id, role
            "#,
        )
        .bind(&problem_id.0)
        .fetch_all(&mut *tx)
        .await?;

        let mut worker_usage_map: HashMap<String, TokenUsage> = HashMap::new();
        let mut audit_usage_map: HashMap<String, TokenUsage> = HashMap::new();
        for row in task_usage_rows {
            let tid: String = row.try_get("task_id")?;
            let role: String = row.try_get("role")?;
            let u = TokenUsage {
                input_tokens: row.try_get::<i64, _>("in_toks")? as u64,
                output_tokens: row.try_get::<i64, _>("out_toks")? as u64,
            };
            match role.as_str() {
                "worker" => {
                    worker_usage_map.insert(tid, u);
                }
                "auditor" => {
                    audit_usage_map.insert(tid, u);
                }
                _ => {}
            }
        }

        let task_rows = sqlx::query(
            r#"
            SELECT t.id, t.spec_json, tr.output_text, t.created_at,
                   COALESCE(tr.finished_at, tr.started_at, t.created_at) AS updated_at
            FROM tasks t
            LEFT JOIN task_runs tr ON tr.task_id = t.id
            WHERE t.problem_id = ?1
            ORDER BY t.rowid ASC
            "#,
        )
        .bind(&problem_id.0)
        .fetch_all(&mut *tx)
        .await?;

        let mut tasks = Vec::with_capacity(task_rows.len());
        for row in task_rows {
            let task_id = TaskId(row.try_get("id")?);
            let task_spec: TaskSpec =
                serde_json::from_str(&row.try_get::<String, _>("spec_json")?)?;
            let state = format_task_state(aggregate.tasks.get(&task_id).map(|t| &t.state));

            let worker_usage = worker_usage_map
                .get(&task_id.0)
                .copied()
                .unwrap_or_default();
            let audit_usage = audit_usage_map.get(&task_id.0).copied().unwrap_or_default();

            tasks.push(TaskView {
                task_id,
                spec: task_spec,
                state,
                output: row.try_get("output_text")?,
                worker_usage,
                audit_usage,
                created_at: row.try_get("created_at")?,
                updated_at: row.try_get("updated_at")?,
            });
        }

        let audit_rows = sqlx::query(
            r#"
            SELECT id, task_id, phase, tool_category, decision_json, created_at
            FROM audit_events
            WHERE problem_id = ?1
            ORDER BY id ASC
            "#,
        )
        .bind(&problem_id.0)
        .fetch_all(&mut *tx)
        .await?;

        let mut audit_events = Vec::with_capacity(audit_rows.len());
        for row in audit_rows {
            let phase_str: String = row.try_get("phase")?;
            let phase = match phase_str.as_str() {
                "pre_task" => AuditPhase::PreTask,
                "runtime_tool" => AuditPhase::RuntimeTool,
                other => {
                    return Err(StoreError::NotFound(format!(
                        "unknown audit phase '{other}'"
                    )));
                }
            };
            let tool_category = row
                .try_get::<Option<String>, _>("tool_category")?
                .as_deref()
                .and_then(parse_tool_category);
            let decision: AuditDecision =
                serde_json::from_str(&row.try_get::<String, _>("decision_json")?)?;
            let (approved, reason) = match decision {
                AuditDecision::Approved => (true, String::new()),
                AuditDecision::Denied { reason, .. } => (false, reason),
            };

            audit_events.push(AuditEventRecord {
                id: row.try_get("id")?,
                task_id: TaskId(row.try_get("task_id")?),
                phase,
                tool_category,
                approved,
                reason,
                created_at: row.try_get("created_at")?,
            });
        }

        // Problem-level usage rollups by role and model
        let role_rows = sqlx::query(
            r#"
            SELECT role AS grp,
                   COALESCE(SUM(input_tokens), 0) AS in_toks,
                   COALESCE(SUM(output_tokens), 0) AS out_toks,
                   COUNT(*) AS calls
            FROM token_usage_events
            WHERE problem_id = ?1
            GROUP BY role
            ORDER BY (SUM(input_tokens) + SUM(output_tokens)) DESC, role ASC
            "#,
        )
        .bind(&problem_id.0)
        .fetch_all(&mut *tx)
        .await?;
        let usage_by_role = map_breakdown_rows(role_rows)?;

        let model_rows = sqlx::query(
            r#"
            SELECT model AS grp,
                   COALESCE(SUM(input_tokens), 0) AS in_toks,
                   COALESCE(SUM(output_tokens), 0) AS out_toks,
                   COUNT(*) AS calls
            FROM token_usage_events
            WHERE problem_id = ?1
            GROUP BY model
            ORDER BY (SUM(input_tokens) + SUM(output_tokens)) DESC, model ASC
            "#,
        )
        .bind(&problem_id.0)
        .fetch_all(&mut *tx)
        .await?;
        let usage_by_model = map_breakdown_rows(model_rows)?;

        let mut usage_total = TokenUsage::default();
        for r in &usage_by_role {
            usage_total.saturating_add_assign(TokenUsage {
                input_tokens: r.input_tokens,
                output_tokens: r.output_tokens,
            });
        }

        let collaborators = load_collaborators(&mut tx, problem_id).await?;

        Ok(ProblemDetailView {
            problem_id: problem_id.clone(),
            target_node_id: NodeId(prob_row.try_get("target_node_id")?),
            created_by: prob_row.try_get("created_by")?,
            spec,
            aggregate,
            messages,
            tasks,
            audit_events,
            collaborators,
            usage_total,
            usage_by_role,
            usage_by_model,
            created_at: prob_row.try_get("created_at")?,
            updated_at: prob_row.try_get("updated_at")?,
        })
    }

    async fn get_task_spec(
        &self,
        problem_id: &ProblemId,
        task_id: &TaskId,
    ) -> Result<TaskSpec, StoreError> {
        let mut conn = self.pool.acquire().await?;
        let json: Option<String> =
            sqlx::query_scalar("SELECT spec_json FROM tasks WHERE id = ?1 AND problem_id = ?2")
                .bind(&task_id.0)
                .bind(&problem_id.0)
                .fetch_optional(&mut *conn)
                .await?;

        let json = json.ok_or_else(|| StoreError::NotFound(format!("task '{}'", task_id.0)))?;
        Ok(serde_json::from_str(&json)?)
    }

    async fn fail_planner_turn(
        &self,
        problem_id: &ProblemId,
        turn_number: u64,
        error: String,
        usage: Option<TokenUsage>,
    ) -> Result<(ProblemAggregate, Vec<OutboxEnvelope>), StoreError> {
        let (_write_guard, mut tx) = self.begin_write().await?;

        let mut agg = load_problem_aggregate(&mut tx, problem_id).await?;
        let loaded_rev = agg.revision;

        match agg.planner {
            PlannerStatus::Running { turn, .. } if turn == turn_number => {}
            PlannerStatus::Running { turn, .. } => {
                return Err(StoreError::TurnMismatch {
                    problem_id: problem_id.clone(),
                    expected_turn: turn,
                    actual_turn: turn_number,
                });
            }
            _ => {
                return Err(StoreError::Transition(TransitionError::PlannerNotRunning));
            }
        }

        sqlx::query(
            "UPDATE planner_turns
             SET error_text = ?,
                 finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE problem_id = ? AND turn_number = ?",
        )
        .bind(&error)
        .bind(&problem_id.0)
        .bind(turn_number as i64)
        .execute(&mut *tx)
        .await?;

        if let Some(u) = usage {
            let user_email = load_problem_creator(&mut tx, problem_id).await?;
            let model_name = load_planner_turn_model_name(&mut tx, problem_id, turn_number).await?;
            insert_token_usage(
                &mut tx,
                problem_id,
                None,
                Some(turn_number as i64),
                None,
                &user_email,
                AgentRole::Planner,
                &model_name,
                u,
            )
            .await?;
        }

        let effects = agg.apply(ProblemEvent::PlannerTurnFailed {
            error,
            turn: turn_number,
        })?;
        save_problem_aggregate(&mut tx, &agg, loaded_rev).await?;
        let outbox = persist_effects_to_outbox(&mut tx, &agg, &effects).await?;
        tx.commit().await?;

        Ok((agg, outbox))
    }

    async fn problem_target_node(&self, problem_id: &ProblemId) -> Result<NodeId, StoreError> {
        let node_id: Option<String> =
            sqlx::query_scalar("SELECT target_node_id FROM problems WHERE id = ?1")
                .bind(&problem_id.0)
                .fetch_optional(&self.pool)
                .await?;
        node_id
            .map(NodeId)
            .ok_or_else(|| StoreError::NotFound(format!("problem '{}'", problem_id.0)))
    }

    async fn node_owner_email(&self, node_id: &NodeId) -> Result<Option<String>, StoreError> {
        let owner: Option<String> =
            sqlx::query_scalar("SELECT owner_email FROM nodes WHERE node_id = ?1")
                .bind(&node_id.0)
                .fetch_optional(&self.pool)
                .await?;
        Ok(owner)
    }

    async fn pending_work_for_node(
        &self,
        node_id: &NodeId,
    ) -> Result<crate::store::PendingNodeWork, StoreError> {
        let mut tx = self.pool.begin().await?;

        let outbox_head_seq: i64 =
            sqlx::query_scalar("SELECT COALESCE(MAX(seq), 0) FROM outbox_events")
                .fetch_one(&mut *tx)
                .await?;

        let rows = sqlx::query(
            "SELECT aggregate_json
             FROM problems
             WHERE target_node_id = ?1 AND status IN ('active', 'suspended')",
        )
        .bind(&node_id.0)
        .fetch_all(&mut *tx)
        .await?;

        let mut events = Vec::new();
        for row in rows {
            let agg_json: String = row.try_get("aggregate_json")?;
            let agg: ProblemAggregate = serde_json::from_str(&agg_json)?;

            if matches!(agg.status, ProblemStatus::Active)
                && matches!(agg.planner, PlannerStatus::WakePending)
            {
                events.push(SseEvent::WakePlanner {
                    problem_id: agg.id.clone(),
                    target_node_id: agg.target_node_id.clone(),
                    revision: agg.revision,
                });
            }

            for (task_id, task) in &agg.tasks {
                match task.state {
                    TaskState::AuditingProposal => events.push(SseEvent::AuditTaskProposal {
                        problem_id: agg.id.clone(),
                        task_id: task_id.clone(),
                        target_node_id: agg.target_node_id.clone(),
                    }),
                    TaskState::Dispatched => events.push(SseEvent::DispatchWorker {
                        problem_id: agg.id.clone(),
                        task_id: task_id.clone(),
                        target_node_id: agg.target_node_id.clone(),
                    }),
                    TaskState::Cancelling => events.push(SseEvent::KillWorker {
                        problem_id: agg.id.clone(),
                        task_id: task_id.clone(),
                        target_node_id: agg.target_node_id.clone(),
                        reason: "reconciling pending cancellation after restart".into(),
                    }),
                    _ => {}
                }
            }
        }

        Ok(PendingNodeWork {
            outbox_head_seq,
            events,
        })
    }

    async fn prune_outbox(&self, keep_latest_rows: i64) -> Result<u64, StoreError> {
        let _write_guard = self.write_gate.lock().await;
        let keep = keep_latest_rows.max(100);
        let res = sqlx::query(
            "DELETE FROM outbox_events
         WHERE seq < (SELECT COALESCE(MAX(seq), 0) - ?1 FROM outbox_events)
           AND created_at < strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-24 hours')",
        )
        .bind(keep)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    async fn reconcile_node_on_startup(
        &self,
        node_id: &NodeId,
    ) -> Result<Vec<OutboxEnvelope>, StoreError> {
        let (_write_guard, mut tx) = self.begin_write().await?;

        let rows = sqlx::query(
            "SELECT aggregate_json
             FROM problems p
             WHERE p.target_node_id = ?1
               AND (
                   p.status IN ('active', 'suspended')
                   OR p.planner_status = 'running'
                   OR EXISTS (
                       SELECT 1 FROM task_runs tr
                       WHERE tr.problem_id = p.id AND tr.finished_at IS NULL
                   )
               )",
        )
        .bind(&node_id.0)
        .fetch_all(&mut *tx)
        .await?;

        let mut all_outbox = Vec::new();

        for row in rows {
            let agg_json: String = row.try_get("aggregate_json")?;
            let mut agg: ProblemAggregate = serde_json::from_str(&agg_json)?;
            let loaded_rev = agg.revision;
            let mut combined_effects = Vec::new();

            // 1. Reconcile orphaned Running planner first so Failed status prevents new dispatches.
            if let PlannerStatus::Running { turn, .. } = agg.planner {
                let err_msg = "swarm-agent restarted while planner turn was running".to_string();
                let effects = agg.apply(ProblemEvent::PlannerTurnFailed {
                    turn,
                    error: err_msg.clone(),
                })?;
                combined_effects.extend(effects);

                sqlx::query(
                    "UPDATE planner_turns
                 SET error_text = ?,
                     finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE problem_id = ? AND turn_number = ? AND finished_at IS NULL",
                )
                .bind(&err_msg)
                .bind(&agg.id.0)
                .bind(turn as i64)
                .execute(&mut *tx)
                .await?;
            }

            // 2. Fail orphaned Running workers and confirm orphaned Cancelling workers.
            let running_tasks: Vec<TaskId> = agg
                .tasks
                .iter()
                .filter(|(_, t)| matches!(t.state, TaskState::Running))
                .map(|(id, _)| id.clone())
                .collect();

            if !matches!(
                agg.status,
                ProblemStatus::Active | ProblemStatus::Suspended { .. }
            ) {
                let orphaned_dispatched: Vec<TaskId> = agg
                    .tasks
                    .iter()
                    .filter(|(_, t)| matches!(t.state, TaskState::Dispatched))
                    .map(|(id, _)| id.clone())
                    .collect();

                for task_id in orphaned_dispatched {
                    let effects = agg.apply(ProblemEvent::WorkerFailed {
                        task_id,
                        reason: TaskFailureReason::ExecutionFailed {
                            error: "swarm-agent restarted while worker task was dispatched on a non-active problem".into(),
                        },
                    })?;
                    combined_effects.extend(effects);
                }
            }

            let cancelling_tasks: Vec<TaskId> = agg
                .tasks
                .iter()
                .filter(|(_, t)| matches!(t.state, TaskState::Cancelling))
                .map(|(id, _)| id.clone())
                .collect();

            for task_id in running_tasks {
                let err_msg = "swarm-agent restarted while worker task was running".to_string();
                let effects = agg.apply(ProblemEvent::WorkerFailed {
                    task_id: task_id.clone(),
                    reason: TaskFailureReason::ExecutionFailed {
                        error: err_msg.clone(),
                    },
                })?;
                combined_effects.extend(effects);

                sqlx::query(
                    "UPDATE task_runs
                 SET output_text = COALESCE(output_text, ?),
                     finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE task_id = ? AND problem_id = ? AND finished_at IS NULL",
                )
                .bind(&err_msg)
                .bind(&task_id.0)
                .bind(&agg.id.0)
                .execute(&mut *tx)
                .await?;
            }

            for task_id in cancelling_tasks {
                let effects = agg.apply(ProblemEvent::WorkerCancelled {
                    task_id: task_id.clone(),
                })?;
                combined_effects.extend(effects);

                sqlx::query(
                    "UPDATE task_runs
                 SET finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE task_id = ? AND problem_id = ? AND finished_at IS NULL",
                )
                .bind(&task_id.0)
                .bind(&agg.id.0)
                .execute(&mut *tx)
                .await?;
            }

            if agg.revision != loaded_rev {
                for eff in &mut combined_effects {
                    if let Effect::WakePlanner { revision, .. } = eff {
                        *revision = agg.revision;
                    }
                }
                save_problem_aggregate(&mut tx, &agg, loaded_rev).await?;
                let outbox = persist_effects_to_outbox(&mut tx, &agg, &combined_effects).await?;
                all_outbox.extend(outbox);
            }
        }

        tx.commit().await?;
        Ok(all_outbox)
    }

    async fn query_usage(&self, query: &UsageQuery) -> Result<UsageReport, StoreError> {
        let mut tx = self.pool.begin().await?;
        let limit = query.limit.unwrap_or(50).clamp(1, 500);
        let role_str = query.role.map(agent_role_as_str);
        let since = query.since.as_deref().map(normalize_since_bound);
        let until = query.until.as_deref().map(normalize_until_bound);

        const WHERE_CLAUSE: &str = r#"
            WHERE (?1 IS NULL OR LOWER(user_email) = LOWER(?1))
              AND (?2 IS NULL OR model = ?2)
              AND (?3 IS NULL OR role = ?3)
              AND (?4 IS NULL OR problem_id = ?4)
              AND (?5 IS NULL OR task_id = ?5)
              AND (?6 IS NULL OR created_at >= ?6)
              AND (?7 IS NULL OR created_at <= ?7)
        "#;

        let total_sql = format!(
            "SELECT COALESCE(SUM(input_tokens), 0) AS in_toks,
                    COALESCE(SUM(output_tokens), 0) AS out_toks,
                    COUNT(*) AS calls
             FROM token_usage_events
             {WHERE_CLAUSE}"
        );
        let total_row = sqlx::query(AssertSqlSafe(total_sql))
            .bind(query.user_email.as_deref())
            .bind(query.model.as_deref())
            .bind(role_str)
            .bind(query.problem_id.as_ref().map(|p| p.0.as_str()))
            .bind(query.task_id.as_ref().map(|t| t.0.as_str()))
            .bind(since.as_deref())
            .bind(until.as_deref())
            .fetch_one(&mut *tx)
            .await?;

        let total = TokenUsage {
            input_tokens: total_row.try_get::<i64, _>("in_toks")? as u64,
            output_tokens: total_row.try_get::<i64, _>("out_toks")? as u64,
        };
        let total_calls = total_row.try_get::<i64, _>("calls")? as u64;

        let mut run_group = async |group_col: &str, extra_cond: &str| {
            let sql = format!(
                "SELECT {group_col} AS grp,
                        COALESCE(SUM(input_tokens), 0) AS in_toks,
                        COALESCE(SUM(output_tokens), 0) AS out_toks,
                        COUNT(*) AS calls
                 FROM token_usage_events
                 {WHERE_CLAUSE} {extra_cond}
                 GROUP BY {group_col}
                 ORDER BY (SUM(input_tokens) + SUM(output_tokens)) DESC, {group_col} ASC
                 LIMIT ?8"
            );
            let rows = sqlx::query(AssertSqlSafe(sql))
                .bind(query.user_email.as_deref())
                .bind(query.model.as_deref())
                .bind(role_str)
                .bind(query.problem_id.as_ref().map(|p| p.0.as_str()))
                .bind(query.task_id.as_ref().map(|t| t.0.as_str()))
                .bind(since.as_deref())
                .bind(until.as_deref())
                .bind(limit)
                .fetch_all(&mut *tx)
                .await?;
            map_breakdown_rows(rows)
        };

        let by_user = run_group("user_email", "").await?;
        let by_model = run_group("model", "").await?;
        let by_role = run_group("role", "").await?;
        let by_problem = run_group("problem_id", "").await?;
        let by_task = run_group("task_id", "AND task_id IS NOT NULL").await?;

        Ok(UsageReport {
            total,
            total_calls,
            by_user,
            by_model,
            by_role,
            by_problem,
            by_task,
        })
    }

    async fn problem_access_info(
        &self,
        problem_id: &ProblemId,
    ) -> Result<ProblemAccessInfo, StoreError> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            r#"
            SELECT p.target_node_id, p.created_by, n.owner_email
            FROM problems p
            JOIN nodes n ON n.node_id = p.target_node_id
            WHERE p.id = ?1
            "#,
        )
        .bind(&problem_id.0)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| StoreError::NotFound(format!("problem '{}'", problem_id.0)))?;

        let collaborators: Vec<String> = sqlx::query_scalar(
            "SELECT user_email
             FROM problem_collaborators
             WHERE problem_id = ?1
             ORDER BY user_email ASC",
        )
        .bind(&problem_id.0)
        .fetch_all(&mut *tx)
        .await?;

        Ok(ProblemAccessInfo {
            target_node_id: NodeId(row.try_get("target_node_id")?),
            node_owner_email: row.try_get("owner_email")?,
            created_by: row.try_get("created_by")?,
            collaborators,
        })
    }

    async fn list_collaborators(
        &self,
        problem_id: &ProblemId,
    ) -> Result<Vec<CollaboratorRecord>, StoreError> {
        let mut tx = self.pool.begin().await?;
        ensure_problem_exists(&mut tx, problem_id).await?;
        load_collaborators(&mut tx, problem_id).await
    }

    async fn add_collaborator(
        &self,
        problem_id: &ProblemId,
        user_email: &str,
        added_by: &str,
    ) -> Result<Vec<CollaboratorRecord>, StoreError> {
        let normalized = user_email.trim().to_ascii_lowercase();
        let added_by_norm = added_by.trim().to_ascii_lowercase();
        let (_write_guard, mut tx) = self.begin_write().await?;
        ensure_problem_exists(&mut tx, problem_id).await?;

        sqlx::query(
            "INSERT OR IGNORE INTO problem_collaborators (problem_id, user_email, added_by)
             VALUES (?1, ?2, ?3)",
        )
        .bind(&problem_id.0)
        .bind(&normalized)
        .bind(&added_by_norm)
        .execute(&mut *tx)
        .await?;

        let list = load_collaborators(&mut tx, problem_id).await?;
        tx.commit().await?;
        Ok(list)
    }

    async fn remove_collaborator(
        &self,
        problem_id: &ProblemId,
        user_email: &str,
    ) -> Result<Vec<CollaboratorRecord>, StoreError> {
        let normalized = user_email.trim().to_ascii_lowercase();
        let (_write_guard, mut tx) = self.begin_write().await?;
        ensure_problem_exists(&mut tx, problem_id).await?;

        sqlx::query(
            "DELETE FROM problem_collaborators
             WHERE problem_id = ?1 AND LOWER(user_email) = ?2",
        )
        .bind(&problem_id.0)
        .bind(&normalized)
        .execute(&mut *tx)
        .await?;

        let list = load_collaborators(&mut tx, problem_id).await?;
        tx.commit().await?;
        Ok(list)
    }

    async fn problem_revision(&self, problem_id: &ProblemId) -> Result<u64, StoreError> {
        let rev: Option<i64> = sqlx::query_scalar("SELECT revision FROM problems WHERE id = ?1")
            .bind(&problem_id.0)
            .fetch_optional(&self.pool)
            .await?;
        rev.map(|r| r as u64)
            .ok_or_else(|| StoreError::NotFound(format!("problem '{}'", problem_id.0)))
    }

    async fn get_task_context(
        &self,
        problem_id: &ProblemId,
        task_id: &TaskId,
    ) -> Result<TaskExecutionContext, StoreError> {
        let mut tx = self.pool.begin().await?;
        let (agg, problem_spec) = load_problem_with_spec(&mut tx, problem_id).await?;
        let task_spec = load_task_spec(&mut tx, problem_id, task_id).await?;
        let task_state = agg
            .tasks
            .get(task_id)
            .map(|t| t.state.clone())
            .ok_or_else(|| StoreError::NotFound(format!("task '{}'", task_id.0)))?;

        Ok(TaskExecutionContext {
            problem_spec,
            task_spec,
            task_state,
        })
    }

    async fn get_planner_turn_context(
        &self,
        problem_id: &ProblemId,
        turn_number: u64,
        cold_start: bool,
        message_limit: usize,
        task_limit: usize,
    ) -> Result<PlannerTurnContext, StoreError> {
        const SQLITE_IN_CHUNK: usize = 200;

        let mut tx = self.pool.begin().await?;
        let (agg, spec) = load_problem_with_spec(&mut tx, problem_id).await?;

        let (msg_rows, task_rows) = if cold_start {
            let msg_lim = message_limit.clamp(1, 200) as i64;
            let task_lim = task_limit.clamp(1, 200) as i64;

            let m_rows = sqlx::query(
                r#"
                SELECT id, sender, sender_email, blocking, body, created_at
                FROM (
                    SELECT rowid AS row_ord, id, sender, sender_email, blocking, body, created_at
                    FROM messages
                    WHERE problem_id = ?1
                    ORDER BY rowid DESC
                    LIMIT ?2
                )
                ORDER BY row_ord ASC
                "#,
            )
            .bind(&problem_id.0)
            .bind(msg_lim)
            .fetch_all(&mut *tx)
            .await?;

            let t_rows = sqlx::query(
                r#"
                SELECT id, spec_json, output_text, created_at, updated_at
                FROM (
                    SELECT t.rowid AS row_ord, t.id, t.spec_json, tr.output_text, t.created_at,
                           COALESCE(tr.finished_at, tr.started_at, t.created_at) AS updated_at
                    FROM tasks t
                    LEFT JOIN task_runs tr ON tr.task_id = t.id
                    WHERE t.problem_id = ?1
                    ORDER BY t.rowid DESC
                    LIMIT ?2
                )
                ORDER BY row_ord ASC
                "#,
            )
            .bind(&problem_id.0)
            .bind(task_lim)
            .fetch_all(&mut *tx)
            .await?;

            (m_rows, t_rows)
        } else {
            let batch_json: String = sqlx::query_scalar(
                "SELECT inbox_batch_json
                 FROM planner_turns
                 WHERE problem_id = ?1 AND turn_number = ?2",
            )
            .bind(&problem_id.0)
            .bind(turn_number as i64)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| {
                StoreError::NotFound(format!("planner_turn ({}, {})", problem_id.0, turn_number))
            })?;

            let batch: Vec<PlannerInboxItem> = serde_json::from_str(&batch_json)?;
            let mut msg_ids = BTreeSet::new();
            let mut task_ids = BTreeSet::new();
            for item in &batch {
                match item {
                    PlannerInboxItem::UserMessage { message_id } => {
                        msg_ids.insert(message_id.0.as_str());
                    }
                    PlannerInboxItem::TaskOutcome { task_id } => {
                        task_ids.insert(task_id.0.as_str());
                    }
                    PlannerInboxItem::ProblemSubmitted => {}
                }
            }

            let msg_id_vec: Vec<&str> = msg_ids.into_iter().collect();
            let mut m_rows = Vec::with_capacity(msg_id_vec.len());
            for chunk in msg_id_vec.chunks(SQLITE_IN_CHUNK) {
                let placeholders = vec!["?"; chunk.len()].join(", ");
                let sql = format!(
                    "SELECT rowid AS row_ord, id, sender, sender_email, blocking, body, created_at
                     FROM messages
                     WHERE problem_id = ? AND id IN ({placeholders})
                     ORDER BY rowid ASC"
                );
                let mut q = sqlx::query(AssertSqlSafe(sql)).bind(&problem_id.0);
                for id in chunk {
                    q = q.bind(*id);
                }
                m_rows.extend(q.fetch_all(&mut *tx).await?);
            }
            if msg_id_vec.len() > SQLITE_IN_CHUNK {
                m_rows.sort_by_key(|r| r.try_get::<i64, _>("row_ord").unwrap_or(0));
            }

            let task_id_vec: Vec<&str> = task_ids.into_iter().collect();
            let mut t_rows = Vec::with_capacity(task_id_vec.len());
            for chunk in task_id_vec.chunks(SQLITE_IN_CHUNK) {
                let placeholders = vec!["?"; chunk.len()].join(", ");
                let sql = format!(
                    "SELECT t.rowid AS row_ord, t.id, t.spec_json, tr.output_text, t.created_at,
                            COALESCE(tr.finished_at, tr.started_at, t.created_at) AS updated_at
                     FROM tasks t
                     LEFT JOIN task_runs tr ON tr.task_id = t.id
                     WHERE t.problem_id = ? AND t.id IN ({placeholders})
                     ORDER BY t.rowid ASC"
                );
                let mut q = sqlx::query(AssertSqlSafe(sql)).bind(&problem_id.0);
                for id in chunk {
                    q = q.bind(*id);
                }
                t_rows.extend(q.fetch_all(&mut *tx).await?);
            }
            if task_id_vec.len() > SQLITE_IN_CHUNK {
                t_rows.sort_by_key(|r| r.try_get::<i64, _>("row_ord").unwrap_or(0));
            }

            (m_rows, t_rows)
        };

        let mut messages = Vec::with_capacity(msg_rows.len());
        for row in msg_rows {
            messages.push(ProblemMessageRecord {
                message_id: MessageId(row.try_get("id")?),
                sender: row.try_get("sender")?,
                sender_email: row.try_get("sender_email")?,
                blocking: row.try_get::<i64, _>("blocking")? != 0,
                body: row.try_get("body")?,
                created_at: row.try_get("created_at")?,
            });
        }

        let mut tasks = Vec::with_capacity(task_rows.len());
        for row in task_rows {
            let task_id = TaskId(row.try_get("id")?);
            let task_spec: TaskSpec =
                serde_json::from_str(&row.try_get::<String, _>("spec_json")?)?;
            let state = format_task_state(agg.tasks.get(&task_id).map(|t| &t.state));
            tasks.push(TaskView {
                task_id,
                spec: task_spec,
                state,
                output: row.try_get("output_text")?,
                worker_usage: TokenUsage::default(),
                audit_usage: TokenUsage::default(),
                created_at: row.try_get("created_at")?,
                updated_at: row.try_get("updated_at")?,
            });
        }

        Ok(PlannerTurnContext {
            spec,
            messages,
            tasks,
        })
    }
}

async fn persist_effects_to_outbox(
    tx: &mut Transaction<'_, Sqlite>,
    agg: &ProblemAggregate,
    effects: &[Effect],
) -> Result<Vec<OutboxEnvelope>, StoreError> {
    let mut envelopes = Vec::new();
    let mut emitted_ui_update = false;

    for effect in effects {
        match effect {
            Effect::WakePlanner {
                problem_id,
                target_node_id,
                revision,
            } => {
                envelopes.push(
                    insert_outbox(
                        tx,
                        Some(problem_id),
                        Some(target_node_id),
                        SseEvent::WakePlanner {
                            problem_id: problem_id.clone(),
                            target_node_id: target_node_id.clone(),
                            revision: *revision,
                        },
                    )
                    .await?,
                );
            }
            Effect::AuditTaskProposal {
                problem_id,
                task_id,
                target_node_id,
            } => {
                envelopes.push(
                    insert_outbox(
                        tx,
                        Some(problem_id),
                        Some(target_node_id),
                        SseEvent::AuditTaskProposal {
                            problem_id: problem_id.clone(),
                            task_id: task_id.clone(),
                            target_node_id: target_node_id.clone(),
                        },
                    )
                    .await?,
                );
            }
            Effect::DispatchWorker {
                problem_id,
                task_id,
                target_node_id,
            } => {
                envelopes.push(
                    insert_outbox(
                        tx,
                        Some(problem_id),
                        Some(target_node_id),
                        SseEvent::DispatchWorker {
                            problem_id: problem_id.clone(),
                            task_id: task_id.clone(),
                            target_node_id: target_node_id.clone(),
                        },
                    )
                    .await?,
                );
            }
            Effect::KillWorker {
                problem_id,
                task_id,
                target_node_id,
                reason,
            } => {
                envelopes.push(
                    insert_outbox(
                        tx,
                        Some(problem_id),
                        Some(target_node_id),
                        SseEvent::KillWorker {
                            problem_id: problem_id.clone(),
                            task_id: task_id.clone(),
                            target_node_id: target_node_id.clone(),
                            reason: reason.clone(),
                        },
                    )
                    .await?,
                );
            }
            Effect::NotifyUserMessage { .. } | Effect::NotifyProblemStatusChanged { .. } => {
                if !emitted_ui_update {
                    emitted_ui_update = true;
                    envelopes.push(
                        insert_outbox(
                            tx,
                            Some(&agg.id),
                            Some(&agg.target_node_id),
                            SseEvent::ProblemUpdated {
                                problem_id: agg.id.clone(),
                                revision: agg.revision,
                            },
                        )
                        .await?,
                    );
                }
            }
            // DeliverPlannerBatch is returned directly in the HTTP response to the Planner's
            // turn-claim call rather than broadcast over SSE.
            Effect::DeliverPlannerBatch { .. } => {}
            Effect::KillPlanner {
                problem_id,
                target_node_id,
                reason,
            } => {
                envelopes.push(
                    insert_outbox(
                        tx,
                        Some(problem_id),
                        Some(target_node_id),
                        SseEvent::KillPlanner {
                            problem_id: problem_id.clone(),
                            target_node_id: target_node_id.clone(),
                            reason: reason.clone(),
                        },
                    )
                    .await?,
                );
            }
        }
    }

    if !emitted_ui_update {
        envelopes.push(
            insert_outbox(
                tx,
                Some(&agg.id),
                Some(&agg.target_node_id),
                SseEvent::ProblemUpdated {
                    problem_id: agg.id.clone(),
                    revision: agg.revision,
                },
            )
            .await?,
        );
    }

    Ok(envelopes)
}

async fn insert_outbox(
    tx: &mut Transaction<'_, Sqlite>,
    problem_id: Option<&ProblemId>,
    target_node_id: Option<&NodeId>,
    event: SseEvent,
) -> Result<OutboxEnvelope, StoreError> {
    let event_kind = match &event {
        SseEvent::PolicyUpdated { .. } => "policy_updated",
        SseEvent::WakePlanner { .. } => "wake_planner",
        SseEvent::AuditTaskProposal { .. } => "audit_task_proposal",
        SseEvent::DispatchWorker { .. } => "dispatch_worker",
        SseEvent::KillWorker { .. } => "kill_worker",
        SseEvent::ProblemUpdated { .. } => "problem_updated",
        SseEvent::KillPlanner { .. } => "kill_planner",
    };
    let payload_json = serde_json::to_string(&event)?;

    let seq: i64 = sqlx::query_scalar(
        "INSERT INTO outbox_events (problem_id, target_node_id, event_kind, payload_json)
         VALUES (?, ?, ?, ?)
         RETURNING seq",
    )
    .bind(problem_id.map(|p| p.0.as_str()))
    .bind(target_node_id.map(|n| n.0.as_str()))
    .bind(event_kind)
    .bind(&payload_json)
    .fetch_one(&mut **tx)
    .await?;

    Ok(OutboxEnvelope {
        seq,
        target_node_id: target_node_id.cloned(),
        event,
    })
}

async fn load_latest_policy(conn: &mut sqlx::SqliteConnection) -> Result<AdminPolicy, StoreError> {
    let json: Option<String> =
        sqlx::query_scalar("SELECT policy_json FROM admin_policies ORDER BY version DESC LIMIT 1")
            .fetch_optional(conn)
            .await?;

    let json = json.ok_or_else(|| StoreError::NotFound("admin_policies is empty".into()))?;
    Ok(serde_json::from_str(&json)?)
}

async fn load_current_node_profile(
    conn: &mut sqlx::SqliteConnection,
    node_id: &NodeId,
) -> Result<(HostProfile, HostProfileHash), StoreError> {
    let row = sqlx::query(
        "SELECT hp.profile_hash, hp.profile_json
         FROM nodes n
         JOIN host_profiles hp ON hp.profile_hash = n.current_profile_hash
         WHERE n.node_id = ?",
    )
    .bind(&node_id.0)
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| StoreError::NotFound(format!("node '{}'", node_id.0)))?;

    let hash: String = row.try_get("profile_hash")?;
    let json: String = row.try_get("profile_json")?;
    Ok((serde_json::from_str(&json)?, HostProfileHash(hash)))
}

async fn load_problem_aggregate(
    tx: &mut Transaction<'_, Sqlite>,
    problem_id: &ProblemId,
) -> Result<ProblemAggregate, StoreError> {
    let json: Option<String> =
        sqlx::query_scalar("SELECT aggregate_json FROM problems WHERE id = ?")
            .bind(&problem_id.0)
            .fetch_optional(&mut **tx)
            .await?;

    let json = json.ok_or_else(|| StoreError::NotFound(format!("problem '{}'", problem_id.0)))?;
    Ok(serde_json::from_str(&json)?)
}

async fn load_problem_with_spec(
    tx: &mut Transaction<'_, Sqlite>,
    problem_id: &ProblemId,
) -> Result<(ProblemAggregate, ProblemSpec), StoreError> {
    let row = sqlx::query("SELECT aggregate_json, spec_json FROM problems WHERE id = ?")
        .bind(&problem_id.0)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(|| StoreError::NotFound(format!("problem '{}'", problem_id.0)))?;

    let agg_json: String = row.try_get("aggregate_json")?;
    let spec_json: String = row.try_get("spec_json")?;
    Ok((
        serde_json::from_str(&agg_json)?,
        serde_json::from_str(&spec_json)?,
    ))
}

async fn load_task_spec(
    tx: &mut Transaction<'_, Sqlite>,
    problem_id: &ProblemId,
    task_id: &TaskId,
) -> Result<TaskSpec, StoreError> {
    let json: Option<String> =
        sqlx::query_scalar("SELECT spec_json FROM tasks WHERE id = ? AND problem_id = ?")
            .bind(&task_id.0)
            .bind(&problem_id.0)
            .fetch_optional(&mut **tx)
            .await?;

    let json = json.ok_or_else(|| StoreError::NotFound(format!("task '{}'", task_id.0)))?;
    Ok(serde_json::from_str(&json)?)
}

async fn save_problem_aggregate(
    tx: &mut Transaction<'_, Sqlite>,
    agg: &ProblemAggregate,
    expected_revision: u64,
) -> Result<(), StoreError> {
    let agg_json = serde_json::to_string(agg)?;
    let status_col = match agg.status {
        ProblemStatus::Active => "active",
        ProblemStatus::Suspended { .. } => "suspended",
        ProblemStatus::Finished { .. } => "finished",
        ProblemStatus::Failed { .. } => "failed",
    };
    let planner_col = match agg.planner {
        PlannerStatus::Idle => "idle",
        PlannerStatus::WakePending => "wake_pending",
        PlannerStatus::Running { .. } => "running",
    };

    let result = sqlx::query(
        "UPDATE problems
         SET revision = ?,
             status = ?,
             planner_status = ?,
             aggregate_json = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ? AND revision = ?",
    )
    .bind(agg.revision as i64)
    .bind(status_col)
    .bind(planner_col)
    .bind(&agg_json)
    .bind(&agg.id.0)
    .bind(expected_revision as i64)
    .execute(&mut **tx)
    .await?;

    if result.rows_affected() != 1 {
        return Err(StoreError::OptimisticLockConflict {
            problem_id: agg.id.clone(),
            expected_revision,
        });
    }

    Ok(())
}

async fn insert_message(
    tx: &mut Transaction<'_, Sqlite>,
    problem_id: &ProblemId,
    sender: &str,
    sender_email: Option<&str>,
    blocking: bool,
    body: &str,
) -> Result<MessageId, StoreError> {
    let message_id = MessageId(Uuid::now_v7().to_string());
    sqlx::query(
        "INSERT INTO messages (id, problem_id, sender, sender_email, blocking, body)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&message_id.0)
    .bind(&problem_id.0)
    .bind(sender)
    .bind(sender_email)
    .bind(i64::from(blocking))
    .bind(body)
    .execute(&mut **tx)
    .await?;

    Ok(message_id)
}

async fn ensure_problem_exists(
    tx: &mut Transaction<'_, Sqlite>,
    problem_id: &ProblemId,
) -> Result<(), StoreError> {
    let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM problems WHERE id = ?1")
        .bind(&problem_id.0)
        .fetch_optional(&mut **tx)
        .await?;
    if exists.is_none() {
        return Err(StoreError::NotFound(format!("problem '{}'", problem_id.0)));
    }
    Ok(())
}

async fn load_collaborators(
    tx: &mut Transaction<'_, Sqlite>,
    problem_id: &ProblemId,
) -> Result<Vec<CollaboratorRecord>, StoreError> {
    let rows = sqlx::query(
        "SELECT user_email, added_by, added_at
         FROM problem_collaborators
         WHERE problem_id = ?1
         ORDER BY user_email ASC",
    )
    .bind(&problem_id.0)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(CollaboratorRecord {
            user_email: row.try_get("user_email")?,
            added_by: row.try_get("added_by")?,
            added_at: row.try_get("added_at")?,
        });
    }
    Ok(out)
}

fn tool_category_as_str(cat: ToolCategory) -> &'static str {
    match cat {
        ToolCategory::ShellExec => "shell_exec",
        ToolCategory::FileWrite => "file_write",
        ToolCategory::FileDelete => "file_delete",
        ToolCategory::Network => "network",
        ToolCategory::Subagent => "subagent",
        ToolCategory::McpTool => "mcp_tool",
    }
}

fn parse_tool_category(s: &str) -> Option<ToolCategory> {
    match s {
        "shell_exec" => Some(ToolCategory::ShellExec),
        "file_write" => Some(ToolCategory::FileWrite),
        "file_delete" => Some(ToolCategory::FileDelete),
        "network" => Some(ToolCategory::Network),
        "subagent" => Some(ToolCategory::Subagent),
        "mcp_tool" => Some(ToolCategory::McpTool),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn insert_token_usage(
    tx: &mut Transaction<'_, Sqlite>,
    problem_id: &ProblemId,
    task_id: Option<&TaskId>,
    planner_turn: Option<i64>,
    audit_event_id: Option<i64>,
    user_email: &str,
    role: AgentRole,
    model: &str,
    usage: TokenUsage,
) -> Result<(), StoreError> {
    if usage.is_zero() {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO token_usage_events
         (problem_id, task_id, planner_turn, audit_event_id, user_email, role, model, input_tokens, output_tokens)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&problem_id.0)
    .bind(task_id.map(|t| t.0.as_str()))
    .bind(planner_turn)
    .bind(audit_event_id)
    .bind(user_email)
    .bind(agent_role_as_str(role))
    .bind(model)
    .bind(usage.input_tokens.min(i64::MAX as u64) as i64)
    .bind(usage.output_tokens.min(i64::MAX as u64) as i64)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn load_problem_creator(
    tx: &mut Transaction<'_, Sqlite>,
    problem_id: &ProblemId,
) -> Result<String, StoreError> {
    let creator: Option<String> =
        sqlx::query_scalar("SELECT created_by FROM problems WHERE id = ?")
            .bind(&problem_id.0)
            .fetch_optional(&mut **tx)
            .await?;
    creator.ok_or_else(|| StoreError::NotFound(format!("problem '{}'", problem_id.0)))
}

async fn load_planner_turn_model_name(
    tx: &mut Transaction<'_, Sqlite>,
    problem_id: &ProblemId,
    turn_number: u64,
) -> Result<String, StoreError> {
    let cfg_json: Option<String> = sqlx::query_scalar(
        "SELECT effective_config_json FROM planner_turns WHERE problem_id = ? AND turn_number = ?",
    )
    .bind(&problem_id.0)
    .bind(turn_number as i64)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(json) = cfg_json
        && let Ok(cfg) = serde_json::from_str::<EffectivePlannerConfig>(&json)
    {
        return Ok(cfg.model().0.clone());
    }
    Ok("unknown".to_string())
}

async fn load_worker_model_name(
    tx: &mut Transaction<'_, Sqlite>,
    problem_id: &ProblemId,
    task_id: &TaskId,
) -> Result<String, StoreError> {
    let run_cfg: Option<String> = sqlx::query_scalar(
        "SELECT effective_config_json FROM task_runs WHERE task_id = ? AND problem_id = ?",
    )
    .bind(&task_id.0)
    .bind(&problem_id.0)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(json) = run_cfg
        && let Ok(cfg) = serde_json::from_str::<EffectiveWorkerConfig>(&json)
    {
        return Ok(cfg.model().0.clone());
    }
    if let Ok(spec) = load_task_spec(tx, problem_id, task_id).await {
        return Ok(spec.model.0);
    }
    Ok("unknown".to_string())
}

fn map_breakdown_rows(
    rows: Vec<sqlx::sqlite::SqliteRow>,
) -> Result<Vec<UsageBreakdownRow>, StoreError> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let input_tokens = row.try_get::<i64, _>("in_toks")? as u64;
        let output_tokens = row.try_get::<i64, _>("out_toks")? as u64;
        out.push(UsageBreakdownRow {
            key: row.try_get("grp")?,
            input_tokens,
            output_tokens,
            total_tokens: input_tokens.saturating_add(output_tokens),
            calls: row.try_get::<i64, _>("calls")? as u64,
        });
    }
    Ok(out)
}

fn agent_role_as_str(role: AgentRole) -> &'static str {
    match role {
        AgentRole::Planner => "planner",
        AgentRole::Worker => "worker",
        AgentRole::Auditor => "auditor",
    }
}

fn normalize_since_bound(raw: &str) -> String {
    let s = raw.trim();
    if s.len() == 10 && s.as_bytes().get(4) == Some(&b'-') && s.as_bytes().get(7) == Some(&b'-') {
        format!("{s}T00:00:00.000Z")
    } else {
        s.to_string()
    }
}

fn normalize_until_bound(raw: &str) -> String {
    let s = raw.trim();
    if s.len() == 10 && s.as_bytes().get(4) == Some(&b'-') && s.as_bytes().get(7) == Some(&b'-') {
        format!("{s}T23:59:59.999Z")
    } else {
        s.to_string()
    }
}

fn format_task_state(state: Option<&TaskState>) -> String {
    match state {
        Some(TaskState::AuditingProposal) => "auditing_proposal".to_string(),
        Some(TaskState::Queued) => "queued".to_string(),
        Some(TaskState::Dispatched) => "dispatched".to_string(),
        Some(TaskState::Running) => "running".to_string(),
        Some(TaskState::Cancelling) => "cancelling".to_string(),
        Some(TaskState::Completed) => "completed".to_string(),
        Some(TaskState::Cancelled) => "cancelled".to_string(),
        Some(TaskState::Denied { reason }) => match reason {
            TaskDenialReason::PreAuditDenied { reason } => {
                format!("denied (pre_audit): {reason}")
            }
            TaskDenialReason::PolicyConfigRejected { error } => {
                format!("denied (policy): {error}")
            }
        },
        Some(TaskState::Failed { reason }) => match reason {
            TaskFailureReason::RuntimeAuditKilled { reason } => {
                format!("failed (runtime_audit_killed): {reason}")
            }
            TaskFailureReason::AuditorErrorFailClosed { error } => {
                format!("failed (auditor_error): {error}")
            }
            TaskFailureReason::TimedOut => "failed (timed_out)".to_string(),
            TaskFailureReason::ExecutionFailed { error } => {
                format!("failed (execution): {error}")
            }
        },
        None => "unknown".to_string(),
    }
}
