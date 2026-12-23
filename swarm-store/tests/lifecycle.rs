use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use serde_json::json;

use swarm_core::{
    config::{
        defaults::bootstrap_admin_policy,
        host::{
            HarnessHostConfig, HostModelConfig, HostProfile, IdentityProfile,
            MultiModelAgentConfig, SandboxCapabilities, SandboxProfile, SingleModelAgentConfig,
        },
        policy::{AdminPolicy, ModelSpec},
        primitives::{
            AgentRole, FsAccessMode, HarnessKind, ModelId, PolicyScalar, PolicySet, PolicyVersion,
            RLimitOverride, ToolCategory,
        },
        resolver::ConfigError,
        turns::{ProblemSpec, TaskSpec},
    },
    protocol::{AuditDecision, NodeId, PlannerDecision, PlannerOutput, SseEvent, TokenUsage},
    state::{
        PlannerInboxItem, PlannerStatus, ProblemFailureReason, ProblemStatus, TaskDenialReason,
        TaskFailureReason, TaskState,
    },
};
use swarm_store::{
    AuditPhase, NewAuditEvent, SqliteStore, StoreError, SwarmStore, UsageQuery, WorkerClaimOutcome,
    WorkerCompletion, open_sqlite_in_memory_pool,
};

fn test_policy_v1() -> AdminPolicy {
    let mut policy = bootstrap_admin_policy("http://127.0.0.1:11434/v1");
    policy.problems.max_planner_turns = PolicyScalar::Bounded {
        default: 2,
        min: Some(1),
        max: Some(10),
    };
    policy.models.models.insert(
        ModelId("claude-opus".into()),
        ModelSpec {
            enabled: true,
            allowed_roles: PolicySet::Locked {
                values: BTreeSet::from([AgentRole::Planner, AgentRole::Worker, AgentRole::Auditor]),
            },
            description: "Primary model".into(),
            max_context_size: 128_000,
            fs_access_mode: PolicyScalar::Bounded {
                default: FsAccessMode::ReadOnly,
                min: None,
                max: Some(FsAccessMode::ReadWrite),
            },
            base_url: None,
            tls_server_name: None,
            api_key_ref: None,
        },
    );
    policy
}

fn test_host_profile() -> HostProfile {
    HostProfile {
        username: "analyst".into(),
        hostname: "workstation-01".into(),
        identity: IdentityProfile {
            ca_bundle_path: PathBuf::from("/etc/ssl/corp-ca.pem"),
            pfx_path: PathBuf::from("/home/analyst/.swarm/client.pfx"),
        },
        harnesses: BTreeMap::from([(
            HarnessKind::Claude,
            HarnessHostConfig {
                bin: PathBuf::from("/usr/local/bin/claude"),
                runtime_ro_dirs: vec![],
            },
        )]),
        planner: SingleModelAgentConfig {
            model: Some(ModelId("claude-opus".into())),
            harness: HarnessKind::Claude,
        },
        worker: MultiModelAgentConfig {
            models: BTreeSet::from([ModelId("claude-opus".into())]),
            harness: HarnessKind::Claude,
            inherit_policy_models: false,
        },
        auditor: SingleModelAgentConfig {
            model: Some(ModelId("claude-opus".into())),
            harness: HarnessKind::Claude,
        },
        sandbox: SandboxProfile {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            bwrap_version_raw: "bubblewrap 0.8.0".into(),
            pasta_bin: PathBuf::from("/usr/bin/pasta"),
            pasta_version_raw: "pasta 2024_12_11.09478d5".into(),
            capabilities: SandboxCapabilities {
                bwrap_clearenv: true,
                bwrap_die_with_parent: true,
                user_namespaces_enabled: true,
            },
            default_scratch_dir: PathBuf::from("/var/tmp/swarm-scratch"),
        },
        models: BTreeMap::from([(
            ModelId("claude-opus".into()),
            HostModelConfig {
                description: None,
                max_context_size: None,
                max_fs_access_mode: None,
                base_url: None,
                tls_server_name: None,
                has_local_api_key: true,
            },
        )]),
        local_rlimits_cap: None,
        mcps: BTreeMap::new(),
    }
}

fn test_problem_spec() -> ProblemSpec {
    ProblemSpec {
        statement: "Refactor parser and run tests".into(),
        problem_dir: PathBuf::from("/home/analyst/repos/target"),
        agent_root_directory: None,
        scratch_directory: None,
        additional_mounts: vec![],
        planner: None,
        worker: None,
        auditor: None,
        max_planner_turns: None,
        max_parallel_workers: Some(2),
        task_timeout_secs: None,
        rlimits: RLimitOverride::default(),
        env: BTreeMap::new(),
        mcp_servers: BTreeSet::new(),
    }
}

#[tokio::test]
async fn full_swarm_lifecycle_policy_tightening_and_outbox_replay() {
    let pool = open_sqlite_in_memory_pool().await.unwrap();
    let store = SqliteStore::new(pool);

    // 1. Publish AdminPolicy v1 and register analyst node
    let (p1, p1_outbox) = store
        .publish_policy(test_policy_v1(), "admin", None)
        .await
        .unwrap();
    assert_eq!(p1.version, PolicyVersion(1));
    assert_eq!(p1_outbox.seq, 1);

    let node_id = NodeId("analyst@workstation-01".into());
    let host_hash = store
        .register_node(&node_id, "analyst@corporate.org", &test_host_profile())
        .await
        .unwrap();

    // 2. Invalid ProblemSpec (reserved env var) is rejected cleanly before writing any row
    let mut bad_spec = test_problem_spec();
    bad_spec
        .env
        .insert("SSL_CERT_FILE".into(), "/tmp/evil.pem".into());
    assert!(matches!(
        store.create_problem(&node_id, "analyst", bad_spec).await,
        Err(StoreError::Config(ConfigError::ReservedEnvVar { .. }))
    ));

    // Valid ProblemSpec creates problem (turn_limit = 2) and emits WakePlanner
    let (agg, outbox) = store
        .create_problem(&node_id, "analyst", test_problem_spec())
        .await
        .unwrap();
    let problem_id = agg.id.clone();
    assert_eq!(agg.turn_limit, 2);
    assert!(matches!(outbox[0].event, SseEvent::WakePlanner { .. }));

    // 3. Planner claims Turn 1 (receives frozen Policy v1 + [ProblemSubmitted])
    let turn1 = store.claim_planner_turn(&problem_id).await.unwrap();
    assert_eq!(turn1.turn_number, 1);
    assert_eq!(
        turn1.effective_config.provenance().policy_version,
        PolicyVersion(1)
    );
    assert_eq!(turn1.inbox_batch, vec![PlannerInboxItem::ProblemSubmitted]);

    // 4. Planner finishes Turn 1 proposing two ReadWrite tasks + a status update
    let turn1_res = store
        .complete_planner_turn(
            &problem_id,
            1,
            PlannerOutput {
                status_messages: vec!["Splitting work into 2 tasks".into()],
                cancel_tasks: vec![],
                decision: PlannerDecision::Continue {
                    new_tasks: vec![
                        TaskSpec {
                            role: "software engineer".into(),
                            instructions: "Patch parser".into(),
                            model: ModelId("claude-opus".into()),
                            requested_fs_access_mode: FsAccessMode::ReadWrite,
                            timeout_secs: None,
                            mcps: None,
                        },
                        TaskSpec {
                            role: "verifier".into(),
                            instructions: "Write regression tests".into(),
                            model: ModelId("claude-opus".into()),
                            requested_fs_access_mode: FsAccessMode::ReadWrite,
                            timeout_secs: None,
                            mcps: None,
                        },
                    ],
                },
            },
            Some(TokenUsage {
                input_tokens: 1000,
                output_tokens: 250,
            }),
        )
        .await
        .unwrap();
    assert_eq!(turn1_res.created_task_ids.len(), 2);
    let t1 = turn1_res.created_task_ids[0].clone();
    let t2 = turn1_res.created_task_ids[1].clone();

    // 5. Pre-task audits approve both t1 and t2 -> both transition to Dispatched
    for tid in [&t1, &t2] {
        let audit_res = store
            .record_audit_event(NewAuditEvent {
                problem_id: problem_id.clone(),
                task_id: tid.clone(),
                phase: AuditPhase::PreTask,
                tool_category: None,
                policy_version: PolicyVersion(1),
                host_profile_hash: host_hash.clone(),
                decision: AuditDecision::Approved,
                trace: None,
                model: Some(ModelId("claude-opus".into())),
                usage: Some(TokenUsage {
                    input_tokens: 150,
                    output_tokens: 30,
                }),
            })
            .await
            .unwrap();
        assert!(audit_res.outbox.iter().any(
            |e| matches!(&e.event, SseEvent::DispatchWorker { task_id, .. } if task_id == tid)
        ));
    }

    // 6. Worker claims t1 under Policy v1 -> succeeds with ReadWrite
    let t1_claim = store.claim_worker_task(&problem_id, &t1).await.unwrap();
    match t1_claim {
        WorkerClaimOutcome::Claimed {
            effective_config, ..
        } => {
            assert_eq!(
                effective_config.provenance().policy_version,
                PolicyVersion(1)
            );
            assert_eq!(effective_config.fs_access_mode(), FsAccessMode::ReadWrite);
        }
        other => panic!("expected Claimed for t1, got {other:?}"),
    }

    // 7. Mid-flight AdminPolicy v2 locks claude-opus to ReadOnly and lowers max_planner_turns to 1
    let mut v2_policy = test_policy_v1();
    v2_policy
        .models
        .models
        .get_mut(&ModelId("claude-opus".into()))
        .unwrap()
        .fs_access_mode = PolicyScalar::Locked {
        value: FsAccessMode::ReadOnly,
    };
    v2_policy.problems.max_planner_turns = PolicyScalar::Bounded {
        default: 1,
        min: Some(1),
        max: Some(1),
    };
    let (p2, _) = store
        .publish_policy(v2_policy, "admin", None)
        .await
        .unwrap();
    assert_eq!(p2.version, PolicyVersion(2));

    // 8. Worker attempts to claim t2 -> immediately rejected under Policy v2 and wakes Planner
    let t2_claim = store.claim_worker_task(&problem_id, &t2).await.unwrap();
    match t2_claim {
        WorkerClaimOutcome::RejectedByPolicy { error, outbox } => {
            assert!(
                error.contains("v2") && error.to_ascii_lowercase().contains("access"),
                "expected policy v2 fs access rejection, got: {error}"
            );
            assert!(
                outbox
                    .iter()
                    .any(|e| matches!(e.event, SseEvent::WakePlanner { .. }))
            );
        }
        other => panic!("expected RejectedByPolicy for t2, got {other:?}"),
    }

    // 9. Runtime audit kills t1 for unsafe shell command; worker reports RuntimeAuditKilled
    let rt_audit = store
        .record_audit_event(NewAuditEvent {
            problem_id: problem_id.clone(),
            task_id: t1.clone(),
            phase: AuditPhase::RuntimeTool,
            tool_category: Some(ToolCategory::ShellExec),
            policy_version: PolicyVersion(1),
            host_profile_hash: host_hash.clone(),
            decision: AuditDecision::Denied {
                reason: "destructive rm command".into(),
                violated_rules: vec!["no-rm-rf".into()],
            },
            trace: Some(json!({ "cmd": "rm -rf /tmp/x" })),
            model: Some(ModelId("claude-opus".into())),
            usage: Some(TokenUsage {
                input_tokens: 200,
                output_tokens: 40,
            }),
        })
        .await
        .unwrap();
    assert!(rt_audit.aggregate.is_none());

    let (agg_after_t1, _) = store
        .complete_worker_task(
            &problem_id,
            &t1,
            WorkerCompletion::Failed {
                reason: TaskFailureReason::RuntimeAuditKilled {
                    reason: "destructive rm command".into(),
                },
                output_text: None,
                audit_trace: Some(json!({ "audit_event_id": rt_audit.audit_event_id })),
                usage: Some(TokenUsage {
                    input_tokens: 3000,
                    output_tokens: 600,
                }),
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        agg_after_t1.tasks[&t2].state,
        TaskState::Denied {
            reason: TaskDenialReason::PolicyConfigRejected { .. }
        }
    ));
    assert!(matches!(
        agg_after_t1.tasks[&t1].state,
        TaskState::Failed {
            reason: TaskFailureReason::RuntimeAuditKilled { .. }
        }
    ));

    // 10. Optimistic lock check: stale revision is rejected
    let stale_err = store
        .submit_user_message(
            &problem_id,
            Some("analyst".into()),
            "stale tab".into(),
            Some(0),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        stale_err,
        StoreError::OptimisticLockConflict { .. }
    ));

    // 11. Planner claims Turn 2 -> gets Policy v2 AND both t2 + t1 outcomes coalesced!
    let turn2 = store.claim_planner_turn(&problem_id).await.unwrap();
    assert_eq!(turn2.turn_number, 2);
    assert_eq!(
        turn2.effective_config.provenance().policy_version,
        PolicyVersion(2)
    );
    assert_eq!(
        turn2.inbox_batch,
        vec![
            PlannerInboxItem::TaskOutcome {
                task_id: t2.clone()
            },
            PlannerInboxItem::TaskOutcome {
                task_id: t1.clone()
            },
        ]
    );

    let finish_res = store
        .complete_planner_turn(
            &problem_id,
            2,
            PlannerOutput {
                status_messages: vec![],
                cancel_tasks: vec![],
                decision: PlannerDecision::Finish {
                    summary: "Blocked on ReadOnly policy; awaiting instructions.".into(),
                },
            },
            Some(TokenUsage {
                input_tokens: 500,
                output_tokens: 120,
            }),
        )
        .await
        .unwrap();
    assert!(matches!(
        finish_res.aggregate.status,
        ProblemStatus::Finished { .. }
    ));

    // 12. User sends message to Finished problem whose turn budget is exhausted (2/2):
    // reactivates and refills turn_limit by latest Policy v2's max_planner_turns (+1 -> 3).
    let (msg_id, resumed_agg, resume_outbox) = store
        .submit_user_message(
            &problem_id,
            Some("analyst".into()),
            "Please do a read-only audit instead.".into(),
            Some(finish_res.aggregate.revision),
        )
        .await
        .unwrap();
    assert_eq!(resumed_agg.status, ProblemStatus::Active);
    assert_eq!(resumed_agg.turn_limit, 3);
    assert_eq!(
        resumed_agg.inbox,
        vec![PlannerInboxItem::UserMessage { message_id: msg_id }]
    );
    assert!(
        resume_outbox
            .iter()
            .any(|e| matches!(e.event, SseEvent::WakePlanner { .. }))
    );

    // 13. Outbox SSE replay returns strictly increasing sequence IDs for this node
    let replay = store
        .outbox_since_for_node(&node_id, 0, 100, true)
        .await
        .unwrap();
    assert!(replay.len() >= 8);
    assert!(replay.windows(2).all(|w| w[0].seq < w[1].seq));
    assert!(matches!(
        replay[0].event,
        SseEvent::PolicyUpdated {
            version: PolicyVersion(1)
        }
    ));

    // 14. Verify token usage ledger across planner, worker, and auditor + problem/task views
    let report = store.query_usage(&UsageQuery::default()).await.unwrap();
    // Planner: (1000+500 in, 250+120 out) = 1500/370
    // Auditor: 2x(150/30) + 1x(200/40) = 500/100
    // Worker:  3000/600
    // Total:   5000 in, 1070 out, 6 calls
    assert_eq!(
        report.total,
        TokenUsage {
            input_tokens: 5000,
            output_tokens: 1070,
        }
    );
    assert_eq!(report.total_calls, 6);
    assert_eq!(report.by_user.len(), 1);
    assert_eq!(report.by_user[0].key, "analyst");
    assert_eq!(report.by_model[0].key, "claude-opus");
    assert_eq!(report.by_role.len(), 3);

    let detail = store.get_problem_view(&problem_id).await.unwrap();
    assert_eq!(detail.usage_total, report.total);
    let t1_view = detail.tasks.iter().find(|t| t.task_id == t1).unwrap();
    assert_eq!(
        t1_view.worker_usage,
        TokenUsage {
            input_tokens: 3000,
            output_tokens: 600
        }
    );
    assert_eq!(
        t1_view.audit_usage,
        TokenUsage {
            input_tokens: 350,
            output_tokens: 70
        }
    );
}

#[tokio::test]
async fn reconcile_node_on_startup_recovers_orphaned_running_and_post_finish_cancelling_work() {
    let pool = open_sqlite_in_memory_pool().await.unwrap();
    let store = SqliteStore::new(pool.clone());

    store
        .publish_policy(test_policy_v1(), "admin", None)
        .await
        .unwrap();
    let node_id = NodeId("analyst@workstation-01".into());
    let host_hash = store
        .register_node(&node_id, "analyst@corporate.org", &test_host_profile())
        .await
        .unwrap();

    // -----------------------------------------------------------------------
    // 1. Problem A: Orphaned Running planner turn
    // -----------------------------------------------------------------------
    let (agg_a, _) = store
        .create_problem(&node_id, "analyst", test_problem_spec())
        .await
        .unwrap();
    let prob_a = agg_a.id;
    let turn_a = store.claim_planner_turn(&prob_a).await.unwrap();
    assert_eq!(turn_a.turn_number, 1);

    // -----------------------------------------------------------------------
    // 2. Problem B: Orphaned Running worker task
    // -----------------------------------------------------------------------
    let (agg_b, _) = store
        .create_problem(&node_id, "analyst", test_problem_spec())
        .await
        .unwrap();
    let prob_b = agg_b.id;
    store.claim_planner_turn(&prob_b).await.unwrap();
    let b_turn_res = store
        .complete_planner_turn(
            &prob_b,
            1,
            PlannerOutput {
                status_messages: vec![],
                cancel_tasks: vec![],
                decision: PlannerDecision::Continue {
                    new_tasks: vec![TaskSpec {
                        role: "engineer".into(),
                        instructions: "Run long build".into(),
                        model: ModelId("claude-opus".into()),
                        requested_fs_access_mode: FsAccessMode::ReadWrite,
                        timeout_secs: None,
                        mcps: None,
                    }],
                },
            },
            None,
        )
        .await
        .unwrap();
    let task_b_running = b_turn_res.created_task_ids[0].clone();

    store
        .record_audit_event(NewAuditEvent {
            problem_id: prob_b.clone(),
            task_id: task_b_running.clone(),
            phase: AuditPhase::PreTask,
            tool_category: None,
            policy_version: PolicyVersion(1),
            host_profile_hash: host_hash.clone(),
            decision: AuditDecision::Approved,
            trace: None,
            model: None,
            usage: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        store
            .claim_worker_task(&prob_b, &task_b_running)
            .await
            .unwrap(),
        WorkerClaimOutcome::Claimed { .. }
    ));

    // -----------------------------------------------------------------------
    // 3. Problem C: Finished problem with an orphaned Cancelling worker task
    // -----------------------------------------------------------------------
    let (agg_c, _) = store
        .create_problem(&node_id, "analyst", test_problem_spec())
        .await
        .unwrap();
    let prob_c = agg_c.id;
    store.claim_planner_turn(&prob_c).await.unwrap();
    let c_turn1 = store
        .complete_planner_turn(
            &prob_c,
            1,
            PlannerOutput {
                status_messages: vec![],
                cancel_tasks: vec![],
                decision: PlannerDecision::Continue {
                    new_tasks: vec![
                        TaskSpec {
                            role: "fast-worker".into(),
                            instructions: "Quick check".into(),
                            model: ModelId("claude-opus".into()),
                            requested_fs_access_mode: FsAccessMode::ReadOnly,
                            timeout_secs: None,
                            mcps: None,
                        },
                        TaskSpec {
                            role: "slow-worker".into(),
                            instructions: "Long scan".into(),
                            model: ModelId("claude-opus".into()),
                            requested_fs_access_mode: FsAccessMode::ReadOnly,
                            timeout_secs: None,
                            mcps: None,
                        },
                    ],
                },
            },
            None,
        )
        .await
        .unwrap();
    let task_c_done = c_turn1.created_task_ids[0].clone();
    let task_c_cancelling = c_turn1.created_task_ids[1].clone();

    for tid in [&task_c_done, &task_c_cancelling] {
        store
            .record_audit_event(NewAuditEvent {
                problem_id: prob_c.clone(),
                task_id: tid.clone(),
                phase: AuditPhase::PreTask,
                tool_category: None,
                policy_version: PolicyVersion(1),
                host_profile_hash: host_hash.clone(),
                decision: AuditDecision::Approved,
                trace: None,
                model: None,
                usage: None,
            })
            .await
            .unwrap();
        assert!(matches!(
            store.claim_worker_task(&prob_c, tid).await.unwrap(),
            WorkerClaimOutcome::Claimed { .. }
        ));
    }

    // Complete first worker -> wakes turn 2 -> planner Finishes while second worker is still Running,
    // leaving prob_c in Finished with task_c_cancelling stuck in TaskState::Cancelling.
    store
        .complete_worker_task(
            &prob_c,
            &task_c_done,
            WorkerCompletion::Completed {
                output_text: "found answer".into(),
                usage: None,
            },
        )
        .await
        .unwrap();
    store.claim_planner_turn(&prob_c).await.unwrap();
    let c_finish = store
        .complete_planner_turn(
            &prob_c,
            2,
            PlannerOutput {
                status_messages: vec![],
                cancel_tasks: vec![],
                decision: PlannerDecision::Finish {
                    summary: "Finished early.".into(),
                },
            },
            None,
        )
        .await
        .unwrap();
    assert!(matches!(
        c_finish.aggregate.status,
        ProblemStatus::Finished { .. }
    ));
    assert_eq!(
        c_finish.aggregate.tasks[&task_c_cancelling].state,
        TaskState::Cancelling
    );

    // -----------------------------------------------------------------------
    // Simulate swarm-agent restart -> run startup reconciliation
    // -----------------------------------------------------------------------
    let outbox = store.reconcile_node_on_startup(&node_id).await.unwrap();

    // Assert Problem A: Running planner failed cleanly, inbox preserved, planner_turns closed
    let view_a = store.get_problem_view(&prob_a).await.unwrap();
    assert!(matches!(
        view_a.aggregate.status,
        ProblemStatus::Failed {
            reason: ProblemFailureReason::PlannerExecutionFailed { ref error }
        } if error.contains("restarted")
    ));
    assert_eq!(view_a.aggregate.planner, PlannerStatus::Idle);
    assert_eq!(
        view_a.aggregate.inbox,
        vec![PlannerInboxItem::ProblemSubmitted]
    );
    let turn_a_finished: Option<String> = sqlx::query_scalar(
        "SELECT finished_at FROM planner_turns WHERE problem_id = ?1 AND turn_number = 1",
    )
    .bind(&prob_a.0)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(turn_a_finished.is_some());

    // Assert Problem B: Running worker failed, task_runs closed, planner woken with TaskOutcome
    let view_b = store.get_problem_view(&prob_b).await.unwrap();
    assert_eq!(view_b.aggregate.status, ProblemStatus::Active);
    assert_eq!(view_b.aggregate.planner, PlannerStatus::WakePending);
    assert!(matches!(
        view_b.aggregate.tasks[&task_b_running].state,
        TaskState::Failed {
            reason: TaskFailureReason::ExecutionFailed { ref error }
        } if error.contains("restarted")
    ));
    assert!(outbox.iter().any(|env| matches!(
        &env.event,
        SseEvent::WakePlanner { problem_id, revision, .. }
            if problem_id == &prob_b && *revision == view_b.aggregate.revision
    )));
    let task_b_finished: Option<String> =
        sqlx::query_scalar("SELECT finished_at FROM task_runs WHERE task_id = ?1")
            .bind(&task_b_running.0)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(task_b_finished.is_some());

    // Assert Problem C: Post-finish Cancelling task settled to Cancelled, task_runs closed
    let view_c = store.get_problem_view(&prob_c).await.unwrap();
    assert!(matches!(
        view_c.aggregate.status,
        ProblemStatus::Finished { .. }
    ));
    assert_eq!(view_c.aggregate.planner, PlannerStatus::Idle);
    assert_eq!(
        view_c.aggregate.tasks[&task_c_cancelling].state,
        TaskState::Cancelled
    );
    let task_c_finished: Option<String> =
        sqlx::query_scalar("SELECT finished_at FROM task_runs WHERE task_id = ?1")
            .bind(&task_c_cancelling.0)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(task_c_finished.is_some());

    // Pending work bootstrap now only asks the node to wake Problem B's planner
    let pending = store.pending_work_for_node(&node_id).await.unwrap();
    assert_eq!(pending.events.len(), 1);
    assert!(matches!(
        &pending.events[0],
        SseEvent::WakePlanner { problem_id, .. } if problem_id == &prob_b
    ));

    // Reconciliation is idempotent on a second call
    let second_pass = store.reconcile_node_on_startup(&node_id).await.unwrap();
    assert!(second_pass.is_empty());
}
