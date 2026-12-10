use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{oneshot, watch, Mutex, RwLock};
use serde_json::json;
use swarm_store::{AuditPhase, NewAuditEvent};

use swarm_core::config::host::{HostProfile, HostSecrets};
use swarm_core::config::policy::AdminPolicy;
use swarm_core::config::primitives::HostProfileHash;
use swarm_core::config::resolver::resolve_auditor_config;
use swarm_core::protocol::{NodeId, ProblemId, SseEvent, TaskId};

use crate::client::ControlPlaneClient;
use crate::errors::AgentError;
use crate::planner::run_planner_turn;
use crate::worker::run_worker_task;
use crate::auditor::{fail_closed_denial, handle_pre_task_audit};


#[derive(Clone)]
pub struct NodeRuntime {
    node_id: NodeId,
    client: ControlPlaneClient,
    profile: Arc<HostProfile>,
    profile_hash: HostProfileHash,
    secrets: Arc<HostSecrets>,
    policy: Arc<RwLock<AdminPolicy>>,
    active_planners: Arc<Mutex<HashSet<ProblemId>>>,
    pending_planner_rewakes: Arc<Mutex<HashSet<ProblemId>>>,
    active_audits: Arc<Mutex<HashSet<TaskId>>>,
    active_workers: Arc<Mutex<HashMap<TaskId, oneshot::Sender<String>>>>,
}

impl NodeRuntime {
    pub async fn bootstrap(
        server_url: String,
        node_id: NodeId,
        profile: HostProfile,
        secrets: HostSecrets,
    ) -> Result<Self, AgentError> {
        let client = ControlPlaneClient::new(server_url)?;
        let reg = client.register_node(&node_id, &profile).await?;
        let policy = client.latest_policy().await?;

        tracing::info!(
            node = %node_id.0,
            profile_hash = %reg.profile_hash.0,
            policy_version = policy.version.0,
            "registered swarm node with control plane"
        );

        Ok(Self {
            node_id,
            client,
            profile: Arc::new(profile),
            profile_hash: reg.profile_hash,
            secrets: Arc::new(secrets),
            policy: Arc::new(RwLock::new(policy)),
            active_planners: Arc::new(Mutex::new(HashSet::new())),
            pending_planner_rewakes: Arc::new(Mutex::new(HashSet::new())),
            active_audits: Arc::new(Mutex::new(HashSet::new())),
            active_workers: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Runs the resilient `Last-Event-ID` SSE loop until `shutdown` becomes `true`.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) {
        let mut last_event_id: i64 = 0;
        let mut backoff = Duration::from_secs(1);

        loop {
            if *shutdown.borrow() {
                break;
            }

            tracing::info!(
                node = %self.node_id.0,
                last_event_id,
                "connecting to control-plane SSE stream"
            );

            let stream_res = tokio::select! {
                _ = shutdown.changed() => break,
                res = self.client.open_event_stream(&self.node_id, last_event_id) => res,
            };

            let mut stream = match stream_res {
                Ok(s) => {
                    backoff = Duration::from_secs(1);
                    s
                }
                Err(err) => {
                    tracing::warn!(error = %err, ?backoff, "SSE connect failed; retrying");
                    tokio::select! {
                        _ = shutdown.changed() => break,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            };

            loop {
                let next = tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            self.kill_all_workers("node shutting down").await;
                            return;
                        }
                        continue;
                    }
                    res = stream.next_frame() => res,
                };

                match next {
                    Ok(Some(frame)) => {
                        last_event_id = frame.seq;
                        self.dispatch_event(frame.event).await;
                    }
                    Ok(None) => {
                        tracing::info!(last_event_id, "SSE stream closed by server; reconnecting");
                        break;
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, last_event_id, "SSE stream error; reconnecting");
                        break;
                    }
                }
            }
        }

        self.kill_all_workers("node shutting down").await;
    }

    async fn dispatch_event(&self, event: SseEvent) {
        match event {
            SseEvent::PolicyUpdated { version } => {
                if self.policy.read().await.version >= version {
                    return;
                }
                let rt = self.clone();
                tokio::spawn(async move {
                    match rt.client.latest_policy().await {
                        Ok(latest) => {
                            let mut guard = rt.policy.write().await;
                            if latest.version > guard.version {
                                *guard = latest;
                                tracing::info!(
                                    policy_version = guard.version.0,
                                    "refreshed cached AdminPolicy"
                                );
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                "failed to refresh AdminPolicy after PolicyUpdated"
                            );
                        }
                    }
                });
            }
            SseEvent::WakePlanner {
                problem_id,
                target_node_id,
                ..
            } => {
                if target_node_id != self.node_id {
                    return;
                }
                {
                    let mut active = self.active_planners.lock().await;
                    if !active.insert(problem_id.clone()) {
                        // Turn is currently finishing; mark for immediate re-check.
                        self.pending_planner_rewakes
                            .lock()
                            .await
                            .insert(problem_id);
                        return;
                    }
                }

                let rt = self.clone();
                tokio::spawn(async move {
                    loop {
                        let res = run_planner_turn(&rt.client, &rt.secrets, &problem_id, None).await;
                        if let Err(err) = res {
                            tracing::error!(
                                problem = %problem_id.0,
                                error = %err,
                                "planner task error"
                            );
                        }
                        let mut active = rt.active_planners.lock().await;
                        let mut pending = rt.pending_planner_rewakes.lock().await;
                        if !pending.remove(&problem_id) {
                            active.remove(&problem_id);
                            break;
                        }
                    }
                });
            }
            SseEvent::AuditTaskProposal {
                problem_id,
                task_id,
                target_node_id,
            } => {
                if target_node_id != self.node_id {
                    return;
                }
                {
                    let mut audits = self.active_audits.lock().await;
                    if !audits.insert(task_id.clone()) {
                        return;
                    }
                }
                let rt = self.clone();
                tokio::spawn(async move {
                    if let Err(err) = rt.run_pre_task_audit(&problem_id, &task_id).await {
                        tracing::error!(
                            problem = %problem_id.0,
                            task = %task_id.0,
                            error = %err,
                            "pre-task audit dispatch error"
                        );
                    }
                    rt.active_audits.lock().await.remove(&task_id);
                });
            }
            SseEvent::DispatchWorker {
                problem_id,
                task_id,
                target_node_id,
            } => {
                if target_node_id != self.node_id {
                    return;
                }
                let (kill_tx, kill_rx) = oneshot::channel();
                {
                    let mut workers = self.active_workers.lock().await;
                    if workers.contains_key(&task_id) {
                        return; // Already executing this task
                    }
                    workers.insert(task_id.clone(), kill_tx);
                }

                let rt = self.clone();
                tokio::spawn(async move {
                    let policy_snapshot = rt.policy.read().await.clone();
                    let profile = rt.profile.clone();
                    let hash = rt.profile_hash.clone();

                    let res = run_worker_task(
                        &rt.client,
                        &rt.secrets,
                        &problem_id,
                        &task_id,
                        kill_rx,
                        move |problem_spec| {
                            Ok(resolve_auditor_config(
                                &policy_snapshot,
                                &profile,
                                hash.clone(),
                                problem_spec,
                            )?)
                        },
                    )
                    .await;

                    if let Err(err) = res {
                        tracing::error!(
                            problem = %problem_id.0,
                            task = %task_id.0,
                            error = %err,
                            "worker task runner error"
                        );
                    }
                    rt.active_workers.lock().await.remove(&task_id);
                });
            }
            SseEvent::KillWorker {
                problem_id,
                task_id,
                target_node_id,
                reason,
            } => {
                if target_node_id != self.node_id {
                    return;
                }
                if let Some(kill_tx) = self.active_workers.lock().await.remove(&task_id) {
                    tracing::info!(task = %task_id.0, %reason, "killing active worker process group");
                    let _ = kill_tx.send(reason);
                } else {
                    // Task was likely cancelled while Dispatched (never claimed locally).
                    // Report Cancelled idempotently so the server frees the Cancelling slot.
                    let client = self.client.clone();
                    tokio::spawn(async move {
                        let _ = client
                            .complete_worker_task(
                                &problem_id,
                                &task_id,
                                &swarm_store::WorkerCompletion::Cancelled { output_text: None },
                            )
                            .await;
                    });
                }
            }
            SseEvent::ProblemUpdated { .. } => {}
        }
    }

    async fn run_pre_task_audit(
        &self,
        problem_id: &ProblemId,
        task_id: &TaskId,
    ) -> Result<(), AgentError> {
        let view = self.client.get_problem_view(problem_id).await?;
        let needs_audit = matches!(
            view.aggregate.tasks.get(task_id).map(|t| &t.state),
            Some(swarm_core::state::TaskState::AuditingProposal)
        );
        if !needs_audit {
            tracing::debug!(
                problem = %problem_id.0,
                task = %task_id.0,
                "skipping stale AuditTaskProposal; task is no longer AuditingProposal"
            );
            return Ok(());
        }
        let task_spec = self.client.get_task_spec(problem_id, task_id).await?;
        let policy = self.policy.read().await.clone();

        let auditor_cfg = match resolve_auditor_config(
            &policy,
            &self.profile,
            self.profile_hash.clone(),
            &view.spec,
        ) {
            Ok(cfg) => cfg,
            Err(err) => {
                tracing::error!(
                    problem = %problem_id.0,
                    task = %task_id.0,
                    error = %err,
                    "failed to resolve auditor config; failing closed with Denied"
                );
                let event = NewAuditEvent {
                    problem_id: problem_id.clone(),
                    task_id: task_id.clone(),
                    phase: AuditPhase::PreTask,
                    tool_category: None,
                    policy_version: policy.version,
                    host_profile_hash: self.profile_hash.clone(),
                    decision: fail_closed_denial(format!(
                        "auditor config resolution failed (fail-closed): {err}"
                    )),
                    trace: Some(json!({ "config_error": err.to_string() })),
                };
                self.client.record_audit_event(&event).await?;
                return Ok(());
            }
        };

        handle_pre_task_audit(
            &self.client,
            &auditor_cfg,
            &self.secrets,
            problem_id,
            task_id,
            &view.spec,
            &task_spec,
        )
        .await
    }

    async fn kill_all_workers(&self, reason: &str) {
        let mut workers = self.active_workers.lock().await;
        for (task_id, tx) in workers.drain() {
            tracing::info!(task = %task_id.0, %reason, "terminating worker on shutdown");
            let _ = tx.send(reason.to_string());
        }
    }
}
