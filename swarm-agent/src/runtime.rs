use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::json;
use tokio::sync::{Mutex, Notify, RwLock, Semaphore, oneshot, watch};

use swarm_core::config::host::{HostProfile, HostSecrets};
use swarm_core::config::policy::AdminPolicy;
use swarm_core::config::primitives::HostProfileHash;
use swarm_core::config::resolver::resolve_auditor_config;
use swarm_core::protocol::{NodeId, ProblemId, SseEvent, TaskId};
use swarm_store::{AuditPhase, NewAuditEvent};

use crate::auditor::{
    AuditorClientCache, PreTaskAuditParams, fail_closed_denial, handle_pre_task_audit,
};
use crate::client::ControlPlaneClient;
use crate::errors::AgentError;
use crate::planner::run_planner_turn;
use crate::worker::run_worker_task;

const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_AUDITS: usize = 8;

struct PlannerSlot {
    generation: u64,
    kill_tx: Option<oneshot::Sender<String>>,
    rewake_pending: bool,
}

#[derive(Default)]
struct ActiveTasks {
    count: AtomicUsize,
    idle: Notify,
}

struct TaskPermit(Arc<ActiveTasks>);

impl ActiveTasks {
    fn acquire(self: &Arc<Self>) -> TaskPermit {
        self.count.fetch_add(1, Ordering::SeqCst);
        TaskPermit(Arc::clone(self))
    }

    async fn wait_for_zero(&self) {
        loop {
            let notified = self.idle.notified();
            if self.count.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    }
}

impl Drop for TaskPermit {
    fn drop(&mut self) {
        if self.0.count.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

#[derive(Clone)]
#[allow(clippy::type_complexity)]
pub struct NodeRuntime {
    node_id: NodeId,
    client: ControlPlaneClient,
    profile: Arc<HostProfile>,
    profile_hash: HostProfileHash,
    secrets: Arc<HostSecrets>,
    policy: Arc<RwLock<AdminPolicy>>,
    planner_generation: Arc<AtomicU64>,
    auditor_clients: Arc<AuditorClientCache>,
    audit_semaphore: Arc<Semaphore>,
    active_planners: Arc<Mutex<HashMap<ProblemId, PlannerSlot>>>,
    active_audits: Arc<Mutex<HashMap<TaskId, (ProblemId, oneshot::Sender<String>)>>>,
    active_workers: Arc<Mutex<HashMap<TaskId, oneshot::Sender<String>>>>,
    shutting_down: Arc<AtomicBool>,
    active_tasks: Arc<ActiveTasks>,
}

impl NodeRuntime {
    pub async fn bootstrap(
        server_url: String,
        server_mtls: bool,
        node_id: NodeId,
        profile: HostProfile,
        secrets: HostSecrets,
    ) -> Result<Self, AgentError> {
        let mtls_identity = server_mtls.then_some((&profile.identity, &secrets));
        let client = ControlPlaneClient::new(server_url, mtls_identity)?;
        let reg = client.register_node(&node_id, &profile).await?;
        let policy = client.latest_policy().await?;

        tracing::info!(
            node = %node_id.0,
            profile_hash = %reg.profile_hash.0,
            policy_version = policy.version.0,
            server_mtls,
            "registered swarm node with control plane"
        );

        Ok(Self {
            node_id,
            client,
            profile: Arc::new(profile),
            profile_hash: reg.profile_hash,
            secrets: Arc::new(secrets),
            policy: Arc::new(RwLock::new(policy)),
            planner_generation: Arc::new(AtomicU64::new(0)),
            active_planners: Arc::new(Mutex::new(HashMap::new())),
            active_audits: Arc::new(Mutex::new(HashMap::new())),
            active_workers: Arc::new(Mutex::new(HashMap::new())),
            shutting_down: Arc::new(AtomicBool::new(false)),
            active_tasks: Arc::new(ActiveTasks::default()),
            auditor_clients: Arc::new(AuditorClientCache::default()),
            audit_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_AUDITS)),
        })
    }

    /// Runs the resilient `Last-Event-ID` SSE loop until `shutdown` becomes `true`,
    /// then terminates and drains all active sandboxes cleanly.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) {
        if let Err(err) = self.client.reconcile_node(&self.node_id).await {
            tracing::warn!(error = %err, "startup node reconciliation failed");
        }

        let _last_event_id: i64 = match self.client.get_pending_work(&self.node_id).await {
            Ok(pending) => {
                tracing::info!(
                    node = %self.node_id.0,
                    outbox_head_seq = pending.outbox_head_seq,
                    pending_events = pending.events.len(),
                    "bootstrapped pending node work from control plane"
                );
                for ev in pending.events {
                    self.dispatch_event(ev).await;
                }
                pending.outbox_head_seq
            }
            Err(err) => {
                tracing::warn!(error = %err, "pending-work bootstrap failed; falling back to seq 0");
                0
            }
        };
        let mut backoff = Duration::from_secs(1);

        let mut last_event_id: i64 = match self.client.get_pending_work(&self.node_id).await {
            Ok(pending) => {
                // Re-sync policy after capturing outbox_head_seq so any PolicyUpdated
                // committed between bootstrap() and get_pending_work() is not skipped.
                match self.client.latest_policy().await {
                    Ok(latest) => {
                        let mut guard = self.policy.write().await;
                        if latest.version > guard.version {
                            *guard = latest;
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "startup policy refresh failed");
                    }
                }
                tracing::info!(
                    node = %self.node_id.0,
                    outbox_head_seq = pending.outbox_head_seq,
                    pending_events = pending.events.len(),
                    "bootstrapped pending node work from control plane"
                );
                for ev in pending.events {
                    self.dispatch_event(ev).await;
                }
                pending.outbox_head_seq
            }
            Err(err) => {
                tracing::warn!(error = %err, "pending-work bootstrap failed; falling back to seq 0");
                0
            }
        };

        'outer: loop {
            if *shutdown.borrow_and_update() {
                break;
            }

            tracing::info!(
                node = %self.node_id.0,
                last_event_id,
                "connecting to control-plane SSE stream"
            );

            let stream_res = tokio::select! {
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow_and_update() {
                        break 'outer;
                    }
                    continue;
                }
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
                        res = shutdown.changed() => {
                            if res.is_err() || *shutdown.borrow_and_update() {
                                break 'outer;
                            }
                        }
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            };

            loop {
                if *shutdown.borrow_and_update() {
                    break 'outer;
                }

                let next = tokio::select! {
                    res = shutdown.changed() => {
                        if res.is_err() || *shutdown.borrow_and_update() {
                            break 'outer;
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

        self.shutdown_and_drain("node shutting down").await;
    }

    async fn dispatch_event(&self, event: SseEvent) {
        match event {
            SseEvent::PolicyUpdated { version } => {
                if self.policy.read().await.version >= version {
                    return;
                }
                // Refresh inline so any subsequent Audit/Dispatch in the same batch sees the new policy.
                match self.client.latest_policy().await {
                    Ok(latest) => {
                        let mut guard = self.policy.write().await;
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
            }
            SseEvent::WakePlanner {
                problem_id,
                target_node_id,
                ..
            } => {
                if target_node_id != self.node_id {
                    return;
                }
                let generation = self.planner_generation.fetch_add(1, Ordering::Relaxed);
                let (kill_tx, mut kill_rx) = oneshot::channel();
                {
                    let mut active = self.active_planners.lock().await;
                    if let Some(slot) = active.get_mut(&problem_id) {
                        slot.rewake_pending = true;
                        return;
                    }
                    active.insert(
                        problem_id.clone(),
                        PlannerSlot {
                            generation,
                            kill_tx: Some(kill_tx),
                            rewake_pending: false,
                        },
                    );
                }

                let rt = self.clone();
                let permit = self.active_tasks.acquire();
                tokio::spawn(async move {
                    let _permit = permit;
                    loop {
                        let res =
                            run_planner_turn(&rt.client, &rt.secrets, &problem_id, Some(kill_rx))
                                .await;
                        if let Err(err) = res {
                            tracing::error!(
                                problem = %problem_id.0,
                                error = %err,
                                "planner task error"
                            );
                        }

                        let mut active = rt.active_planners.lock().await;
                        if rt.shutting_down.load(Ordering::SeqCst) {
                            if active
                                .get(&problem_id)
                                .is_some_and(|s| s.generation == generation)
                            {
                                active.remove(&problem_id);
                            }
                            break;
                        }
                        match active.get_mut(&problem_id) {
                            Some(slot) if slot.generation == generation && slot.rewake_pending => {
                                slot.rewake_pending = false;
                                let (next_tx, next_rx) = oneshot::channel();
                                slot.kill_tx = Some(next_tx);
                                kill_rx = next_rx;
                            }
                            Some(slot) if slot.generation == generation => {
                                active.remove(&problem_id);
                                break;
                            }
                            _ => {
                                // Superseded by KillPlanner + a newer WakePlanner; leave the new slot intact.
                                break;
                            }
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
                let (kill_tx, mut kill_rx) = oneshot::channel();
                {
                    let mut audits = self.active_audits.lock().await;
                    if audits.contains_key(&task_id) {
                        return;
                    }
                    audits.insert(task_id.clone(), (problem_id.clone(), kill_tx));
                }

                let rt = self.clone();
                let permit = self.active_tasks.acquire();
                tokio::spawn(async move {
                    let _permit = permit;

                    let _audit_permit = tokio::select! {
                        biased;
                        reason = &mut kill_rx => {
                            tracing::info!(
                                problem = %problem_id.0,
                                task = %task_id.0,
                                reason = %reason.unwrap_or_else(|_| "audit cancelled".into()),
                                "pre-task audit cancelled while waiting for semaphore"
                            );
                            rt.active_audits.lock().await.remove(&task_id);
                            return;
                        }
                        res = rt.audit_semaphore.acquire() => match res {
                            Ok(p) => p,
                            Err(_) => {
                                rt.active_audits.lock().await.remove(&task_id);
                                return;
                            }
                        }
                    };

                    if let Err(err) = rt.run_pre_task_audit(&problem_id, &task_id, kill_rx).await {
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
                        return;
                    }
                    workers.insert(task_id.clone(), kill_tx);
                }

                let rt = self.clone();
                let permit = self.active_tasks.acquire();
                tokio::spawn(async move {
                    let _permit = permit;
                    let policy_snapshot = rt.policy.read().await.clone();
                    let profile = rt.profile.clone();
                    let hash = rt.profile_hash.clone();

                    let res = run_worker_task(
                        &rt.client,
                        &rt.secrets,
                        rt.auditor_clients.clone(),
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
                let killed_audit = if let Some((_, kill_tx)) =
                    self.active_audits.lock().await.remove(&task_id)
                {
                    tracing::info!(task = %task_id.0, %reason, "cancelling active pre-task audit");
                    let _ = kill_tx.send(reason.clone());
                    true
                } else {
                    false
                };

                if let Some(kill_tx) = self.active_workers.lock().await.remove(&task_id) {
                    tracing::info!(task = %task_id.0, %reason, "killing active worker process group");
                    let _ = kill_tx.send(reason);
                } else if !killed_audit {
                    let client = self.client.clone();
                    let permit = self.active_tasks.acquire();
                    tokio::spawn(async move {
                        let _permit = permit;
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
            SseEvent::KillPlanner {
                problem_id,
                target_node_id,
                reason,
            } => {
                if target_node_id != self.node_id {
                    return;
                }
                if let Some(mut slot) = self.active_planners.lock().await.remove(&problem_id) {
                    slot.rewake_pending = false;
                    if let Some(kill_tx) = slot.kill_tx.take() {
                        tracing::info!(problem = %problem_id.0, %reason, "killing active planner process group");
                        let _ = kill_tx.send(reason.clone());
                    }
                }
                // Also cancel any in-flight pre-task audits belonging to this problem
                let audit_killers: Vec<(TaskId, oneshot::Sender<String>)> = {
                    let mut audits = self.active_audits.lock().await;
                    let matching: Vec<TaskId> = audits
                        .iter()
                        .filter(|(_, (pid, _))| pid == &problem_id)
                        .map(|(tid, _)| tid.clone())
                        .collect();
                    matching
                        .into_iter()
                        .filter_map(|tid| audits.remove(&tid).map(|(_, tx)| (tid, tx)))
                        .collect()
                };
                for (tid, tx) in audit_killers {
                    tracing::info!(
                        problem = %problem_id.0,
                        task = %tid.0,
                        %reason,
                        "cancelling pre-task audit for cancelled problem"
                    );
                    let _ = tx.send(reason.clone());
                }
            }
        }
    }

    async fn run_pre_task_audit(
        &self,
        problem_id: &ProblemId,
        task_id: &TaskId,
        kill_rx: oneshot::Receiver<String>,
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
            PreTaskAuditParams {
                client: &self.client,
                http_cache: &self.auditor_clients,
                auditor_cfg: &auditor_cfg,
                secrets: &self.secrets,
                problem_id,
                task_id,
                problem_spec: &view.spec,
                task_spec: &task_spec,
            },
            Some(kill_rx),
        )
        .await
    }

    async fn shutdown_and_drain(&self, reason: &str) {
        self.shutting_down.store(true, Ordering::SeqCst);

        {
            let mut planners = self.active_planners.lock().await;
            for (problem_id, slot) in planners.drain() {
                if let Some(tx) = slot.kill_tx {
                    tracing::info!(problem = %problem_id.0, %reason, "terminating planner on shutdown");
                    let _ = tx.send(reason.to_string());
                }
            }
        }
        {
            let mut audits = self.active_audits.lock().await;
            for (task_id, (_, tx)) in audits.drain() {
                tracing::info!(task = %task_id.0, %reason, "terminating pre-task audit on shutdown");
                let _ = tx.send(reason.to_string());
            }
        }
        {
            let mut workers = self.active_workers.lock().await;
            for (task_id, tx) in workers.drain() {
                tracing::info!(task = %task_id.0, %reason, "terminating worker on shutdown");
                let _ = tx.send(reason.to_string());
            }
        }

        if tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, self.active_tasks.wait_for_zero())
            .await
            .is_err()
        {
            tracing::warn!(
                remaining = self.active_tasks.count.load(Ordering::SeqCst),
                "timed out waiting for active tasks to drain on shutdown"
            );
        }
    }
}
