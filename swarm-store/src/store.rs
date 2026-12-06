// use std::future::Future;
//
// use swarm_core::{
//     config::{
//         effective::EffectiveWorkerConfig, host::HostProfile, policy::AdminPolicy,
//         primitives::HostProfileHash, resolver::ConfigError,
//     },
//     protocol::{NodeId, ProblemId, SseEvent, TaskId},
//     state::{ProblemAggregate, ProblemEvent},
// };
//
// use crate::errors::StoreError;
//
// /// Persisted outbox row returned *after* commit so `swarm-server` can push it to
// /// `tokio::sync::broadcast` with its monotonic SSE `id:` (`seq`).
// #[derive(Debug, Clone, PartialEq, Eq)]
// pub struct OutboxEnvelope {
//     pub seq: i64,
//     pub event: SseEvent,
// }
//
// #[derive(Debug)]
// pub enum WorkerClaimOutcome {
//     Claimed {
//         /// Boxed to keep enum size small (avoids `clippy::large_enum_variant`
//         /// and keeps async Future state machines compact).
//         effective_config: Box<EffectiveWorkerConfig>,
//         outbox: Vec<OutboxEnvelope>,
//     },
//     /// Latest AdminPolicy or HostProfile rejected the task; state machine has already
//     /// recorded the denial and enqueued a WakePlanner outbox event.
//     RejectedByPolicy {
//         error: ConfigError,
//         outbox: Vec<OutboxEnvelope>,
//     },
// }
//
// /// Persistence boundary for `swarm-server`.
// /// Uses `-> impl Future<...> + Send` so every future is safe inside `tokio::spawn`
// /// and Axum handlers while allowing normal `async fn` in implementations.
// pub trait SwarmStore: Send + Sync {
//     fn publish_policy(
//         &self,
//         policy: AdminPolicy,
//         created_by: &str,
//     ) -> impl Future<Output = Result<(AdminPolicy, OutboxEnvelope), StoreError>> + Send;
//
//     fn latest_policy(&self) -> impl Future<Output = Result<AdminPolicy, StoreError>> + Send;
//
//     fn register_node(
//         &self,
//         node_id: &NodeId,
//         profile: &HostProfile,
//     ) -> impl Future<Output = Result<HostProfileHash, StoreError>> + Send;
//
//     fn apply_problem_event(
//         &self,
//         problem_id: &ProblemId,
//         expected_revision: Option<u64>,
//         event: ProblemEvent,
//     ) -> impl Future<Output = Result<(ProblemAggregate, Vec<OutboxEnvelope>), StoreError>> + Send;
//
//     fn claim_worker_task(
//         &self,
//         problem_id: &ProblemId,
//         task_id: &TaskId,
//     ) -> impl Future<Output = Result<WorkerClaimOutcome, StoreError>> + Send;
//
//     fn outbox_since_for_node(
//         &self,
//         node_id: &NodeId,
//         last_seq: i64,
//         limit: i64,
//     ) -> impl Future<Output = Result<Vec<OutboxEnvelope>, StoreError>> + Send;
// }

use std::future::Future;

use serde_json::Value;

use swarm_core::{
    config::{
        effective::{EffectivePlannerConfig, EffectiveWorkerConfig},
        host::HostProfile,
        jobs::ProblemSpec,
        policy::AdminPolicy,
        primitives::{HostProfileHash, PolicyVersion, ToolCategory},
        resolver::ConfigError,
    },
    protocol::{AuditDecision, MessageId, NodeId, PlannerOutput, ProblemId, SseEvent, TaskId},
    state::{PlannerInboxItem, ProblemAggregate, ProblemEvent, TaskFailureReason},
};

use crate::errors::StoreError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxEnvelope {
    pub seq: i64,
    pub event: SseEvent,
}

#[derive(Debug)]
pub struct ClaimedPlannerTurn {
    pub problem_id: ProblemId,
    pub turn_number: u64,
    /// Boxed to keep async Future state machines compact.
    pub effective_config: Box<EffectivePlannerConfig>,
    pub inbox_batch: Vec<PlannerInboxItem>,
}

#[derive(Debug)]
pub struct PlannerTurnResult {
    pub aggregate: ProblemAggregate,
    pub created_task_ids: Vec<TaskId>,
    pub outbox: Vec<OutboxEnvelope>,
}

#[derive(Debug)]
pub enum WorkerClaimOutcome {
    Claimed {
        effective_config: Box<EffectiveWorkerConfig>,
        outbox: Vec<OutboxEnvelope>,
    },
    RejectedByPolicy {
        error: ConfigError,
        outbox: Vec<OutboxEnvelope>,
    },
}

#[derive(Debug, Clone)]
pub enum WorkerCompletion {
    Completed {
        output_text: String,
    },
    Failed {
        reason: TaskFailureReason,
        output_text: Option<String>,
        audit_trace: Option<Value>,
    },
    Cancelled {
        output_text: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditPhase {
    PreTask,
    RuntimeTool,
}

#[derive(Debug, Clone)]
pub struct NewAuditEvent {
    pub problem_id: ProblemId,
    pub task_id: TaskId,
    pub phase: AuditPhase,
    pub tool_category: Option<ToolCategory>,
    pub policy_version: PolicyVersion,
    pub host_profile_hash: HostProfileHash,
    pub decision: AuditDecision,
    pub trace: Option<Value>,
}

#[derive(Debug)]
pub struct AuditEventResult {
    pub audit_event_id: i64,
    /// Populated for `AuditPhase::PreTask` because pre-task audits atomically advance
    /// the task state (`Queued`/`Dispatched` or `Denied`). `None` for `RuntimeTool`.
    pub aggregate: Option<ProblemAggregate>,
    pub outbox: Vec<OutboxEnvelope>,
}

pub trait SwarmStore: Send + Sync {
    fn publish_policy(
        &self,
        policy: AdminPolicy,
        created_by: &str,
    ) -> impl Future<Output = Result<(AdminPolicy, OutboxEnvelope), StoreError>> + Send;

    fn latest_policy(&self) -> impl Future<Output = Result<AdminPolicy, StoreError>> + Send;

    fn register_node(
        &self,
        node_id: &NodeId,
        profile: &HostProfile,
    ) -> impl Future<Output = Result<HostProfileHash, StoreError>> + Send;

    fn create_problem(
        &self,
        target_node_id: &NodeId,
        created_by: &str,
        spec: ProblemSpec,
    ) -> impl Future<Output = Result<(ProblemAggregate, Vec<OutboxEnvelope>), StoreError>> + Send;

    fn claim_planner_turn(
        &self,
        problem_id: &ProblemId,
    ) -> impl Future<Output = Result<ClaimedPlannerTurn, StoreError>> + Send;

    fn complete_planner_turn(
        &self,
        problem_id: &ProblemId,
        turn_number: u64,
        output: PlannerOutput,
    ) -> impl Future<Output = Result<PlannerTurnResult, StoreError>> + Send;

    fn apply_problem_event(
        &self,
        problem_id: &ProblemId,
        expected_revision: Option<u64>,
        event: ProblemEvent,
    ) -> impl Future<Output = Result<(ProblemAggregate, Vec<OutboxEnvelope>), StoreError>> + Send;

    fn claim_worker_task(
        &self,
        problem_id: &ProblemId,
        task_id: &TaskId,
    ) -> impl Future<Output = Result<WorkerClaimOutcome, StoreError>> + Send;

    fn complete_worker_task(
        &self,
        problem_id: &ProblemId,
        task_id: &TaskId,
        completion: WorkerCompletion,
    ) -> impl Future<Output = Result<(ProblemAggregate, Vec<OutboxEnvelope>), StoreError>> + Send;

    fn submit_user_message(
        &self,
        problem_id: &ProblemId,
        body: String,
        expected_revision: Option<u64>,
    ) -> impl Future<Output = Result<(MessageId, ProblemAggregate, Vec<OutboxEnvelope>), StoreError>>
    + Send;

    fn record_audit_event(
        &self,
        event: NewAuditEvent,
    ) -> impl Future<Output = Result<AuditEventResult, StoreError>> + Send;

    fn outbox_since_for_node(
        &self,
        node_id: &NodeId,
        last_seq: i64,
        limit: i64,
    ) -> impl Future<Output = Result<Vec<OutboxEnvelope>, StoreError>> + Send;
}
