use std::future::Future;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use swarm_core::{
    config::{
        effective::{EffectivePlannerConfig, EffectiveWorkerConfig},
        host::HostProfile,
        policy::AdminPolicy,
        primitives::{AgentRole, HostProfileHash, ModelId, PolicyVersion, ToolCategory},
        turns::{ProblemSpec, TaskSpec},
    },
    protocol::{
        AuditDecision, MessageId, NodeId, PlannerOutput, ProblemId, SseEvent, TaskId, TokenUsage,
    },
    state::{PlannerInboxItem, ProblemAggregate, ProblemEvent, TaskFailureReason, TaskState},
};

use crate::errors::StoreError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxEnvelope {
    pub seq: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_node_id: Option<NodeId>,
    pub event: SseEvent,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ClaimedPlannerTurn {
    pub problem_id: ProblemId,
    pub turn_number: u64,
    /// Boxed to keep async Future state machines compact.
    pub effective_config: Box<EffectivePlannerConfig>,
    pub inbox_batch: Vec<PlannerInboxItem>,
    #[serde(default, skip_serializing)]
    pub outbox: Vec<OutboxEnvelope>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PlannerTurnResult {
    pub aggregate: ProblemAggregate,
    pub created_task_ids: Vec<TaskId>,
    #[serde(default, skip_serializing)]
    pub outbox: Vec<OutboxEnvelope>,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum WorkerClaimOutcome {
    Claimed {
        effective_config: Box<EffectiveWorkerConfig>,
        #[serde(default, skip_serializing)]
        outbox: Vec<OutboxEnvelope>,
    },
    RejectedByPolicy {
        error: String,
        #[serde(default, skip_serializing)]
        outbox: Vec<OutboxEnvelope>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WorkerCompletion {
    Completed {
        output_text: String,
        #[serde(default)]
        usage: Option<TokenUsage>,
    },
    Failed {
        reason: TaskFailureReason,
        output_text: Option<String>,
        audit_trace: Option<Value>,
        #[serde(default)]
        usage: Option<TokenUsage>,
    },
    Cancelled {
        output_text: Option<String>,
        #[serde(default)]
        usage: Option<TokenUsage>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditPhase {
    PreTask,
    RuntimeTool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewAuditEvent {
    pub problem_id: ProblemId,
    pub task_id: TaskId,
    pub phase: AuditPhase,
    pub tool_category: Option<ToolCategory>,
    pub policy_version: PolicyVersion,
    pub host_profile_hash: HostProfileHash,
    pub decision: AuditDecision,
    pub trace: Option<Value>,
    #[serde(default)]
    pub model: Option<ModelId>,
    #[serde(default)]
    pub usage: Option<TokenUsage>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuditEventResult {
    pub audit_event_id: i64,
    /// Populated for `AuditPhase::PreTask` because pre-task audits atomically advance
    /// the task state (`Queued`/`Dispatched` or `Denied`). `None` for `RuntimeTool`.
    pub aggregate: Option<ProblemAggregate>,
    #[serde(default, skip_serializing)]
    pub outbox: Vec<OutboxEnvelope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingNodeWork {
    pub outbox_head_seq: i64,
    pub events: Vec<SseEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVersionSummary {
    pub version: PolicyVersion,
    pub created_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollaboratorRecord {
    pub user_email: String,
    pub added_by: String,
    pub added_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProblemAccessInfo {
    pub target_node_id: NodeId,
    pub node_owner_email: String,
    pub created_by: String,
    pub collaborators: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsageQuery {
    pub user_email: Option<String>,
    pub model: Option<String>,
    pub role: Option<AgentRole>,
    pub problem_id: Option<ProblemId>,
    pub task_id: Option<TaskId>,
    pub since: Option<String>,
    pub until: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageBreakdownRow {
    pub key: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
    pub calls: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UsageReport {
    pub total: TokenUsage,
    pub total_calls: u64,
    pub by_user: Vec<UsageBreakdownRow>,
    pub by_model: Vec<UsageBreakdownRow>,
    pub by_role: Vec<UsageBreakdownRow>,
    pub by_problem: Vec<UsageBreakdownRow>,
    pub by_task: Vec<UsageBreakdownRow>,
}

pub trait SwarmStore: Send + Sync {
    /*** Policy Methods ***/
    fn publish_policy(
        &self,
        policy: AdminPolicy,
        created_by: &str,
        expected_version: Option<u64>,
    ) -> impl Future<Output = Result<(AdminPolicy, OutboxEnvelope), StoreError>> + Send;

    fn latest_policy(&self) -> impl Future<Output = Result<AdminPolicy, StoreError>> + Send;

    fn list_policy_versions(
        &self,
        limit: i64,
    ) -> impl Future<Output = Result<Vec<PolicyVersionSummary>, StoreError>> + Send;

    fn get_policy_version(
        &self,
        version: PolicyVersion,
    ) -> impl Future<Output = Result<AdminPolicy, StoreError>> + Send;

    fn rollback_policy(
        &self,
        target_version: PolicyVersion,
        created_by: &str,
        expected_version: Option<u64>,
    ) -> impl Future<Output = Result<(AdminPolicy, OutboxEnvelope), StoreError>> + Send;

    /*** Node Methods ***/
    fn register_node(
        &self,
        node_id: &NodeId,
        owner_email: &str,
        profile: &HostProfile,
    ) -> impl Future<Output = Result<HostProfileHash, StoreError>> + Send;

    fn outbox_since_for_node(
        &self,
        node_id: &NodeId,
        last_seq: i64,
        limit: i64,
        include_problem_updates: bool,
    ) -> impl Future<Output = Result<Vec<OutboxEnvelope>, StoreError>> + Send;

    fn list_nodes(
        &self,
        owner_email: Option<&str>,
    ) -> impl Future<Output = Result<Vec<NodeSummary>, StoreError>> + Send;

    fn node_owner_email(
        &self,
        node_id: &NodeId,
    ) -> impl Future<Output = Result<Option<String>, StoreError>> + Send;

    fn reconcile_node_on_startup(
        &self,
        node_id: &NodeId,
    ) -> impl Future<Output = Result<Vec<OutboxEnvelope>, StoreError>> + Send;

    fn pending_work_for_node(
        &self,
        node_id: &NodeId,
    ) -> impl Future<Output = Result<PendingNodeWork, StoreError>> + Send;

    fn problem_target_node(
        &self,
        problem_id: &ProblemId,
    ) -> impl Future<Output = Result<NodeId, StoreError>> + Send;

    /*** User-facing Methods ***/
    fn create_problem(
        &self,
        target_node_id: &NodeId,
        created_by: &str,
        spec: ProblemSpec,
    ) -> impl Future<Output = Result<(ProblemAggregate, Vec<OutboxEnvelope>), StoreError>> + Send;

    fn submit_user_message(
        &self,
        problem_id: &ProblemId,
        sender_email: Option<String>,
        body: String,
        expected_revision: Option<u64>,
    ) -> impl Future<Output = Result<(MessageId, ProblemAggregate, Vec<OutboxEnvelope>), StoreError>>
    + Send;

    fn list_problems(
        &self,
        limit: i64,
        owner_email: Option<&str>,
    ) -> impl Future<Output = Result<Vec<ProblemSummary>, StoreError>> + Send;

    fn get_problem_view(
        &self,
        problem_id: &ProblemId,
    ) -> impl Future<Output = Result<ProblemDetailView, StoreError>> + Send;

    fn list_collaborators(
        &self,
        problem_id: &ProblemId,
    ) -> impl Future<Output = Result<Vec<CollaboratorRecord>, StoreError>> + Send;

    fn add_collaborator(
        &self,
        problem_id: &ProblemId,
        user_email: &str,
        added_by: &str,
    ) -> impl Future<Output = Result<Vec<CollaboratorRecord>, StoreError>> + Send;

    fn remove_collaborator(
        &self,
        problem_id: &ProblemId,
        user_email: &str,
    ) -> impl Future<Output = Result<Vec<CollaboratorRecord>, StoreError>> + Send;

    /*** Agent-facing Methods ***/
    fn claim_planner_turn(
        &self,
        problem_id: &ProblemId,
    ) -> impl Future<Output = Result<ClaimedPlannerTurn, StoreError>> + Send;

    fn complete_planner_turn(
        &self,
        problem_id: &ProblemId,
        turn_number: u64,
        output: PlannerOutput,
        usage: Option<TokenUsage>,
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

    fn record_audit_event(
        &self,
        event: NewAuditEvent,
    ) -> impl Future<Output = Result<AuditEventResult, StoreError>> + Send;

    fn fail_planner_turn(
        &self,
        problem_id: &ProblemId,
        turn_number: u64,
        error: String,
        usage: Option<TokenUsage>,
    ) -> impl Future<Output = Result<(ProblemAggregate, Vec<OutboxEnvelope>), StoreError>> + Send;

    fn get_task_spec(
        &self,
        problem_id: &ProblemId,
        task_id: &TaskId,
    ) -> impl Future<Output = Result<TaskSpec, StoreError>> + Send;

    fn prune_outbox(
        &self,
        keep_latest_rows: i64,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    fn query_usage(
        &self,
        query: &UsageQuery,
    ) -> impl Future<Output = Result<UsageReport, StoreError>> + Send;

    fn problem_access_info(
        &self,
        problem_id: &ProblemId,
    ) -> impl Future<Output = Result<ProblemAccessInfo, StoreError>> + Send;

    fn problem_revision(
        &self,
        problem_id: &ProblemId,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    fn get_task_context(
        &self,
        problem_id: &ProblemId,
        task_id: &TaskId,
    ) -> impl Future<Output = Result<TaskExecutionContext, StoreError>> + Send;

    fn get_planner_turn_context(
        &self,
        problem_id: &ProblemId,
        turn_number: u64,
        cold_start: bool,
        message_limit: usize,
        task_limit: usize,
    ) -> impl Future<Output = Result<PlannerTurnContext, StoreError>> + Send;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSummary {
    pub node_id: NodeId,
    pub username: String,
    pub hostname: String,
    pub profile_hash: HostProfileHash,
    /// Non-secret host profile (harnesses, MCP servers, local models) for UI forms & routing.
    pub profile: HostProfile,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemSummary {
    pub problem_id: ProblemId,
    pub target_node_id: NodeId,
    pub created_by: String,
    pub status: String,
    pub planner_status: String,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemMessageRecord {
    pub message_id: MessageId,
    pub sender: String,
    #[serde(default)]
    pub sender_email: Option<String>,
    pub blocking: bool,
    pub body: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskView {
    pub task_id: TaskId,
    pub spec: TaskSpec,
    pub state: String,
    pub output: Option<String>,
    #[serde(default)]
    pub worker_usage: TokenUsage,
    #[serde(default)]
    pub audit_usage: TokenUsage,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEventRecord {
    pub id: i64,
    pub task_id: TaskId,
    pub phase: AuditPhase,
    pub tool_category: Option<ToolCategory>,
    pub approved: bool,
    pub reason: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemDetailView {
    pub problem_id: ProblemId,
    pub target_node_id: NodeId,
    pub created_by: String,
    pub spec: ProblemSpec,
    pub aggregate: ProblemAggregate,
    pub messages: Vec<ProblemMessageRecord>,
    pub tasks: Vec<TaskView>,
    pub audit_events: Vec<AuditEventRecord>,
    #[serde(default)]
    pub collaborators: Vec<CollaboratorRecord>,
    #[serde(default)]
    pub usage_total: TokenUsage,
    #[serde(default)]
    pub usage_by_role: Vec<UsageBreakdownRow>,
    #[serde(default)]
    pub usage_by_model: Vec<UsageBreakdownRow>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskExecutionContext {
    pub problem_spec: ProblemSpec,
    pub task_spec: TaskSpec,
    pub task_state: TaskState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannerTurnContext {
    pub spec: ProblemSpec,
    pub messages: Vec<ProblemMessageRecord>,
    pub tasks: Vec<TaskView>,
}
