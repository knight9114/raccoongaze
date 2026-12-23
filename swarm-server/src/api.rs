use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{Method, StatusCode},
    middleware,
    routing::{delete, get, post, put},
};
use serde::{Deserialize, Serialize};

use swarm_core::{
    config::{
        host::HostProfile,
        policy::AdminPolicy,
        primitives::{AgentRole, HostProfileHash, PolicyVersion},
        turns::{ProblemSpec, TaskSpec},
    },
    protocol::{MessageId, NodeId, PlannerOutput, ProblemId, TaskId, TokenUsage},
    state::{ProblemAggregate, ProblemEvent},
};
use swarm_store::{PlannerTurnContext, TaskExecutionContext, store::{
    AuditEventResult, ClaimedPlannerTurn, PendingNodeWork, PlannerTurnResult,
}};
use swarm_store::{
    CollaboratorRecord, NewAuditEvent, NodeSummary, PolicyVersionSummary, ProblemDetailView,
    ProblemSummary, SwarmStore, UsageQuery, UsageReport, WorkerClaimOutcome, WorkerCompletion,
};

use crate::{
    errors::ApiError,
    sse::node_events_sse,
    state::AppState,
    tls::{
        AuthenticatedClient, ensure_admin_user, ensure_can_register_node,
        ensure_email_allowed_by_policy, ensure_node_owner, ensure_problem_access,
        ensure_problem_manager, ensure_user_allowed,
    },
};

pub fn api_router<S: SwarmStore + Clone + 'static>(state: AppState<S>) -> Router<AppState<S>> {
    let protected = Router::new()
        .route("/policy/latest", get(get_latest_policy::<S>))
        .route("/policy/history", get(list_policy_versions::<S>))
        .route("/policy/{version}", get(get_policy_version::<S>))
        .route("/policy/{version}/rollback", post(rollback_policy::<S>))
        .route("/policy", post(publish_policy::<S>))
        .route("/nodes", get(list_nodes::<S>))
        .route("/nodes/{node_id}", put(register_node::<S>))
        .route("/nodes/{node_id}/events", get(node_events_sse::<S>))
        .route("/nodes/{node_id}/pending-work", get(node_pending_work::<S>))
        .route("/nodes/{node_id}/reconcile", post(reconcile_node::<S>))
        .route(
            "/problems",
            get(list_problems::<S>).post(create_problem::<S>),
        )
        .route("/problems/{problem_id}", get(get_problem_view::<S>))
        .route("/problems/{problem_id}/messages", post(submit_message::<S>))
        .route("/problems/{problem_id}/cancel", post(cancel_problem::<S>))
        .route(
            "/problems/{problem_id}/planner/claim",
            post(claim_planner_turn::<S>),
        )
        .route(
            "/problems/{problem_id}/planner/turns/{turn}/complete",
            post(complete_planner_turn::<S>),
        )
        .route(
            "/problems/{problem_id}/planner/turns/{turn}/fail",
            post(fail_planner_turn::<S>),
        )
        .route(
            "/problems/{problem_id}/tasks/{task_id}/spec",
            get(get_task_spec::<S>),
        )
        .route(
            "/problems/{problem_id}/tasks/{task_id}/claim",
            post(claim_worker_task::<S>),
        )
        .route(
            "/problems/{problem_id}/tasks/{task_id}/complete",
            post(complete_worker_task::<S>),
        )
        .route(
            "/problems/{problem_id}/tasks/{task_id}/audit",
            post(record_audit_event::<S>),
        )
        .route(
            "/problems/{problem_id}/tasks/{task_id}/cancel",
            post(cancel_task::<S>),
        )
        .route(
            "/problems/{problem_id}/collaborators",
            get(list_collaborators::<S>).post(add_collaborator::<S>),
        )
        .route(
            "/problems/{problem_id}/collaborators/{email}",
            delete(remove_collaborator::<S>),
        )
        .route(
            "/problems/{problem_id}/planner/turns/{turn}/context",
            get(get_planner_turn_context::<S>),
        )
        .route(
            "/problems/{problem_id}/tasks/{task_id}/context",
            get(get_task_context::<S>),
        )
        .route("/usage", get(get_usage_report::<S>))
        .route_layer(middleware::from_fn_with_state(
            state,
            require_allowed_user_mw::<S>,
        ))
        .route_layer(middleware::from_fn(api_csrf_guard_mw));

    Router::new()
        .route("/health", get(|| async { StatusCode::OK }))
        .merge(protected)
}

#[derive(Deserialize)]
pub struct ListProblemsQuery {
    pub limit: Option<i64>,
}

#[derive(Serialize)]
pub struct RegisterNodeResponse {
    pub node_id: NodeId,
    pub profile_hash: HostProfileHash,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateProblemRequest {
    pub target_node_id: NodeId,
    pub created_by: String,
    pub spec: ProblemSpec,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitMessageRequest {
    pub body: String,
    #[serde(default)]
    pub expected_revision: Option<u64>,
}

#[derive(Serialize)]
pub struct SubmitMessageResponse {
    pub message_id: MessageId,
    pub aggregate: ProblemAggregate,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CancelProblemRequest {
    pub expected_revision: Option<u64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum CompletePlannerTurnRequest {
    WithUsage {
        output: PlannerOutput,
        #[serde(default)]
        usage: Option<TokenUsage>,
    },
    Legacy(PlannerOutput),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailPlannerTurnRequest {
    pub error: String,
    #[serde(default)]
    pub usage: Option<TokenUsage>,
}

#[derive(Default, Deserialize)]
pub struct UsageQueryParams {
    pub user_email: Option<String>,
    pub model: Option<String>,
    pub role: Option<String>,
    pub problem_id: Option<String>,
    pub task_id: Option<String>,
    pub since: Option<String>,
    pub until: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollaboratorRequest {
    pub email: String,
}

async fn get_latest_policy<S: SwarmStore>(
    State(state): State<AppState<S>>,
) -> Result<Json<AdminPolicy>, ApiError> {
    Ok(Json(state.store.latest_policy().await?))
}

async fn list_nodes<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
) -> Result<Json<Vec<NodeSummary>>, ApiError> {
    let owner_filter = if ensure_admin_user(&state.store, &client).await.is_ok() {
        None
    } else {
        Some(client.email.trim().to_ascii_lowercase())
    };
    Ok(Json(state.store.list_nodes(owner_filter.as_deref()).await?))
}

async fn register_node<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(node_id): Path<NodeId>,
    Json(profile): Json<HostProfile>,
) -> Result<Json<RegisterNodeResponse>, ApiError> {
    require_identifier("node_id", &node_id.0)?;
    require_identifier("username", &profile.username)?;
    require_identifier("hostname", &profile.hostname)?;

    let owner_email = ensure_can_register_node(&state.store, &client, &node_id).await?;
    let profile_hash = state
        .store
        .register_node(&node_id, &owner_email, &profile)
        .await?;
    Ok(Json(RegisterNodeResponse {
        node_id,
        profile_hash,
    }))
}

async fn list_problems<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Query(query): Query<ListProblemsQuery>,
) -> Result<Json<Vec<ProblemSummary>>, ApiError> {
    let owner_filter = if ensure_admin_user(&state.store, &client).await.is_ok() {
        None
    } else {
        Some(client.email.trim().to_ascii_lowercase())
    };
    let limit = query.limit.unwrap_or(50);
    Ok(Json(
        state
            .store
            .list_problems(limit, owner_filter.as_deref())
            .await?,
    ))
}

async fn create_problem<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Json(req): Json<CreateProblemRequest>,
) -> Result<(StatusCode, Json<ProblemAggregate>), ApiError> {
    ensure_node_owner(&state.store, &client, &req.target_node_id).await?;
    let actor = ensure_user_allowed(&state.store, &client).await?;
    require_identifier("target_node_id", &req.target_node_id.0)?;
    require_non_empty("created_by", &req.created_by)?;
    require_non_empty("spec.statement", &req.spec.statement)?;

    let (agg, outbox) = state
        .store
        .create_problem(&req.target_node_id, &actor, req.spec)
        .await?;
    state.hub.publish_all(outbox);
    Ok((StatusCode::CREATED, Json(agg)))
}

async fn claim_planner_turn<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
) -> Result<Json<ClaimedPlannerTurn>, ApiError> {
    let target_node_id = state.store.problem_target_node(&problem_id).await?;
    ensure_node_owner(&state.store, &client, &target_node_id).await?;
    let mut claimed = state.store.claim_planner_turn(&problem_id).await?;
    state.hub.publish_all(std::mem::take(&mut claimed.outbox));
    Ok(Json(claimed))
}

async fn complete_planner_turn<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path((problem_id, turn)): Path<(ProblemId, u64)>,
    Json(req): Json<CompletePlannerTurnRequest>,
) -> Result<Json<PlannerTurnResult>, ApiError> {
    let target_node_id = state.store.problem_target_node(&problem_id).await?;
    ensure_node_owner(&state.store, &client, &target_node_id).await?;
    let (output, usage) = match req {
        CompletePlannerTurnRequest::WithUsage { output, usage } => (output, usage),
        CompletePlannerTurnRequest::Legacy(output) => (output, None),
    };
    let mut res = state
        .store
        .complete_planner_turn(&problem_id, turn, output, usage)
        .await?;
    state.hub.publish_all(std::mem::take(&mut res.outbox));
    Ok(Json(res))
}

async fn fail_planner_turn<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path((problem_id, turn)): Path<(ProblemId, u64)>,
    Json(req): Json<FailPlannerTurnRequest>,
) -> Result<Json<ProblemAggregate>, ApiError> {
    let target_node_id = state.store.problem_target_node(&problem_id).await?;
    ensure_node_owner(&state.store, &client, &target_node_id).await?;
    require_non_empty("error", &req.error)?;
    let (agg, outbox) = state
        .store
        .fail_planner_turn(&problem_id, turn, req.error, req.usage)
        .await?;
    state.hub.publish_all(outbox);
    Ok(Json(agg))
}

async fn get_usage_report<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Query(params): Query<UsageQueryParams>,
) -> Result<Json<UsageReport>, ApiError> {
    let caller = client.email.trim().to_ascii_lowercase();
    let is_admin = ensure_admin_user(&state.store, &client).await.is_ok();

    let requested_user = clean_opt(params.user_email);
    let effective_user = if is_admin {
        requested_user
    } else if let Some(ref req_u) = requested_user
        && !req_u.eq_ignore_ascii_case(&caller)
    {
        return Err(ApiError::Forbidden(
            "non-admin users may only query their own token usage".into(),
        ));
    } else {
        Some(caller)
    };

    let role = match clean_opt(params.role).as_deref() {
        None => None,
        Some("planner") => Some(AgentRole::Planner),
        Some("worker") => Some(AgentRole::Worker),
        Some("auditor") => Some(AgentRole::Auditor),
        Some(other) => {
            return Err(ApiError::BadRequest(format!(
                "invalid role '{other}' (expected planner, worker, or auditor)"
            )));
        }
    };

    let query = UsageQuery {
        user_email: effective_user,
        model: clean_opt(params.model),
        role,
        problem_id: clean_opt(params.problem_id).map(ProblemId),
        task_id: clean_opt(params.task_id).map(TaskId),
        since: clean_opt(params.since),
        until: clean_opt(params.until),
        limit: params.limit,
    };

    Ok(Json(state.store.query_usage(&query).await?))
}

fn clean_opt(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

async fn claim_worker_task<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path((problem_id, task_id)): Path<(ProblemId, TaskId)>,
) -> Result<Json<WorkerClaimOutcome>, ApiError> {
    let target_node_id = state.store.problem_target_node(&problem_id).await?;
    ensure_node_owner(&state.store, &client, &target_node_id).await?;
    let mut outcome = state.store.claim_worker_task(&problem_id, &task_id).await?;
    match &mut outcome {
        WorkerClaimOutcome::Claimed { outbox, .. }
        | WorkerClaimOutcome::RejectedByPolicy { outbox, .. } => {
            state.hub.publish_all(std::mem::take(outbox));
        }
    }
    Ok(Json(outcome))
}

async fn complete_worker_task<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path((problem_id, task_id)): Path<(ProblemId, TaskId)>,
    Json(completion): Json<WorkerCompletion>,
) -> Result<Json<ProblemAggregate>, ApiError> {
    let target_node_id = state.store.problem_target_node(&problem_id).await?;
    ensure_node_owner(&state.store, &client, &target_node_id).await?;
    let (agg, outbox) = state
        .store
        .complete_worker_task(&problem_id, &task_id, completion)
        .await?;
    state.hub.publish_all(outbox);
    Ok(Json(agg))
}

async fn record_audit_event<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path((problem_id, task_id)): Path<(ProblemId, TaskId)>,
    Json(mut event): Json<NewAuditEvent>,
) -> Result<Json<AuditEventResult>, ApiError> {
    let target_node_id = state.store.problem_target_node(&problem_id).await?;
    ensure_node_owner(&state.store, &client, &target_node_id).await?;

    if !event.problem_id.0.is_empty() && event.problem_id != problem_id {
        return Err(ApiError::BadRequest(format!(
            "body problem_id '{}' does not match path '{}'",
            event.problem_id, problem_id
        )));
    }
    if !event.task_id.0.is_empty() && event.task_id != task_id {
        return Err(ApiError::BadRequest(format!(
            "body task_id '{}' does not match path '{}'",
            event.task_id, task_id
        )));
    }
    event.problem_id = problem_id;
    event.task_id = task_id;

    let mut res = state.store.record_audit_event(event).await?;
    state.hub.publish_all(std::mem::take(&mut res.outbox));
    Ok(Json(res))
}

fn require_non_empty(field: &str, value: &str) -> Result<(), ApiError> {
    if value.trim().is_empty() {
        return Err(ApiError::BadRequest(format!("{field} must not be empty")));
    }
    Ok(())
}

fn require_identifier(field: &str, value: &str) -> Result<(), ApiError> {
    if value.is_empty()
        || value.chars().any(|c| {
            matches!(c, '/' | '\\' | '?' | '#' | '%') || c.is_whitespace() || c.is_control()
        })
    {
        return Err(ApiError::BadRequest(format!("invalid {field} '{value}'")));
    }
    Ok(())
}

async fn require_allowed_user_mw<S: SwarmStore>(
    State(state): State<AppState<S>>,
    client: Option<Extension<AuthenticatedClient>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, ApiError> {
    let Extension(client) = client
        .ok_or_else(|| ApiError::Forbidden("mTLS client certificate identity required".into()))?;
    let _ = crate::tls::ensure_user_allowed(&state.store, &client).await?;
    Ok(next.run(req).await)
}

async fn node_pending_work<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(node_id): Path<NodeId>,
) -> Result<Json<PendingNodeWork>, ApiError> {
    ensure_node_owner(&state.store, &client, &node_id).await?;
    Ok(Json(state.store.pending_work_for_node(&node_id).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishPolicyRequest {
    pub policy: AdminPolicy,
    /// Accepted for backwards compatibility; ignored in favor of the mTLS client email.
    #[serde(default)]
    pub created_by: Option<String>,
    #[serde(default)]
    pub expected_version: Option<u64>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RollbackPolicyRequest {
    pub expected_version: Option<u64>,
}

#[derive(Deserialize)]
pub struct ListPolicyHistoryQuery {
    pub limit: Option<i64>,
}

async fn publish_policy<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Json(req): Json<PublishPolicyRequest>,
) -> Result<(StatusCode, Json<AdminPolicy>), ApiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let next_admins = swarm_core::config::resolver::resolve_set(
        "access.admin_users",
        req.policy.version,
        &req.policy.access.admin_users,
        None,
    )
    .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    if next_admins.is_empty() {
        return Err(ApiError::BadRequest(
            "admin_users must contain at least one admin identity".into(),
        ));
    }

    let (policy, envelope) = state
        .store
        .publish_policy(req.policy, &actor, req.expected_version)
        .await?;
    state.hub.publish(envelope);
    Ok((StatusCode::CREATED, Json(policy)))
}

async fn list_policy_versions<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Query(query): Query<ListPolicyHistoryQuery>,
) -> Result<Json<Vec<PolicyVersionSummary>>, ApiError> {
    let _ = ensure_admin_user(&state.store, &client).await?;
    let limit = query.limit.unwrap_or(50);
    Ok(Json(state.store.list_policy_versions(limit).await?))
}

async fn get_policy_version<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(version): Path<u64>,
) -> Result<Json<AdminPolicy>, ApiError> {
    let _ = ensure_admin_user(&state.store, &client).await?;
    Ok(Json(
        state
            .store
            .get_policy_version(PolicyVersion(version))
            .await?,
    ))
}

async fn rollback_policy<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(version): Path<u64>,
    req: Option<Json<RollbackPolicyRequest>>,
) -> Result<(StatusCode, Json<AdminPolicy>), ApiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let expected_version = req.and_then(|Json(body)| body.expected_version);
    let (policy, envelope) = state
        .store
        .rollback_policy(PolicyVersion(version), &actor, expected_version)
        .await?;
    state.hub.publish(envelope);
    Ok((StatusCode::CREATED, Json(policy)))
}

async fn reconcile_node<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(node_id): Path<NodeId>,
) -> Result<StatusCode, ApiError> {
    ensure_node_owner(&state.store, &client, &node_id).await?;
    let outbox = state.store.reconcile_node_on_startup(&node_id).await?;
    state.hub.publish_all(outbox);
    Ok(StatusCode::NO_CONTENT)
}

async fn api_csrf_guard_mw(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, ApiError> {
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return Ok(next.run(req).await);
    }

    if let Some(sfs) = req
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        && !sfs.eq_ignore_ascii_case("same-origin")
    {
        return Err(ApiError::Forbidden(
            "cross-site browser request to API rejected".into(),
        ));
    }

    if let Some(origin) = req.headers().get("origin").and_then(|v| v.to_str().ok()) {
        let host = req
            .headers()
            .get("host")
            .and_then(|v| v.to_str().ok())
            .or_else(|| req.uri().authority().map(|a| a.as_str()));
        let same_origin = host.is_some_and(|h| {
            origin.eq_ignore_ascii_case(&format!("https://{h}"))
                || origin.eq_ignore_ascii_case(&format!("http://{h}"))
        });
        if !same_origin {
            return Err(ApiError::Forbidden(
                "cross-origin request to API rejected".into(),
            ));
        }
    }

    Ok(next.run(req).await)
}

async fn get_problem_view<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
) -> Result<Json<ProblemDetailView>, ApiError> {
    let _ = ensure_problem_access(&state.store, &client, &problem_id).await?;
    Ok(Json(state.store.get_problem_view(&problem_id).await?))
}

async fn submit_message<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
    Json(req): Json<SubmitMessageRequest>,
) -> Result<Json<SubmitMessageResponse>, ApiError> {
    require_non_empty("body", &req.body)?;
    let (actor, _) = ensure_problem_access(&state.store, &client, &problem_id).await?;

    let (message_id, aggregate, outbox) = state
        .store
        .submit_user_message(&problem_id, Some(actor), req.body, req.expected_revision)
        .await?;
    state.hub.publish_all(outbox);
    Ok(Json(SubmitMessageResponse {
        message_id,
        aggregate,
    }))
}

async fn cancel_problem<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
    Json(req): Json<CancelProblemRequest>,
) -> Result<Json<ProblemAggregate>, ApiError> {
    let _ = ensure_problem_access(&state.store, &client, &problem_id).await?;
    let (agg, outbox) = state
        .store
        .apply_problem_event(
            &problem_id,
            req.expected_revision,
            ProblemEvent::UserCancelledProblem,
        )
        .await?;
    state.hub.publish_all(outbox);
    Ok(Json(agg))
}

async fn get_task_spec<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path((problem_id, task_id)): Path<(ProblemId, TaskId)>,
) -> Result<Json<TaskSpec>, ApiError> {
    let _ = ensure_problem_access(&state.store, &client, &problem_id).await?;
    Ok(Json(
        state.store.get_task_spec(&problem_id, &task_id).await?,
    ))
}

async fn cancel_task<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path((problem_id, task_id)): Path<(ProblemId, TaskId)>,
    Json(req): Json<CancelProblemRequest>,
) -> Result<Json<ProblemAggregate>, ApiError> {
    let _ = ensure_problem_access(&state.store, &client, &problem_id).await?;
    let (agg, outbox) = state
        .store
        .apply_problem_event(
            &problem_id,
            req.expected_revision,
            ProblemEvent::UserCancelledTask { task_id },
        )
        .await?;
    state.hub.publish_all(outbox);
    Ok(Json(agg))
}

async fn list_collaborators<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
) -> Result<Json<Vec<CollaboratorRecord>>, ApiError> {
    let _ = ensure_problem_access(&state.store, &client, &problem_id).await?;
    Ok(Json(state.store.list_collaborators(&problem_id).await?))
}

async fn add_collaborator<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
    Json(req): Json<CollaboratorRequest>,
) -> Result<Json<Vec<CollaboratorRecord>>, ApiError> {
    let actor = ensure_problem_manager(&state.store, &client, &problem_id).await?;
    let email = req.email.trim().to_ascii_lowercase();
    if email.is_empty() || !email.contains('@') || email.chars().any(char::is_whitespace) {
        return Err(ApiError::BadRequest(
            "collaborator email must be a valid email address".into(),
        ));
    }
    if ensure_email_allowed_by_policy(&state.store, &email)
        .await
        .is_err()
    {
        return Err(ApiError::BadRequest(format!(
            "user '{email}' is not in AdminPolicy allowed_users"
        )));
    }
    let updated = state
        .store
        .add_collaborator(&problem_id, &email, &actor)
        .await?;
    Ok(Json(updated))
}

async fn remove_collaborator<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path((problem_id, email)): Path<(ProblemId, String)>,
) -> Result<Json<Vec<CollaboratorRecord>>, ApiError> {
    let _ = ensure_problem_manager(&state.store, &client, &problem_id).await?;
    let updated = state.store.remove_collaborator(&problem_id, &email).await?;
    Ok(Json(updated))
}

#[derive(Default, Deserialize)]
pub struct PlannerContextQuery {
    #[serde(default)]
    pub cold_start: bool,
    pub message_limit: Option<usize>,
    pub task_limit: Option<usize>,
}

async fn get_planner_turn_context<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path((problem_id, turn)): Path<(ProblemId, u64)>,
    Query(query): Query<PlannerContextQuery>,
) -> Result<Json<PlannerTurnContext>, ApiError> {
    let target_node_id = state.store.problem_target_node(&problem_id).await?;
    ensure_node_owner(&state.store, &client, &target_node_id).await?;
    let ctx = state
        .store
        .get_planner_turn_context(
            &problem_id,
            turn,
            query.cold_start,
            query.message_limit.unwrap_or(30),
            query.task_limit.unwrap_or(40),
        )
        .await?;
    Ok(Json(ctx))
}

async fn get_task_context<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path((problem_id, task_id)): Path<(ProblemId, TaskId)>,
) -> Result<Json<TaskExecutionContext>, ApiError> {
    let target_node_id = state.store.problem_target_node(&problem_id).await?;
    ensure_node_owner(&state.store, &client, &target_node_id).await?;
    let ctx = state.store.get_task_context(&problem_id, &task_id).await?;
    Ok(Json(ctx))
}
