use std::{collections::BTreeSet, path::PathBuf};

use askama::Template;
use axum::{
    Extension,
    extract::{Form, Path, Query, RawForm, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
};
use serde::Deserialize;

use swarm_core::{
    config::{
        policy::AdminPolicy,
        primitives::{AgentRole, ModelId, PolicyScalar, PolicySet, RLimitOverride},
        turns::{PlannerSpec, ProblemSpec, WorkerSpec},
    },
    protocol::{NodeId, ProblemId, TaskId},
    state::{PlannerStatus, ProblemEvent, ProblemStatus},
};
use swarm_store::{CollaboratorRecord, NodeSummary, ProblemDetailView, ProblemSummary, SwarmStore};

use crate::{
    state::AppState,
    tls::{
        AuthenticatedClient, ProblemAccessLevel, ensure_email_allowed_by_policy, ensure_node_owner,
        ensure_problem_access, ensure_problem_manager, ensure_user_allowed,
    },
    ui::{Banner, UiError, format_tokens, is_admin_client, render_html},
};

const INITIAL_MESSAGE_WINDOW: usize = 50;
const LIVE_TASK_WINDOW: usize = 100;
const LIVE_AUDIT_WINDOW: usize = 100;
const MAX_TASK_PREVIEW_CHARS: usize = 8 * 1024;

#[derive(Deserialize)]
pub struct ProblemsQuery {
    pub limit: Option<i64>,
}

#[derive(Deserialize)]
pub struct NodeOptionsQuery {
    pub target_node_id: Option<String>,
}

#[derive(Deserialize)]
pub struct MessageForm {
    pub body: String,
}

#[derive(Deserialize)]
pub struct ProblemLiveQuery {
    pub rev: Option<u64>,
}

#[derive(Deserialize)]
pub struct OlderMessagesQuery {
    pub before: String,
    pub limit: Option<usize>,
}

#[derive(Deserialize)]
pub struct CollaboratorForm {
    pub email: String,
}

// ---------------------------------------------------------------------------
// View Models & Askama Templates
// ---------------------------------------------------------------------------

struct NodeOption {
    node_id: String,
    label: String,
}

struct NodeModelOptions {
    planner_default_model: Option<String>,
    planner_models: Vec<String>,
    worker_models: Vec<String>,
}

struct ScalarLimitHint {
    default: u64,
    min: Option<u64>,
    max: Option<u64>,
    locked: bool,
    bounds_label: String,
}

struct LimitsHint {
    max_turns: ScalarLimitHint,
    max_workers: ScalarLimitHint,
    timeout: ScalarLimitHint,
}

#[derive(Template)]
#[template(path = "problems.html")]
struct ProblemsPageTemplate {
    title: String,
    actor: String,
    is_admin: bool,
    policy_ver: u64,
    nodes: Vec<NodeOption>,
    node_opts: NodeModelOptions,
    limits: LimitsHint,
    problems: Vec<ProblemSummary>,
}

#[derive(Template)]
#[template(path = "partials/problems_table.html")]
struct ProblemsTableTemplate {
    problems: Vec<ProblemSummary>,
}

#[derive(Template)]
#[template(path = "partials/node_options.html")]
struct NodeOptionsTemplate {
    node_opts: NodeModelOptions,
}

struct TaskItemView {
    task_id: String,
    role: String,
    model: String,
    state: String,
    can_cancel: bool,
    usage_label: String,
    body: String,
}

struct MessageItemView {
    sender_label: String,
    blocking: bool,
    created_at: String,
    body: String,
}

struct CollaboratorsData {
    problem_id: String,
    owner_email: String,
    can_manage: bool,
    collaborators: Vec<CollaboratorRecord>,
    banner: Option<Banner>,
}

#[derive(Template)]
#[template(path = "problem_detail.html")]
struct ProblemDetailPageTemplate {
    title: String,
    actor: String,
    is_admin: bool,
    live: ProblemLiveData,
    collab: CollaboratorsData,
}

#[derive(Template)]
#[template(path = "partials/problem_collaborators.html")]
struct ProblemCollaboratorsTemplate {
    collab: CollaboratorsData,
}

struct AuditItemView {
    id: i64,
    phase: String,
    approved: bool,
    reason: String,
}

struct ProblemLiveData {
    problem_id: String,
    target_node_id: String,
    created_by: String,
    turns_used: u64,
    turn_limit: u64,
    revision: u64,
    status_label: String,
    planner_label: String,
    can_cancel: bool,
    statement: String,
    problem_directory: String,
    usage_summary: String,
    usage_breakdown: String,
    messages: Vec<MessageItemView>,
    tasks: Vec<TaskItemView>,
    audit_events: Vec<AuditItemView>,
    banner: Option<Banner>,
    hidden_messages: usize,
    oldest_shown_id: Option<String>,
}

#[derive(Template)]
#[template(path = "partials/problem_live.html")]
struct ProblemLiveTemplate {
    live: ProblemLiveData,
}

#[derive(Template)]
#[template(source = r#"<div class="alert">{{ message }}</div>"#, ext = "html")]
struct InlineAlertTemplate {
    message: String,
}

#[derive(Template)]
#[template(path = "partials/older_messages.html")]
struct OlderMessagesTemplate {
    problem_id: String,
    messages: Vec<MessageItemView>,
    hidden_messages: usize,
    oldest_shown_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

pub async fn problems_page<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Query(query): Query<ProblemsQuery>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_user_allowed(&state.store, &client).await?;
    let is_admin = is_admin_client(&state.store, &client).await;
    let owner_filter = (!is_admin).then_some(actor.as_str());
    let nodes = state.store.list_nodes(owner_filter).await?;
    let problems = state
        .store
        .list_problems(query.limit.unwrap_or(50), owner_filter)
        .await?;
    let policy = state.store.latest_policy().await?;

    let selected_node = nodes.first();
    let node_opts = compute_node_model_options(&policy, selected_node);
    let limits = LimitsHint {
        max_turns: scalar_limit_hint(&policy.problems.max_planner_turns, ""),
        max_workers: scalar_limit_hint(&policy.problems.max_parallel_workers, ""),
        timeout: scalar_limit_hint(&policy.problems.task_timeout_secs, "s"),
    };

    let node_list = nodes
        .into_iter()
        .map(|n| NodeOption {
            label: format!("{} ({}@{})", n.node_id.0, n.username, n.hostname),
            node_id: n.node_id.0,
        })
        .collect();

    render_html(ProblemsPageTemplate {
        title: "Swarm Problems".into(),
        actor,
        is_admin,
        policy_ver: policy.version.0,
        nodes: node_list,
        node_opts,
        limits,
        problems,
    })
}

pub async fn problems_partial<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Query(query): Query<ProblemsQuery>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_user_allowed(&state.store, &client).await?;
    let is_admin = is_admin_client(&state.store, &client).await;
    let owner_filter = (!is_admin).then_some(actor.as_str());
    let problems = state
        .store
        .list_problems(query.limit.unwrap_or(50), owner_filter)
        .await?;
    render_html(ProblemsTableTemplate { problems })
}

pub async fn node_options_partial<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Query(query): Query<NodeOptionsQuery>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_user_allowed(&state.store, &client).await?;
    let is_admin = is_admin_client(&state.store, &client).await;
    let owner_filter = (!is_admin).then_some(actor.as_str());
    let policy = state.store.latest_policy().await?;
    let nodes = state.store.list_nodes(owner_filter).await?;
    let selected = query
        .target_node_id
        .as_deref()
        .and_then(|id| nodes.iter().find(|n| n.node_id.0 == id))
        .or_else(|| nodes.first());

    render_html(NodeOptionsTemplate {
        node_opts: compute_node_model_options(&policy, selected),
    })
}

pub async fn create_problem_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    RawForm(raw_body): RawForm,
) -> Result<Response, UiError> {
    let actor = ensure_user_allowed(&state.store, &client).await?;

    let mut target_node_id = String::new();
    let mut statement = String::new();
    let mut problem_directory = String::new();
    let mut planner_model: Option<String> = None;
    let mut worker_models = BTreeSet::new();
    let mut max_planner_turns_raw: Option<String> = None;
    let mut max_parallel_workers_raw: Option<String> = None;
    let mut task_timeout_secs_raw: Option<String> = None;

    for (k, v) in url::form_urlencoded::parse(&raw_body) {
        let val = v.into_owned();
        match k.as_ref() {
            "target_node_id" => target_node_id = val,
            "statement" => statement = val,
            "problem_directory" => problem_directory = val,
            "planner_model" => planner_model = Some(val),
            "worker_models" => {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    worker_models.insert(ModelId(trimmed.to_string()));
                }
            }
            "max_planner_turns" => max_planner_turns_raw = Some(val),
            "max_parallel_workers" => max_parallel_workers_raw = Some(val),
            "task_timeout_secs" => task_timeout_secs_raw = Some(val),
            _ => {}
        }
    }

    if target_node_id.trim().is_empty()
        || target_node_id.chars().any(|c| {
            matches!(c, '/' | '\\' | '?' | '#' | '%') || c.is_whitespace() || c.is_control()
        })
    {
        return inline_alert(
            StatusCode::BAD_REQUEST,
            "Target node ID is missing or invalid.",
        );
    }
    if statement.trim().is_empty() {
        return inline_alert(
            StatusCode::BAD_REQUEST,
            "Problem statement must not be empty.",
        );
    }
    if problem_directory.trim().is_empty() {
        return inline_alert(
            StatusCode::BAD_REQUEST,
            "Project directory must not be empty.",
        );
    }

    let max_planner_turns = match parse_optional_u64(max_planner_turns_raw.as_deref()) {
        Ok(v) => v,
        Err(msg) => return inline_alert(StatusCode::BAD_REQUEST, &msg),
    };
    let max_parallel_workers = match parse_optional_u64(max_parallel_workers_raw.as_deref()) {
        Ok(v) => v,
        Err(msg) => return inline_alert(StatusCode::BAD_REQUEST, &msg),
    };
    let task_timeout_secs = match parse_optional_u64(task_timeout_secs_raw.as_deref()) {
        Ok(v) => v,
        Err(msg) => return inline_alert(StatusCode::BAD_REQUEST, &msg),
    };

    let planner = planner_model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|m| PlannerSpec {
            model: Some(ModelId(m.to_string())),
            harness: None,
        });
    let worker = (!worker_models.is_empty()).then_some(WorkerSpec {
        models: Some(worker_models),
        harness: None,
    });

    let spec = ProblemSpec {
        statement,
        problem_dir: PathBuf::from(problem_directory.trim()),
        agent_root_directory: None,
        scratch_directory: None,
        additional_mounts: vec![],
        planner,
        worker,
        auditor: None,
        mcp_servers: BTreeSet::new(),
        max_planner_turns,
        max_parallel_workers,
        task_timeout_secs,
        rlimits: RLimitOverride::default(),
        env: Default::default(),
    };

    let target_node = NodeId(target_node_id.trim().to_string());
    ensure_node_owner(&state.store, &client, &target_node).await?;
    match state.store.create_problem(&target_node, &actor, spec).await {
        Ok((agg, outbox)) => {
            state.hub.publish_all(outbox);
            let mut headers = HeaderMap::new();
            let redirect_val = HeaderValue::from_str(&format!("/ui/problems/{}", agg.id.0))
                .unwrap_or_else(|_| HeaderValue::from_static("/ui/problems"));
            headers.insert("HX-Redirect", redirect_val);
            Ok((StatusCode::CREATED, headers, Html(String::new())).into_response())
        }
        Err(err) => inline_alert(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!("Could not create problem: {err}"),
        ),
    }
}

pub async fn problem_detail_page<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_user_allowed(&state.store, &client).await?;
    let (_, access_level) = ensure_problem_access(&state.store, &client, &problem_id).await?;
    let is_admin = is_admin_client(&state.store, &client).await;
    let view = state.store.get_problem_view(&problem_id).await?;
    let title = format!("Problem {}", problem_id.0);
    let collab = CollaboratorsData {
        problem_id: view.problem_id.0.clone(),
        owner_email: view.created_by.clone(),
        can_manage: access_level == ProblemAccessLevel::OwnerOrAdmin,
        collaborators: view.collaborators.clone(),
        banner: None,
    };
    render_html(ProblemDetailPageTemplate {
        title,
        actor,
        is_admin,
        live: build_problem_live_data(&view, None),
        collab,
    })
}

pub async fn problem_detail_partial<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
    Query(query): Query<ProblemLiveQuery>,
) -> Result<Response, UiError> {
    let _ = ensure_user_allowed(&state.store, &client).await?;
    let _ = ensure_problem_access(&state.store, &client, &problem_id).await?;

    if let Some(client_rev) = query.rev
        && state.store.problem_revision(&problem_id).await? == client_rev
    {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    let view = state.store.get_problem_view(&problem_id).await?;
    Ok(render_html(ProblemLiveTemplate {
        live: build_problem_live_data(&view, None),
    })?
    .into_response())
}

pub async fn problem_messages_partial<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
    Query(query): Query<OlderMessagesQuery>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_user_allowed(&state.store, &client).await?;
    let _ = ensure_problem_access(&state.store, &client, &problem_id).await?;
    let view = state.store.get_problem_view(&problem_id).await?;

    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let end_idx = view
        .messages
        .iter()
        .position(|m| m.message_id.0 == query.before)
        .unwrap_or(0);
    let start_idx = end_idx.saturating_sub(limit);

    let slice = &view.messages[start_idx..end_idx];
    let oldest_shown_id = slice.first().map(|m| m.message_id.0.clone());
    let messages = slice
        .iter()
        .map(|m| MessageItemView {
            sender_label: format_message_sender(&m.sender, m.sender_email.as_deref()),
            blocking: m.blocking,
            created_at: m.created_at.clone(),
            body: m.body.clone(),
        })
        .collect();

    render_html(OlderMessagesTemplate {
        problem_id: problem_id.0,
        messages,
        hidden_messages: start_idx,
        oldest_shown_id,
    })
}

pub async fn submit_message_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
    Form(form): Form<MessageForm>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_user_allowed(&state.store, &client).await?;
    let (actor, _) = ensure_problem_access(&state.store, &client, &problem_id).await?;
    let banner = if form.body.trim().is_empty() {
        Some(Banner::error("Message body must not be empty."))
    } else {
        match state
            .store
            .submit_user_message(&problem_id, Some(actor), form.body, None)
            .await
        {
            Ok((_, _, outbox)) => {
                state.hub.publish_all(outbox);
                None
            }
            Err(err) => Some(Banner::error(format!("Message rejected: {err}"))),
        }
    };

    let view = state.store.get_problem_view(&problem_id).await?;
    render_html(ProblemLiveTemplate {
        live: build_problem_live_data(&view, banner),
    })
}

pub async fn cancel_problem_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_user_allowed(&state.store, &client).await?;
    let _ = ensure_problem_access(&state.store, &client, &problem_id).await?;
    let banner = match state
        .store
        .apply_problem_event(&problem_id, None, ProblemEvent::UserCancelledProblem)
        .await
    {
        Ok((_, outbox)) => {
            state.hub.publish_all(outbox);
            None
        }
        Err(err) => Some(Banner::error(format!("Cancel failed: {err}"))),
    };

    let view = state.store.get_problem_view(&problem_id).await?;
    render_html(ProblemLiveTemplate {
        live: build_problem_live_data(&view, banner),
    })
}

pub async fn cancel_task_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path((problem_id, task_id)): Path<(ProblemId, TaskId)>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_user_allowed(&state.store, &client).await?;
    let _ = ensure_problem_access(&state.store, &client, &problem_id).await?;
    let banner = match state
        .store
        .apply_problem_event(
            &problem_id,
            None,
            ProblemEvent::UserCancelledTask { task_id },
        )
        .await
    {
        Ok((_, outbox)) => {
            state.hub.publish_all(outbox);
            None
        }
        Err(err) => Some(Banner::error(format!("Task cancel failed: {err}"))),
    };

    let view = state.store.get_problem_view(&problem_id).await?;
    render_html(ProblemLiveTemplate {
        live: build_problem_live_data(&view, banner),
    })
}

pub async fn add_collaborator_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
    Form(form): Form<CollaboratorForm>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_user_allowed(&state.store, &client).await?;
    let actor = ensure_problem_manager(&state.store, &client, &problem_id).await?;
    let info = state.store.problem_access_info(&problem_id).await?;
    let email = form.email.trim().to_ascii_lowercase();

    let (collaborators, banner) =
        if email.is_empty() || !email.contains('@') || email.chars().any(char::is_whitespace) {
            (
                state.store.list_collaborators(&problem_id).await?,
                Some(Banner::error("Enter a valid email address.")),
            )
        } else if info.created_by.eq_ignore_ascii_case(&email)
            || info.node_owner_email.eq_ignore_ascii_case(&email)
        {
            (
                state.store.list_collaborators(&problem_id).await?,
                Some(Banner::notice(format!(
                    "{email} already owns this problem."
                ))),
            )
        } else if ensure_email_allowed_by_policy(&state.store, &email)
            .await
            .is_err()
        {
            (
                state.store.list_collaborators(&problem_id).await?,
                Some(Banner::error(format!(
                    "'{email}' is not in AdminPolicy allowed_users."
                ))),
            )
        } else {
            let updated = state
                .store
                .add_collaborator(&problem_id, &email, &actor)
                .await?;
            (
                updated,
                Some(Banner::notice(format!(
                    "Added collaborator {email} (can view, message, and cancel)."
                ))),
            )
        };

    render_html(ProblemCollaboratorsTemplate {
        collab: CollaboratorsData {
            problem_id: problem_id.0,
            owner_email: info.created_by,
            can_manage: true,
            collaborators,
            banner,
        },
    })
}

pub async fn remove_collaborator_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
    Form(form): Form<CollaboratorForm>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_user_allowed(&state.store, &client).await?;
    let _ = ensure_problem_manager(&state.store, &client, &problem_id).await?;
    let info = state.store.problem_access_info(&problem_id).await?;
    let email = form.email.trim().to_ascii_lowercase();

    let updated = state.store.remove_collaborator(&problem_id, &email).await?;

    render_html(ProblemCollaboratorsTemplate {
        collab: CollaboratorsData {
            problem_id: problem_id.0,
            owner_email: info.created_by,
            can_manage: true,
            collaborators: updated,
            banner: Some(Banner::notice(format!("Removed collaborator {email}."))),
        },
    })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn build_problem_live_data(view: &ProblemDetailView, banner: Option<Banner>) -> ProblemLiveData {
    let status_label = match &view.aggregate.status {
        ProblemStatus::Active => "active".to_string(),
        ProblemStatus::Suspended { .. } => "suspended".to_string(),
        ProblemStatus::Finished { .. } => "finished".to_string(),
        ProblemStatus::Failed { reason } => format!("failed ({reason:?})"),
    };
    let planner_label = match &view.aggregate.planner {
        PlannerStatus::Idle => "idle".to_string(),
        PlannerStatus::WakePending => "wake_pending".to_string(),
        PlannerStatus::Running { turn, .. } => format!("running (turn {turn})"),
    };
    let can_cancel = matches!(
        view.aggregate.status,
        ProblemStatus::Active | ProblemStatus::Suspended { .. }
    );

    let total_msgs = view.messages.len();
    let start_idx = total_msgs.saturating_sub(INITIAL_MESSAGE_WINDOW);
    let visible_slice = &view.messages[start_idx..];
    let oldest_shown_id = visible_slice.first().map(|m| m.message_id.0.clone());
    let messages = visible_slice
        .iter()
        .map(|m| MessageItemView {
            sender_label: format_message_sender(&m.sender, m.sender_email.as_deref()),
            blocking: m.blocking,
            created_at: m.created_at.clone(),
            body: m.body.clone(),
        })
        .collect();

    let task_start = view.tasks.len().saturating_sub(LIVE_TASK_WINDOW);
    let tasks = view.tasks[task_start..]
        .iter()
        .map(|t| {
            let worker_tot = t.worker_usage.total_tokens();
            let audit_tot = t.audit_usage.total_tokens();
            let usage_label = match (worker_tot > 0, audit_tot > 0) {
                (true, true) => format!(
                    "worker {} tok (in {} / out {}), audit {} tok",
                    format_tokens(worker_tot),
                    format_tokens(t.worker_usage.input_tokens),
                    format_tokens(t.worker_usage.output_tokens),
                    format_tokens(audit_tot),
                ),
                (true, false) => format!(
                    "{} tok (in {} / out {})",
                    format_tokens(worker_tot),
                    format_tokens(t.worker_usage.input_tokens),
                    format_tokens(t.worker_usage.output_tokens),
                ),
                (false, true) => format!("audit {} tok", format_tokens(audit_tot)),
                (false, false) => String::new(),
            };
            let raw_body = t.output.as_deref().unwrap_or(t.spec.instructions.as_str());
            let body = if raw_body.chars().count() <= MAX_TASK_PREVIEW_CHARS {
                raw_body.to_string()
            } else {
                let prefix: String = raw_body.chars().take(MAX_TASK_PREVIEW_CHARS).collect();
                format!("{prefix}\n… [truncated in live view]")
            };
            TaskItemView {
                task_id: t.task_id.0.clone(),
                role: t.spec.role.clone(),
                model: t.spec.model.0.clone(),
                can_cancel: matches!(
                    t.state.as_str(),
                    "auditing_proposal" | "queued" | "dispatched" | "running"
                ),
                state: t.state.clone(),
                usage_label,
                body,
            }
        })
        .collect();

    let audit_start = view.audit_events.len().saturating_sub(LIVE_AUDIT_WINDOW);
    let audit_events = view.audit_events[audit_start..]
        .iter()
        .map(|a| AuditItemView {
            id: a.id,
            phase: format!("{:?}", a.phase),
            approved: a.approved,
            reason: a.reason.clone(),
        })
        .collect();

    let usage_summary = format!(
        "{} total (in {} / out {})",
        format_tokens(view.usage_total.total_tokens()),
        format_tokens(view.usage_total.input_tokens),
        format_tokens(view.usage_total.output_tokens),
    );
    let role_parts: Vec<String> = view
        .usage_by_role
        .iter()
        .map(|r| format!("{}: {}", r.key, format_tokens(r.total_tokens)))
        .collect();
    let model_parts: Vec<String> = view
        .usage_by_model
        .iter()
        .map(|m| format!("{}: {}", m.key, format_tokens(m.total_tokens)))
        .collect();
    let usage_breakdown = match (role_parts.is_empty(), model_parts.is_empty()) {
        (true, true) => String::new(),
        _ => format!(
            "Roles [{}] · Models [{}]",
            role_parts.join(", "),
            model_parts.join(", ")
        ),
    };

    ProblemLiveData {
        problem_id: view.problem_id.0.clone(),
        target_node_id: view.target_node_id.0.clone(),
        created_by: view.created_by.clone(),
        turns_used: view.aggregate.turns_used,
        turn_limit: view.aggregate.turn_limit,
        revision: view.aggregate.revision,
        status_label,
        planner_label,
        can_cancel,
        statement: view.spec.statement.clone(),
        problem_directory: view.spec.problem_dir.display().to_string(),
        messages,
        tasks,
        audit_events,
        banner,
        oldest_shown_id,
        hidden_messages: total_msgs - start_idx,
        usage_summary,
        usage_breakdown,
    }
}

fn compute_node_model_options(
    policy: &AdminPolicy,
    node: Option<&NodeSummary>,
) -> NodeModelOptions {
    let planner_models = legal_models_for_role(policy, AgentRole::Planner);
    let policy_workers = legal_models_for_role(policy, AgentRole::Worker);
    let planner_default_model =
        node.and_then(|n| n.profile.planner.model.as_ref().map(|m| m.0.clone()));

    let worker_models = match node {
        Some(n) if !n.profile.worker.inherit_policy_models => policy_workers
            .into_iter()
            .filter(|m| n.profile.worker.models.contains(&ModelId(m.clone())))
            .collect(),
        _ => policy_workers,
    };

    NodeModelOptions {
        planner_default_model,
        planner_models,
        worker_models,
    }
}

fn role_permitted_by_set(rule: &PolicySet<AgentRole>, role: AgentRole) -> bool {
    match rule {
        PolicySet::Locked { values } => values.contains(&role),
        PolicySet::SubsetOf { default, allowed } => {
            default.contains(&role) || allowed.contains(&role)
        }
        PolicySet::SupersetOf { default, required } => {
            default.contains(&role) || required.contains(&role)
        }
    }
}

fn legal_models_for_role(policy: &AdminPolicy, role: AgentRole) -> Vec<String> {
    policy
        .models
        .models
        .iter()
        .filter(|(_, spec)| spec.enabled && role_permitted_by_set(&spec.allowed_roles, role))
        .map(|(id, _)| id.0.clone())
        .collect()
}

fn scalar_limit_hint(rule: &PolicyScalar<u64>, unit: &str) -> ScalarLimitHint {
    match rule {
        PolicyScalar::Locked { value } => ScalarLimitHint {
            default: *value,
            min: Some(*value),
            max: Some(*value),
            locked: true,
            bounds_label: format!("Locked at {value}{unit}"),
        },
        PolicyScalar::Bounded { default, min, max } => {
            let bounds_label = match (min, max) {
                (Some(lo), Some(hi)) => {
                    format!("Default: {default}{unit} (min {lo}{unit}, max {hi}{unit})")
                }
                (Some(lo), None) => format!("Default: {default}{unit} (min {lo}{unit})"),
                (None, Some(hi)) => format!("Default: {default}{unit} (max {hi}{unit})"),
                (None, None) => format!("Default: {default}{unit}"),
            };
            ScalarLimitHint {
                default: *default,
                min: *min,
                max: *max,
                locked: false,
                bounds_label,
            }
        }
        PolicyScalar::Default { value } => ScalarLimitHint {
            default: *value,
            min: None,
            max: None,
            locked: false,
            bounds_label: format!("Default: {value}{unit}"),
        },
    }
}

fn parse_optional_u64(raw: Option<&str>) -> Result<Option<u64>, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    s.parse::<u64>()
        .map(Some)
        .map_err(|_| format!("invalid integer '{s}'"))
}

fn inline_alert(status: StatusCode, msg: &str) -> Result<Response, UiError> {
    let html = InlineAlertTemplate {
        message: msg.to_string(),
    }
    .render()?;
    Ok((status, Html(html)).into_response())
}

fn format_message_sender(sender: &str, sender_email: Option<&str>) -> String {
    match sender_email {
        Some(email) if sender == "user" && !email.is_empty() => format!("user ({email})"),
        _ => sender.to_string(),
    }
}
