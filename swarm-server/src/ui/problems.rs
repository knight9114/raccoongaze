use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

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
        host::HostMcpServerConfig,
        policy::AdminPolicy,
        primitives::{
            AgentRole, ExtraMount, FsAccessMode, HarnessKind, McpAccessMode, McpServerId, ModelId,
            PolicyScalar, PolicySet, RLimitOverride,
        },
        turns::{AuditorSpec, PlannerSpec, ProblemSpec, WorkerSpec},
    },
    protocol::{NodeId, ProblemId, TaskId},
    state::{PlannerStatus, ProblemEvent, ProblemStatus},
};
use swarm_store::{
    AuditEventRecord, CollaboratorRecord, NodeSummary, ProblemDetailView, ProblemSummary,
    StoreError, SwarmStore, TaskView,
};

use crate::{
    state::AppState,
    tls::{
        AuthenticatedClient, ProblemAccessLevel, ensure_email_allowed_by_policy, ensure_node_owner,
        ensure_problem_access, ensure_problem_manager, ensure_user_allowed,
    },
    ui::{Banner, UiError, format_tokens, is_admin_client, render_html},
};

const INITIAL_MESSAGE_WINDOW: usize = 50;
const LIVE_TASK_WINDOW: usize = 50;
const LIVE_AUDIT_WINDOW: usize = 50;
const MAX_TASK_PREVIEW_CHARS: usize = 8 * 1024;
const MIB: u64 = 1024 * 1024;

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
pub struct OlderTasksQuery {
    pub before: String,
    pub limit: Option<usize>,
}

#[derive(Deserialize)]
pub struct OlderAuditsQuery {
    pub before: i64,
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

struct McpOption {
    id: String,
    label: String,
}

struct NodeModelOptions {
    planner_default_model: Option<String>,
    planner_models: Vec<String>,
    planner_default_harness: Option<String>,
    worker_models: Vec<String>,
    worker_default_harness: Option<String>,
    auditor_default_model: Option<String>,
    auditor_models: Vec<String>,
    auditor_default_harness: Option<String>,
    harnesses: Vec<String>,
    mcps: Vec<McpOption>,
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

struct RLimitsHint {
    max_memory_mib: ScalarLimitHint,
    max_cpu_secs: ScalarLimitHint,
    max_open_files: ScalarLimitHint,
    max_processes: ScalarLimitHint,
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
    rlimits: RLimitsHint,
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
    fs_access: String,
    state: String,
    can_cancel: bool,
    usage_label: String,
    body: String,
    is_truncated: bool,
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

struct MountItemView {
    access: String,
    path: String,
}

struct EnvItemView {
    key: String,
    value: String,
}

struct ProblemSpecView {
    problem_dir: String,
    agent_root_directory: Option<String>,
    scratch_directory: Option<String>,
    additional_mounts: Vec<MountItemView>,
    planner_summary: String,
    worker_summary: String,
    auditor_summary: String,
    mcp_servers: Vec<String>,
    max_planner_turns: String,
    max_parallel_workers: String,
    task_timeout_secs: String,
    rlimit_memory: String,
    rlimit_cpu: String,
    rlimit_open_files: String,
    rlimit_processes: String,
    env: Vec<EnvItemView>,
}

#[derive(Template)]
#[template(path = "problem_detail.html")]
struct ProblemDetailPageTemplate {
    title: String,
    actor: String,
    is_admin: bool,
    live: ProblemLiveData,
    spec_view: ProblemSpecView,
    collab: CollaboratorsData,
}

#[derive(Template)]
#[template(path = "partials/problem_collaborators.html")]
struct ProblemCollaboratorsTemplate {
    collab: CollaboratorsData,
}

struct AuditItemView {
    id: i64,
    task_id: String,
    phase: String,
    tool_category: String,
    approved: bool,
    reason: String,
    created_at: String,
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
    hidden_tasks: usize,
    oldest_task_id: Option<String>,
    hidden_audits: usize,
    oldest_audit_id: Option<i64>,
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

#[derive(Template)]
#[template(path = "partials/older_tasks.html")]
struct OlderTasksTemplate {
    problem_id: String,
    tasks: Vec<TaskItemView>,
    hidden_tasks: usize,
    oldest_task_id: Option<String>,
}

#[derive(Template)]
#[template(path = "partials/older_audits.html")]
struct OlderAuditsTemplate {
    problem_id: String,
    audit_events: Vec<AuditItemView>,
    hidden_audits: usize,
    oldest_audit_id: Option<i64>,
}

#[derive(Template)]
#[template(path = "partials/task_detail.html")]
struct TaskDetailTemplate {
    #[allow(dead_code)]
    problem_id: String,
    task_id: String,
    role: String,
    model: String,
    fs_access: String,
    timeout_secs: String,
    mcps: String,
    state: String,
    usage_label: String,
    created_at: String,
    updated_at: String,
    instructions: String,
    output: Option<String>,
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
    let rlimits = RLimitsHint {
        max_memory_mib: memory_mib_limit_hint(&policy.rlimits.max_memory_bytes),
        max_cpu_secs: scalar_limit_hint(&policy.rlimits.max_cpu_secs, "s"),
        max_open_files: scalar_limit_hint(&policy.rlimits.max_open_files, ""),
        max_processes: scalar_limit_hint(&policy.rlimits.max_processes, ""),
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
        rlimits,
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
    let mut agent_root_directory_raw: Option<String> = None;
    let mut scratch_directory_raw: Option<String> = None;
    let mut additional_mounts_raw: Option<String> = None;
    let mut planner_model_raw: Option<String> = None;
    let mut planner_harness_raw: Option<String> = None;
    let mut worker_models = BTreeSet::new();
    let mut worker_harness_raw: Option<String> = None;
    let mut auditor_model_raw: Option<String> = None;
    let mut auditor_harness_raw: Option<String> = None;
    let mut mcp_servers = BTreeSet::new();
    let mut max_planner_turns_raw: Option<String> = None;
    let mut max_parallel_workers_raw: Option<String> = None;
    let mut task_timeout_secs_raw: Option<String> = None;
    let mut rlimit_max_memory_mib_raw: Option<String> = None;
    let mut rlimit_max_cpu_secs_raw: Option<String> = None;
    let mut rlimit_max_open_files_raw: Option<String> = None;
    let mut rlimit_max_processes_raw: Option<String> = None;
    let mut env_raw: Option<String> = None;

    for (k, v) in url::form_urlencoded::parse(&raw_body) {
        let val = v.into_owned();
        match k.as_ref() {
            "target_node_id" => target_node_id = val,
            "statement" => statement = val,
            "problem_directory" => problem_directory = val,
            "agent_root_directory" => agent_root_directory_raw = Some(val),
            "scratch_directory" => scratch_directory_raw = Some(val),
            "additional_mounts" => additional_mounts_raw = Some(val),
            "planner_model" => planner_model_raw = Some(val),
            "planner_harness" => planner_harness_raw = Some(val),
            "worker_models" => {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    worker_models.insert(ModelId(trimmed.to_string()));
                }
            }
            "worker_harness" => worker_harness_raw = Some(val),
            "auditor_model" => auditor_model_raw = Some(val),
            "auditor_harness" => auditor_harness_raw = Some(val),
            "mcp_servers" => {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    mcp_servers.insert(McpServerId(trimmed.to_string()));
                }
            }
            "max_planner_turns" => max_planner_turns_raw = Some(val),
            "max_parallel_workers" => max_parallel_workers_raw = Some(val),
            "task_timeout_secs" => task_timeout_secs_raw = Some(val),
            "rlimit_max_memory_mib" => rlimit_max_memory_mib_raw = Some(val),
            "rlimit_max_cpu_secs" => rlimit_max_cpu_secs_raw = Some(val),
            "rlimit_max_open_files" => rlimit_max_open_files_raw = Some(val),
            "rlimit_max_processes" => rlimit_max_processes_raw = Some(val),
            "env" => env_raw = Some(val),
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

    let max_memory_bytes = match parse_optional_u64(rlimit_max_memory_mib_raw.as_deref()) {
        Ok(Some(mib)) => match mib.checked_mul(MIB) {
            Some(bytes) => Some(bytes),
            None => {
                return inline_alert(StatusCode::BAD_REQUEST, "Max memory (MiB) overflows u64.");
            }
        },
        Ok(None) => None,
        Err(msg) => return inline_alert(StatusCode::BAD_REQUEST, &msg),
    };
    let max_cpu_secs = match parse_optional_u64(rlimit_max_cpu_secs_raw.as_deref()) {
        Ok(v) => v,
        Err(msg) => return inline_alert(StatusCode::BAD_REQUEST, &msg),
    };
    let max_open_files = match parse_optional_u64(rlimit_max_open_files_raw.as_deref()) {
        Ok(v) => v,
        Err(msg) => return inline_alert(StatusCode::BAD_REQUEST, &msg),
    };
    let max_processes = match parse_optional_u64(rlimit_max_processes_raw.as_deref()) {
        Ok(v) => v,
        Err(msg) => return inline_alert(StatusCode::BAD_REQUEST, &msg),
    };

    let planner_harness = match parse_optional_harness(planner_harness_raw.as_deref()) {
        Ok(v) => v,
        Err(msg) => return inline_alert(StatusCode::BAD_REQUEST, &msg),
    };
    let worker_harness = match parse_optional_harness(worker_harness_raw.as_deref()) {
        Ok(v) => v,
        Err(msg) => return inline_alert(StatusCode::BAD_REQUEST, &msg),
    };
    let auditor_harness = match parse_optional_harness(auditor_harness_raw.as_deref()) {
        Ok(v) => v,
        Err(msg) => return inline_alert(StatusCode::BAD_REQUEST, &msg),
    };

    let additional_mounts = match parse_additional_mounts(additional_mounts_raw.as_deref()) {
        Ok(v) => v,
        Err(msg) => return inline_alert(StatusCode::BAD_REQUEST, &msg),
    };
    let env = match parse_env_lines(env_raw.as_deref()) {
        Ok(v) => v,
        Err(msg) => return inline_alert(StatusCode::BAD_REQUEST, &msg),
    };

    let agent_root_directory = agent_root_directory_raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let scratch_directory = scratch_directory_raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let planner_model = planner_model_raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|m| ModelId(m.to_string()));
    let planner = (planner_model.is_some() || planner_harness.is_some()).then_some(PlannerSpec {
        model: planner_model,
        harness: planner_harness,
    });

    let worker = (!worker_models.is_empty() || worker_harness.is_some()).then_some(WorkerSpec {
        models: (!worker_models.is_empty()).then_some(worker_models),
        harness: worker_harness,
    });

    let auditor_model = auditor_model_raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|m| ModelId(m.to_string()));
    let auditor = (auditor_model.is_some() || auditor_harness.is_some()).then_some(AuditorSpec {
        model: auditor_model,
        harness: auditor_harness,
    });

    let spec = ProblemSpec {
        statement,
        problem_dir: PathBuf::from(problem_directory.trim()),
        agent_root_directory,
        scratch_directory,
        additional_mounts,
        planner,
        worker,
        auditor,
        mcp_servers,
        max_planner_turns,
        max_parallel_workers,
        task_timeout_secs,
        rlimits: RLimitOverride {
            max_memory_bytes,
            max_cpu_secs,
            max_open_files,
            max_processes,
        },
        env,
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
    let spec_view = build_problem_spec_view(&view.spec);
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
        spec_view,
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

pub async fn problem_tasks_partial<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
    Query(query): Query<OlderTasksQuery>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_user_allowed(&state.store, &client).await?;
    let _ = ensure_problem_access(&state.store, &client, &problem_id).await?;
    let view = state.store.get_problem_view(&problem_id).await?;

    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let end_idx = view
        .tasks
        .iter()
        .position(|t| t.task_id.0 == query.before)
        .unwrap_or(0);
    let start_idx = end_idx.saturating_sub(limit);

    let slice = &view.tasks[start_idx..end_idx];
    let oldest_task_id = slice.first().map(|t| t.task_id.0.clone());
    let tasks = slice.iter().map(build_task_item_view).collect();

    render_html(OlderTasksTemplate {
        problem_id: problem_id.0,
        tasks,
        hidden_tasks: start_idx,
        oldest_task_id,
    })
}

pub async fn problem_audits_partial<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
    Query(query): Query<OlderAuditsQuery>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_user_allowed(&state.store, &client).await?;
    let _ = ensure_problem_access(&state.store, &client, &problem_id).await?;
    let view = state.store.get_problem_view(&problem_id).await?;

    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let end_idx = view
        .audit_events
        .iter()
        .position(|a| a.id == query.before)
        .unwrap_or_else(|| view.audit_events.partition_point(|a| a.id < query.before));
    let start_idx = end_idx.saturating_sub(limit);

    let slice = &view.audit_events[start_idx..end_idx];
    let oldest_audit_id = slice.first().map(|a| a.id);
    let audit_events = slice.iter().map(build_audit_item_view).collect();

    render_html(OlderAuditsTemplate {
        problem_id: problem_id.0,
        audit_events,
        hidden_audits: start_idx,
        oldest_audit_id,
    })
}

pub async fn task_detail_partial<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path((problem_id, task_id)): Path<(ProblemId, TaskId)>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_user_allowed(&state.store, &client).await?;
    let _ = ensure_problem_access(&state.store, &client, &problem_id).await?;
    let view = state.store.get_problem_view(&problem_id).await?;

    let task = view
        .tasks
        .into_iter()
        .find(|t| t.task_id == task_id)
        .ok_or_else(|| StoreError::NotFound(format!("task '{}'", task_id.0)))?;

    let usage_label = format_task_usage(&task);
    let mcps = match &task.spec.mcps {
        Some(set) if !set.is_empty() => set
            .iter()
            .map(|m| m.0.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        Some(_) => "none".into(),
        None => "problem default".into(),
    };
    let timeout_secs = task
        .spec
        .timeout_secs
        .map(|s| format!("{s}s"))
        .unwrap_or_else(|| "problem default".into());

    render_html(TaskDetailTemplate {
        problem_id: problem_id.0,
        task_id: task.task_id.0,
        role: task.spec.role,
        model: task.spec.model.0,
        fs_access: task.spec.requested_fs_access_mode.to_string(),
        timeout_secs,
        mcps,
        state: task.state,
        usage_label,
        created_at: task.created_at,
        updated_at: task.updated_at,
        instructions: task.spec.instructions,
        output: task.output,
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
    let msg_start = total_msgs.saturating_sub(INITIAL_MESSAGE_WINDOW);
    let visible_msgs = &view.messages[msg_start..];
    let oldest_shown_id = visible_msgs.first().map(|m| m.message_id.0.clone());
    let messages = visible_msgs
        .iter()
        .map(|m| MessageItemView {
            sender_label: format_message_sender(&m.sender, m.sender_email.as_deref()),
            blocking: m.blocking,
            created_at: m.created_at.clone(),
            body: m.body.clone(),
        })
        .collect();

    let total_tasks = view.tasks.len();
    let task_start = total_tasks.saturating_sub(LIVE_TASK_WINDOW);
    let visible_tasks = &view.tasks[task_start..];
    let oldest_task_id = visible_tasks.first().map(|t| t.task_id.0.clone());
    let tasks = visible_tasks.iter().map(build_task_item_view).collect();

    let total_audits = view.audit_events.len();
    let audit_start = total_audits.saturating_sub(LIVE_AUDIT_WINDOW);
    let visible_audits = &view.audit_events[audit_start..];
    let oldest_audit_id = visible_audits.first().map(|a| a.id);
    let audit_events = visible_audits.iter().map(build_audit_item_view).collect();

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
        hidden_messages: msg_start,
        oldest_task_id,
        hidden_tasks: task_start,
        oldest_audit_id,
        hidden_audits: audit_start,
        usage_summary,
        usage_breakdown,
    }
}

fn build_task_item_view(t: &TaskView) -> TaskItemView {
    let raw_body = t.output.as_deref().unwrap_or(t.spec.instructions.as_str());
    let (body, is_truncated) = if raw_body.chars().count() <= MAX_TASK_PREVIEW_CHARS {
        (raw_body.to_string(), false)
    } else {
        let prefix: String = raw_body.chars().take(MAX_TASK_PREVIEW_CHARS).collect();
        (format!("{prefix}\n… [truncated in live view]"), true)
    };
    TaskItemView {
        task_id: t.task_id.0.clone(),
        role: t.spec.role.clone(),
        model: t.spec.model.0.clone(),
        fs_access: t.spec.requested_fs_access_mode.to_string(),
        can_cancel: matches!(
            t.state.as_str(),
            "auditing_proposal" | "queued" | "dispatched" | "running"
        ),
        state: t.state.clone(),
        usage_label: format_task_usage(t),
        body,
        is_truncated,
    }
}

fn format_task_usage(t: &TaskView) -> String {
    let worker_tot = t.worker_usage.total_tokens();
    let audit_tot = t.audit_usage.total_tokens();
    match (worker_tot > 0, audit_tot > 0) {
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
    }
}

fn build_audit_item_view(a: &AuditEventRecord) -> AuditItemView {
    AuditItemView {
        id: a.id,
        task_id: a.task_id.0.clone(),
        phase: format!("{:?}", a.phase),
        tool_category: a
            .tool_category
            .map(|c| format!("{c:?}"))
            .unwrap_or_default(),
        approved: a.approved,
        reason: a.reason.clone(),
        created_at: a.created_at.clone(),
    }
}

fn build_problem_spec_view(spec: &ProblemSpec) -> ProblemSpecView {
    let planner_summary = match &spec.planner {
        Some(p) => format!(
            "model: {}, harness: {}",
            p.model
                .as_ref()
                .map(|m| m.0.as_str())
                .unwrap_or("node default"),
            p.harness
                .map(format_harness_kind)
                .unwrap_or("node default"),
        ),
        None => "node default".into(),
    };
    let worker_summary = match &spec.worker {
        Some(w) => {
            let models = match &w.models {
                Some(set) => set
                    .iter()
                    .map(|m| m.0.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                None => "node default".into(),
            };
            format!(
                "models: {models}, harness: {}",
                w.harness
                    .map(format_harness_kind)
                    .unwrap_or("node default"),
            )
        }
        None => "node default".into(),
    };
    let auditor_summary = match &spec.auditor {
        Some(a) => format!(
            "model: {}, harness: {}",
            a.model
                .as_ref()
                .map(|m| m.0.as_str())
                .unwrap_or("node default"),
            a.harness
                .map(format_harness_kind)
                .unwrap_or("node default"),
        ),
        None => "node default".into(),
    };

    ProblemSpecView {
        problem_dir: spec.problem_dir.display().to_string(),
        agent_root_directory: spec
            .agent_root_directory
            .as_ref()
            .map(|p| p.display().to_string()),
        scratch_directory: spec
            .scratch_directory
            .as_ref()
            .map(|p| p.display().to_string()),
        additional_mounts: spec
            .additional_mounts
            .iter()
            .map(|m| MountItemView {
                access: m.access.to_string(),
                path: m.path.display().to_string(),
            })
            .collect(),
        planner_summary,
        worker_summary,
        auditor_summary,
        mcp_servers: spec.mcp_servers.iter().map(|id| id.0.clone()).collect(),
        max_planner_turns: spec
            .max_planner_turns
            .map(|n| n.to_string())
            .unwrap_or_else(|| "policy default".into()),
        max_parallel_workers: spec
            .max_parallel_workers
            .map(|n| n.to_string())
            .unwrap_or_else(|| "policy default".into()),
        task_timeout_secs: spec
            .task_timeout_secs
            .map(|n| format!("{n}s"))
            .unwrap_or_else(|| "policy default".into()),
        rlimit_memory: spec
            .rlimits
            .max_memory_bytes
            .map(|b| format!("{} MiB", b / MIB))
            .unwrap_or_else(|| "default".into()),
        rlimit_cpu: spec
            .rlimits
            .max_cpu_secs
            .map(|s| format!("{s}s"))
            .unwrap_or_else(|| "default".into()),
        rlimit_open_files: spec
            .rlimits
            .max_open_files
            .map(|n| n.to_string())
            .unwrap_or_else(|| "default".into()),
        rlimit_processes: spec
            .rlimits
            .max_processes
            .map(|n| n.to_string())
            .unwrap_or_else(|| "default".into()),
        env: spec
            .env
            .iter()
            .map(|(k, v)| EnvItemView {
                key: k.clone(),
                value: v.clone(),
            })
            .collect(),
    }
}

fn compute_node_model_options(
    policy: &AdminPolicy,
    node: Option<&NodeSummary>,
) -> NodeModelOptions {
    let planner_models = legal_models_for_role(policy, AgentRole::Planner);
    let policy_workers = legal_models_for_role(policy, AgentRole::Worker);
    let auditor_models = legal_models_for_role(policy, AgentRole::Auditor);

    let planner_default_model =
        node.and_then(|n| n.profile.planner.model.as_ref().map(|m| m.0.clone()));
    let planner_default_harness =
        node.map(|n| format_harness_kind(n.profile.planner.harness).to_string());
    let worker_default_harness =
        node.map(|n| format_harness_kind(n.profile.worker.harness).to_string());
    let auditor_default_model =
        node.and_then(|n| n.profile.auditor.model.as_ref().map(|m| m.0.clone()));
    let auditor_default_harness =
        node.map(|n| format_harness_kind(n.profile.auditor.harness).to_string());

    let worker_models = match node {
        Some(n) if !n.profile.worker.inherit_policy_models => policy_workers
            .into_iter()
            .filter(|m| n.profile.worker.models.contains(&ModelId(m.clone())))
            .collect(),
        _ => policy_workers,
    };

    let harnesses = node
        .map(|n| {
            n.profile
                .harnesses
                .keys()
                .map(|k| format_harness_kind(*k).to_string())
                .collect()
        })
        .unwrap_or_default();

    let mut mcps = Vec::new();
    for (id, spec) in &policy.mcp.servers {
        if !spec.enabled {
            continue;
        }
        let available_on_node = match node.and_then(|n| n.profile.mcps.get(id)) {
            Some(HostMcpServerConfig::Stdio { .. }) => policy.mcp.allow_stdio_servers,
            Some(HostMcpServerConfig::Http { url, .. }) => url.is_some() || spec.url.is_some(),
            None => spec.url.is_some(),
        };
        if available_on_node {
            let tier = match spec.access_tier {
                McpAccessMode::ReadOnly => "read-only",
                McpAccessMode::Mutating => "mutating",
            };
            mcps.push(McpOption {
                id: id.0.clone(),
                label: tier.into(),
            });
        }
    }
    if policy.mcp.unlisted_allowed
        && let Some(n) = node
    {
        for (id, cfg) in &n.profile.mcps {
            if policy.mcp.servers.contains_key(id) {
                continue;
            }
            let ok = match cfg {
                HostMcpServerConfig::Http { url, .. } => url.is_some(),
                HostMcpServerConfig::Stdio { .. } => policy.mcp.allow_stdio_servers,
            };
            if ok {
                mcps.push(McpOption {
                    id: id.0.clone(),
                    label: "host-local".into(),
                });
            }
        }
    }

    NodeModelOptions {
        planner_default_model,
        planner_models,
        planner_default_harness,
        worker_models,
        worker_default_harness,
        auditor_default_model,
        auditor_models,
        auditor_default_harness,
        harnesses,
        mcps,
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

fn memory_mib_limit_hint(rule: &PolicyScalar<u64>) -> ScalarLimitHint {
    let scaled = match rule {
        PolicyScalar::Locked { value } => PolicyScalar::Locked { value: value / MIB },
        PolicyScalar::Bounded { default, min, max } => PolicyScalar::Bounded {
            default: default / MIB,
            min: min.map(|v| v.div_ceil(MIB)),
            max: max.map(|v| v / MIB),
        },
        PolicyScalar::Default { value } => PolicyScalar::Default { value: value / MIB },
    };
    scalar_limit_hint(&scaled, " MiB")
}

fn format_harness_kind(kind: HarnessKind) -> &'static str {
    match kind {
        HarnessKind::Claude => "claude",
        HarnessKind::Codex => "codex",
        HarnessKind::Pi => "pi",
    }
}

fn parse_optional_harness(raw: Option<&str>) -> Result<Option<HarnessKind>, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match s {
        "claude" => Ok(Some(HarnessKind::Claude)),
        "codex" => Ok(Some(HarnessKind::Codex)),
        "pi" => Ok(Some(HarnessKind::Pi)),
        other => Err(format!("invalid harness '{other}'")),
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

fn parse_additional_mounts(raw: Option<&str>) -> Result<Vec<ExtraMount>, String> {
    let Some(text) = raw else {
        return Ok(Vec::new());
    };
    let mut mounts = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (access, path_str) = if let Some(rest) = trimmed.strip_prefix("rw:") {
            (FsAccessMode::ReadWrite, rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix("read_write:") {
            (FsAccessMode::ReadWrite, rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix("ro:") {
            (FsAccessMode::ReadOnly, rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix("read_only:") {
            (FsAccessMode::ReadOnly, rest.trim())
        } else if trimmed.starts_with('/') {
            (FsAccessMode::ReadOnly, trimmed)
        } else {
            return Err(format!(
                "additional_mounts line {}: expected 'ro:/abs/path', 'rw:/abs/path', or '/abs/path'",
                idx + 1
            ));
        };
        if path_str.is_empty() || !path_str.starts_with('/') {
            return Err(format!(
                "additional_mounts line {}: path must be absolute",
                idx + 1
            ));
        }
        mounts.push(ExtraMount {
            path: PathBuf::from(path_str),
            access,
        });
    }
    Ok(mounts)
}

fn parse_env_lines(raw: Option<&str>) -> Result<BTreeMap<String, String>, String> {
    let Some(text) = raw else {
        return Ok(BTreeMap::new());
    };
    let mut env = BTreeMap::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.trim().is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("env line {}: expected KEY=VALUE format", idx + 1));
        };
        let key = k.trim();
        if key.is_empty() || key.chars().any(char::is_whitespace) {
            return Err(format!(
                "env line {}: invalid variable name '{key}'",
                idx + 1
            ));
        }
        if env.insert(key.to_string(), v.to_string()).is_some() {
            return Err(format!("env line {}: duplicate variable '{key}'", idx + 1));
        }
    }
    Ok(env)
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
