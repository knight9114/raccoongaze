use std::collections::BTreeSet;

use askama::Template;
use axum::{
    Extension,
    extract::{Form, Path, Query, State},
    response::Html,
};
use serde::Deserialize;

use swarm_core::config::{
    defaults::DEFAULT_MAX_CONTEXT_SIZE,
    policy::{AdminPolicy, McpServerPolicy, ModelSpec},
    primitives::{
        AgentRole, AllowedScheme, AllowedUpstream, FsAccessMode, McpAccessMode, McpAuthScheme,
        McpServerId, ModelId, PolicyScalar, PolicySet, PolicyToggle, PolicyVersion, PortRule,
        SecretReference, ToolCategory,
    },
    resolver::resolve_set,
};
use swarm_store::{PolicyVersionSummary, SwarmStore};

use crate::{
    state::AppState,
    tls::{AuthenticatedClient, ensure_admin_user},
    ui::{Banner, UiError, format_tokens, render_html},
};

const MIB: u64 = 1024 * 1024;

// ---------------------------------------------------------------------------
// Forms & Queries
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct EmailForm {
    pub email: String,
}

#[derive(Deserialize)]
pub struct ModelsConfigForm {
    pub default_base_url: String,
    pub default_tls_server_name: Option<String>,
    pub require_upstream_mtls: Option<String>,
    pub unlisted_allowed: Option<String>,
    pub unlisted_fs_mode: Option<String>,
}

#[derive(Deserialize)]
pub struct UpstreamForm {
    pub scheme: String,
    pub host: String,
    pub port_mode: String,
    pub port_exact: Option<String>,
    pub port_min: Option<String>,
    pub port_max: Option<String>,
}

#[derive(Deserialize)]
pub struct UpsertModelForm {
    pub model_id: String,
    pub description: String,
    pub max_context_size: Option<String>,
    pub role_planner: Option<String>,
    pub role_worker: Option<String>,
    pub role_auditor: Option<String>,
    pub max_fs_mode: String,
    pub base_url: Option<String>,
    pub tls_server_name: Option<String>,
    pub api_key_ref: Option<String>,
    pub enabled: Option<String>,
}

#[derive(Deserialize)]
pub struct ModelIdForm {
    pub model_id: String,
}

#[derive(Default, Deserialize)]
pub struct ModelFormQuery {
    pub model_id: Option<String>,
}

#[derive(Deserialize)]
pub struct LimitsForm {
    pub max_parallel_workers_default: u64,
    pub max_parallel_workers_max: u64,
    pub max_planner_turns_default: u64,
    pub max_planner_turns_max: u64,
    pub task_timeout_secs_default: u64,
    pub task_timeout_secs_max: u64,
}

#[derive(Deserialize)]
pub struct AuditForm {
    pub on_task_proposed: String,
    pub on_worker_tool: String,
    pub fail_closed_on_error: Option<String>,
    pub default_shell_exec: Option<String>,
    pub required_shell_exec: Option<String>,
    pub default_file_write: Option<String>,
    pub required_file_write: Option<String>,
    pub default_file_delete: Option<String>,
    pub required_file_delete: Option<String>,
    pub default_network: Option<String>,
    pub required_network: Option<String>,
    pub default_subagent: Option<String>,
    pub required_subagent: Option<String>,
    pub default_mcp_tool: Option<String>,
    pub required_mcp_tool: Option<String>,
}

#[derive(Deserialize)]
pub struct RLimitsForm {
    pub mem_default_mib: u64,
    pub mem_min_mib: Option<String>,
    pub mem_max_mib: Option<String>,
    pub cpu_default: u64,
    pub cpu_min: Option<String>,
    pub cpu_max: Option<String>,
    pub fd_default: u64,
    pub fd_min: Option<String>,
    pub fd_max: Option<String>,
    pub procs_default: u64,
    pub procs_min: Option<String>,
    pub procs_max: Option<String>,
}

#[derive(Deserialize)]
pub struct McpConfigForm {
    pub require_upstream_mtls: Option<String>,
    pub allow_stdio_servers: Option<String>,
    pub unlisted_allowed: Option<String>,
    pub unlisted_access_tier: String,
    pub unlisted_role_planner: Option<String>,
    pub unlisted_role_worker: Option<String>,
    pub unlisted_role_auditor: Option<String>,
}

#[derive(Deserialize)]
pub struct UpsertMcpServerForm {
    pub server_id: String,
    pub access_tier: String,
    pub role_planner: Option<String>,
    pub role_worker: Option<String>,
    pub role_auditor: Option<String>,
    pub url: Option<String>,
    pub auth_scheme_mode: String,
    pub auth_header_name: Option<String>,
    pub api_key_ref: Option<String>,
    pub allowed_tools: Option<String>,
    pub enabled: Option<String>,
}

#[derive(Deserialize)]
pub struct McpServerIdForm {
    pub server_id: String,
}

#[derive(Default, Deserialize)]
pub struct McpServerFormQuery {
    pub server_id: Option<String>,
}

#[derive(Deserialize)]
pub struct RawPolicyForm {
    pub expected_version: Option<String>,
    pub policy_json: String,
}

// ---------------------------------------------------------------------------
// View Models & Askama Templates
// ---------------------------------------------------------------------------

struct AdminRow {
    email: String,
    can_revoke: bool,
}

struct UpstreamRow {
    scheme: String,
    host: String,
    port_mode: String,
    port_exact: String,
    port_min: String,
    port_max: String,
    display: String,
}

struct ModelRow {
    id: String,
    id_encoded: String,
    description: String,
    enabled: bool,
    roles_label: String,
    fs_label: String,
    max_context: String,
    base_url: String,
    tls_server_name: String,
}

struct LimitsSnapshot {
    workers_default: u64,
    workers_max: u64,
    turns_default: u64,
    turns_max: u64,
    timeout_default: u64,
    timeout_max: u64,
}

struct ToolAuditRow {
    key: &'static str,
    in_default: bool,
    in_required: bool,
}

struct AuditSnapshot {
    on_task_proposed: String,
    on_task_proposed_label: String,
    on_worker_tool: String,
    on_worker_tool_label: String,
    fail_closed_on_error: bool,
    reviewed_tools_mode: String,
    reviewed_summary: String,
    tools: Vec<ToolAuditRow>,
}

struct RLimitFieldSnapshot {
    default: u64,
    min_str: String,
    max_str: String,
    display: String,
}

struct RLimitsSnapshot {
    memory_mib: RLimitFieldSnapshot,
    cpu_secs: RLimitFieldSnapshot,
    open_files: RLimitFieldSnapshot,
    processes: RLimitFieldSnapshot,
}

struct McpServerRow {
    id: String,
    id_encoded: String,
    enabled: bool,
    access_tier: String,
    roles_label: String,
    url_label: String,
    auth_label: String,
    tools_label: String,
    api_key_ref: String,
}

struct McpSnapshot {
    require_upstream_mtls: bool,
    allow_stdio_servers: bool,
    unlisted_allowed: bool,
    unlisted_access_tier: String,
    unlisted_role_planner: bool,
    unlisted_role_worker: bool,
    unlisted_role_auditor: bool,
    upstreams: Vec<UpstreamRow>,
    servers: Vec<McpServerRow>,
}

struct PolicyLiveData {
    version: u64,
    default_base_url: String,
    default_tls_server_name: String,
    require_upstream_mtls: bool,
    unlisted_models_allowed: bool,
    unlisted_fs_mode: String,
    allowed_users: Vec<String>,
    admin_rows: Vec<AdminRow>,
    upstreams: Vec<UpstreamRow>,
    models: Vec<ModelRow>,
    limits: LimitsSnapshot,
    audit: AuditSnapshot,
    rlimits: RLimitsSnapshot,
    mcp: McpSnapshot,
    history: Vec<PolicyVersionSummary>,
    banner: Option<Banner>,
}

struct ModelFormData {
    is_edit: bool,
    model_id: String,
    description: String,
    max_context_size: u64,
    role_planner: bool,
    role_worker: bool,
    role_auditor: bool,
    max_fs_mode: String,
    base_url: String,
    default_base_url: String,
    tls_server_name: String,
    api_key_ref: String,
    enabled: bool,
}

struct McpServerFormData {
    is_edit: bool,
    server_id: String,
    access_tier: String,
    role_planner: bool,
    role_worker: bool,
    role_auditor: bool,
    url: String,
    auth_scheme_mode: String,
    auth_header_name: String,
    api_key_ref: String,
    allowed_tools: String,
    enabled: bool,
}

struct RawPolicyFormData {
    version: u64,
    policy_json: String,
}

#[derive(Template)]
#[template(path = "policy.html")]
struct PolicyPageTemplate {
    title: String,
    actor: String,
    is_admin: bool,
    live: PolicyLiveData,
    model_form: ModelFormData,
    mcp_form: McpServerFormData,
    raw_form: RawPolicyFormData,
}

#[derive(Template)]
#[template(path = "partials/policy_live.html")]
struct PolicyLiveTemplate {
    live: PolicyLiveData,
}

#[derive(Template)]
#[template(path = "partials/policy_model_form.html")]
struct PolicyModelFormTemplate {
    model_form: ModelFormData,
}

#[derive(Template)]
#[template(path = "partials/policy_mcp_form.html")]
struct PolicyMcpFormTemplate {
    mcp_form: McpServerFormData,
}

#[derive(Template)]
#[template(path = "partials/policy_version.html")]
struct PolicyVersionTemplate {
    version: u64,
    policy_json: String,
}

#[derive(Template)]
#[template(path = "partials/policy_raw_form.html")]
struct PolicyRawFormTemplate {
    raw_form: RawPolicyFormData,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

pub async fn policy_page<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let policy = state.store.latest_policy().await?;
    let live = load_policy_live_with(&state.store, policy.clone(), &actor, None).await?;
    let model_form = default_model_form(&policy.models.default_base_url);
    let mcp_form = default_mcp_form();
    let raw_form = build_raw_policy_form(&policy);

    render_html(PolicyPageTemplate {
        title: "Policy & Access".into(),
        actor,
        is_admin: true,
        live,
        model_form,
        mcp_form,
        raw_form,
    })
}

pub async fn policy_live_partial<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let live = load_policy_live(&state.store, &actor, None).await?;
    render_html(PolicyLiveTemplate { live })
}

pub async fn model_form_partial<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Query(query): Query<ModelFormQuery>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_admin_user(&state.store, &client).await?;
    let policy = state.store.latest_policy().await?;
    let model_form = match query
        .model_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|id| {
            policy
                .models
                .models
                .get(&ModelId(id.to_string()))
                .map(|spec| (id, spec))
        }) {
        Some((id, spec)) => {
            let role_on = |r: AgentRole| match &spec.allowed_roles {
                PolicySet::Locked { values } => values.contains(&r),
                PolicySet::SubsetOf { allowed, .. } => allowed.contains(&r),
                PolicySet::SupersetOf { default, .. } => default.contains(&r),
            };
            let max_fs_mode = match &spec.fs_access_mode {
                PolicyScalar::Locked {
                    value: FsAccessMode::ReadOnly,
                }
                | PolicyScalar::Bounded {
                    max: Some(FsAccessMode::ReadOnly),
                    ..
                } => "read_only",
                _ => "read_write",
            };
            ModelFormData {
                is_edit: true,
                model_id: id.to_string(),
                description: spec.description.clone(),
                max_context_size: spec.max_context_size,
                role_planner: role_on(AgentRole::Planner),
                role_worker: role_on(AgentRole::Worker),
                role_auditor: role_on(AgentRole::Auditor),
                max_fs_mode: max_fs_mode.into(),
                base_url: spec.base_url.clone().unwrap_or_default(),
                default_base_url: policy.models.default_base_url.clone(),
                tls_server_name: spec.tls_server_name.clone().unwrap_or_default(),
                api_key_ref: spec
                    .api_key_ref
                    .as_ref()
                    .map(|r| r.0.clone())
                    .unwrap_or_default(),
                enabled: spec.enabled,
            }
        }
        None => default_model_form(&policy.models.default_base_url),
    };

    render_html(PolicyModelFormTemplate { model_form })
}

pub async fn mcp_server_form_partial<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Query(query): Query<McpServerFormQuery>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_admin_user(&state.store, &client).await?;
    let policy = state.store.latest_policy().await?;
    let mcp_form = match query
        .server_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|id| {
            policy
                .mcp
                .servers
                .get(&McpServerId(id.to_string()))
                .map(|spec| (id, spec))
        }) {
        Some((id, spec)) => {
            let (auth_scheme_mode, auth_header_name) = match &spec.auth_scheme {
                None => ("none".to_string(), String::new()),
                Some(McpAuthScheme::Bearer) => ("bearer".to_string(), String::new()),
                Some(McpAuthScheme::RawHeader { name }) => ("raw_header".to_string(), name.clone()),
            };
            let allowed_tools = spec
                .allowed_tools
                .as_ref()
                .map(|set| set.iter().cloned().collect::<Vec<_>>().join("\n"))
                .unwrap_or_default();
            McpServerFormData {
                is_edit: true,
                server_id: id.to_string(),
                access_tier: mcp_access_as_str(spec.access_tier).into(),
                role_planner: spec.allowed_roles.contains(&AgentRole::Planner),
                role_worker: spec.allowed_roles.contains(&AgentRole::Worker),
                role_auditor: spec.allowed_roles.contains(&AgentRole::Auditor),
                url: spec.url.clone().unwrap_or_default(),
                auth_scheme_mode,
                auth_header_name,
                api_key_ref: spec
                    .api_key_ref
                    .as_ref()
                    .map(|r| r.0.clone())
                    .unwrap_or_default(),
                allowed_tools,
                enabled: spec.enabled,
            }
        }
        None => default_mcp_form(),
    };

    render_html(PolicyMcpFormTemplate { mcp_form })
}

pub async fn policy_version_partial<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(version): Path<u64>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_admin_user(&state.store, &client).await?;
    let policy = state.store.get_policy_version(PolicyVersion(version)).await?;
    let policy_json = serde_json::to_string_pretty(&policy).unwrap_or_else(|_| "{}".into());

    render_html(PolicyVersionTemplate {
        version: policy.version.0,
        policy_json,
    })
}

pub async fn raw_policy_form_partial<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_admin_user(&state.store, &client).await?;
    let policy = state.store.latest_policy().await?;
    render_html(PolicyRawFormTemplate {
        raw_form: build_raw_policy_form(&policy),
    })
}

pub async fn publish_raw_policy_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<RawPolicyForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;

    let expected_version = match form
        .expected_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match raw.parse::<u64>() {
            Ok(v) => Some(v),
            Err(_) => {
                return render_policy_banner(
                    &state.store,
                    &actor,
                    Banner::error(format!("Invalid expected_version '{raw}'.")),
                )
                .await;
            }
        },
        None => None,
    };

    let parsed: AdminPolicy = match serde_json::from_str(&form.policy_json) {
        Ok(p) => p,
        Err(err) => {
            return render_policy_banner(
                &state.store,
                &actor,
                Banner::error(format!("Invalid AdminPolicy JSON: {err}")),
            )
            .await;
        }
    };

    let next_admins = match resolve_set(
        "access.admin_users",
        parsed.version,
        &parsed.access.admin_users,
        None,
    ) {
        Ok(set) => set,
        Err(err) => {
            return render_policy_banner(&state.store, &actor, Banner::error(err.to_string()))
                .await;
        }
    };
    if next_admins.is_empty() {
        return render_policy_banner(
            &state.store,
            &actor,
            Banner::error("admin_users must contain at least one admin identity."),
        )
        .await;
    }

    let banner = match state
        .store
        .publish_policy(parsed, &actor, expected_version)
        .await
    {
        Ok((published, env)) => {
            state.hub.publish(env);
            Banner::notice(format!(
                "Published raw AdminPolicy as v{}. Click 'Reload Current JSON' before editing again.",
                published.version.0
            ))
        }
        Err(err) => Banner::error(format!("Failed to publish raw policy: {err}")),
    };

    render_policy_banner(&state.store, &actor, banner).await
}

pub async fn add_allowed_user_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<EmailForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let email = form.email.trim().to_ascii_lowercase();
    if email.is_empty() || !email.contains('@') {
        return render_policy_banner(
            &state.store,
            &actor,
            Banner::error("Enter a valid email address."),
        )
        .await;
    }

    mutate_and_publish(&state, &actor, |policy| {
        mutate_set_add(&mut policy.access.allowed_users, &email, "allowed_users")?;
        Ok(format!("Added {email}"))
    })
    .await
}

pub async fn remove_allowed_user_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<EmailForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let email = form.email.trim().to_ascii_lowercase();

    mutate_and_publish(&state, &actor, |policy| {
        mutate_set_remove(&mut policy.access.allowed_users, &email, "allowed_users")?;
        Ok(format!("Removed {email}"))
    })
    .await
}

pub async fn add_admin_user_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<EmailForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let email = form.email.trim().to_ascii_lowercase();
    if email.is_empty() || !email.contains('@') {
        return render_policy_banner(
            &state.store,
            &actor,
            Banner::error("Enter a valid email address."),
        )
        .await;
    }

    mutate_and_publish(&state, &actor, |policy| {
        mutate_set_add(&mut policy.access.admin_users, &email, "admin_users")?;
        let _ = mutate_set_add(&mut policy.access.allowed_users, &email, "allowed_users");
        Ok(format!("Added admin {email}"))
    })
    .await
}

pub async fn remove_admin_user_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<EmailForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let email = form.email.trim().to_ascii_lowercase();

    mutate_and_publish(&state, &actor, |policy| {
        let current = effective_set_entries(&policy.access.admin_users);
        if current.len() <= 1 && current.iter().any(|u| u == &email) {
            return Err("Cannot remove the last admin user from policy.".into());
        }
        mutate_set_remove(&mut policy.access.admin_users, &email, "admin_users")?;
        Ok(format!("Revoked admin {email}"))
    })
    .await
}

pub async fn update_models_config_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<ModelsConfigForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let base_url = form.default_base_url.trim().to_string();
    if base_url.is_empty() {
        return render_policy_banner(
            &state.store,
            &actor,
            Banner::error("Default upstream base URL must not be empty."),
        )
        .await;
    }

    let unlisted_fs_mode = match form.unlisted_fs_mode.as_deref() {
        None => None,
        Some("read_only") => Some(PolicyScalar::Locked {
            value: FsAccessMode::ReadOnly,
        }),
        Some("read_write") => Some(PolicyScalar::Bounded {
            default: FsAccessMode::ReadOnly,
            min: Some(FsAccessMode::ReadOnly),
            max: Some(FsAccessMode::ReadWrite),
        }),
        Some(other) => {
            return render_policy_banner(
                &state.store,
                &actor,
                Banner::error(format!("Invalid unlisted_fs_mode '{other}'.")),
            )
            .await;
        }
    };

    mutate_and_publish(&state, &actor, |policy| {
        policy.models.default_base_url = base_url.clone();
        policy.models.require_upstream_mtls = form.require_upstream_mtls.is_some();
        if let Some(ref raw_sni) = form.default_tls_server_name {
            let trimmed = raw_sni.trim();
            policy.models.default_tls_server_name = (!trimmed.is_empty()).then(|| trimmed.into());
        }
        if form.unlisted_fs_mode.is_some() {
            policy.models.unlisted_allowed = form.unlisted_allowed.is_some();
        }
        if let Some(fs_rule) = unlisted_fs_mode {
            policy.models.unlisted_fs_access_mode = fs_rule;
        }
        Ok("Updated model upstream & unlisted settings".into())
    })
    .await
}

pub async fn add_upstream_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<UpstreamForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let rule = match parse_upstream_form(&form) {
        Ok(r) => r,
        Err(msg) => return render_policy_banner(&state.store, &actor, Banner::error(msg)).await,
    };

    mutate_and_publish(&state, &actor, |policy| {
        policy.models.allowed_upstreams.insert(rule.clone());
        Ok(format!("Added allowed model upstream '{}'", rule.host))
    })
    .await
}

pub async fn remove_upstream_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<UpstreamForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let rule = match parse_upstream_form(&form) {
        Ok(r) => r,
        Err(msg) => return render_policy_banner(&state.store, &actor, Banner::error(msg)).await,
    };

    mutate_and_publish(&state, &actor, |policy| {
        if !policy.models.allowed_upstreams.remove(&rule) {
            return Err(format!("Upstream '{}' was not found in policy.", rule.host));
        }
        Ok(format!("Removed allowed model upstream '{}'", rule.host))
    })
    .await
}

pub async fn upsert_model_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<UpsertModelForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let id = form.model_id.trim().to_string();
    if id.is_empty() {
        return render_policy_banner(
            &state.store,
            &actor,
            Banner::error("Model ID must not be empty."),
        )
        .await;
    }

    let parsed_context = match form
        .max_context_size
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match raw.parse::<u64>() {
            Ok(n) if n > 0 => Some(n),
            _ => {
                return render_policy_banner(
                    &state.store,
                    &actor,
                    Banner::error("Max context size must be a positive integer."),
                )
                .await;
            }
        },
        None => None,
    };

    let mut roles = BTreeSet::new();
    if form.role_planner.is_some() {
        roles.insert(AgentRole::Planner);
    }
    if form.role_worker.is_some() {
        roles.insert(AgentRole::Worker);
    }
    if form.role_auditor.is_some() {
        roles.insert(AgentRole::Auditor);
    }
    if roles.is_empty() {
        return render_policy_banner(
            &state.store,
            &actor,
            Banner::error("Select at least one allowed role for the model."),
        )
        .await;
    }

    let fs_access_mode = match form.max_fs_mode.as_str() {
        "read_only" => PolicyScalar::Locked {
            value: FsAccessMode::ReadOnly,
        },
        "read_write" => PolicyScalar::Bounded {
            default: FsAccessMode::ReadOnly,
            min: Some(FsAccessMode::ReadOnly),
            max: Some(FsAccessMode::ReadWrite),
        },
        other => {
            return render_policy_banner(
                &state.store,
                &actor,
                Banner::error(format!("Invalid max_fs_mode '{other}'.")),
            )
            .await;
        }
    };

    let base_url = form
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let api_key_ref = form
        .api_key_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| SecretReference(s.to_string()));
    let explicit_tls_name = form
        .tls_server_name
        .as_deref()
        .map(|raw| {
            let t = raw.trim();
            (!t.is_empty()).then(|| t.to_string())
        });

    mutate_and_publish(&state, &actor, |policy| {
        let existing = policy.models.models.get(&ModelId(id.clone()));
        let max_context_size = parsed_context
            .or_else(|| existing.map(|m| m.max_context_size))
            .unwrap_or(DEFAULT_MAX_CONTEXT_SIZE);
        let tls_server_name = match &explicit_tls_name {
            Some(opt) => opt.clone(),
            None => existing.and_then(|m| m.tls_server_name.clone()),
        };
        let spec = ModelSpec {
            enabled: form.enabled.is_some(),
            allowed_roles: PolicySet::Locked {
                values: roles.clone(),
            },
            description: form.description.trim().to_string(),
            max_context_size,
            fs_access_mode: fs_access_mode.clone(),
            base_url: base_url.clone(),
            tls_server_name,
            api_key_ref: api_key_ref.clone(),
        };
        policy.models.models.insert(ModelId(id.clone()), spec);
        Ok(format!("Saved model '{id}'"))
    })
    .await
}

pub async fn toggle_model_enabled_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<ModelIdForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let key = ModelId(form.model_id.trim().to_string());

    mutate_and_publish(&state, &actor, |policy| {
        let Some(spec) = policy.models.models.get_mut(&key) else {
            return Err(format!("Unknown model '{}'.", key.0));
        };
        spec.enabled = !spec.enabled;
        let next = if spec.enabled { "enabled" } else { "disabled" };
        Ok(format!("Model '{}' is now {next}", key.0))
    })
    .await
}

pub async fn delete_model_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<ModelIdForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let key = ModelId(form.model_id.trim().to_string());

    mutate_and_publish(&state, &actor, |policy| {
        if policy.models.models.remove(&key).is_none() {
            return Err(format!("Unknown model '{}'.", key.0));
        }
        Ok(format!("Deleted model '{}'", key.0))
    })
    .await
}

pub async fn update_limits_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<LimitsForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;

    mutate_and_publish(&state, &actor, |policy| {
        policy.problems.max_parallel_workers = PolicyScalar::Bounded {
            default: form.max_parallel_workers_default,
            min: Some(1),
            max: Some(form.max_parallel_workers_max),
        };
        policy.problems.max_planner_turns = PolicyScalar::Bounded {
            default: form.max_planner_turns_default,
            min: Some(1),
            max: Some(form.max_planner_turns_max),
        };
        policy.problems.task_timeout_secs = PolicyScalar::Bounded {
            default: form.task_timeout_secs_default,
            min: Some(60),
            max: Some(form.task_timeout_secs_max),
        };
        Ok("Updated swarm problem limits".into())
    })
    .await
}

pub async fn update_audit_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<AuditForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;

    let on_task_proposed = match parse_policy_toggle(&form.on_task_proposed) {
        Ok(t) => t,
        Err(msg) => return render_policy_banner(&state.store, &actor, Banner::error(msg)).await,
    };
    let on_worker_tool = match parse_policy_toggle(&form.on_worker_tool) {
        Ok(t) => t,
        Err(msg) => return render_policy_banner(&state.store, &actor, Banner::error(msg)).await,
    };

    let mut default_tools = BTreeSet::new();
    let mut required_tools = BTreeSet::new();
    for (cat, def_opt, req_opt) in [
        (
            ToolCategory::ShellExec,
            &form.default_shell_exec,
            &form.required_shell_exec,
        ),
        (
            ToolCategory::FileWrite,
            &form.default_file_write,
            &form.required_file_write,
        ),
        (
            ToolCategory::FileDelete,
            &form.default_file_delete,
            &form.required_file_delete,
        ),
        (
            ToolCategory::Network,
            &form.default_network,
            &form.required_network,
        ),
        (
            ToolCategory::Subagent,
            &form.default_subagent,
            &form.required_subagent,
        ),
        (
            ToolCategory::McpTool,
            &form.default_mcp_tool,
            &form.required_mcp_tool,
        ),
    ] {
        if req_opt.is_some() {
            required_tools.insert(cat);
            default_tools.insert(cat);
        } else if def_opt.is_some() {
            default_tools.insert(cat);
        }
    }

    mutate_and_publish(&state, &actor, |policy| {
        policy.audit.on_task_proposed = on_task_proposed;
        policy.audit.on_worker_tool = on_worker_tool;
        policy.audit.fail_closed_on_error = form.fail_closed_on_error.is_some();
        policy.audit.reviewed_tools = PolicySet::SupersetOf {
            default: default_tools.clone(),
            required: required_tools.clone(),
        };
        Ok("Updated audit governance policy".into())
    })
    .await
}

pub async fn update_rlimits_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<RLimitsForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;

    let parse_mib = |raw: Option<&str>, label: &str| -> Result<Option<u64>, String> {
        match parse_optional_u64(raw, label)? {
            Some(mib) => mib
                .checked_mul(MIB)
                .map(Some)
                .ok_or_else(|| format!("{label} overflows u64")),
            None => Ok(None),
        }
    };

    let mem_default = match form.mem_default_mib.checked_mul(MIB) {
        Some(v) => v,
        None => {
            return render_policy_banner(
                &state.store,
                &actor,
                Banner::error("Memory default (MiB) overflows u64."),
            )
            .await;
        }
    };
    let (mem_min, mem_max, cpu_min, cpu_max, fd_min, fd_max, procs_min, procs_max) =
        match (|| -> Result<_, String> {
            Ok((
                parse_mib(form.mem_min_mib.as_deref(), "Memory min (MiB)")?,
                parse_mib(form.mem_max_mib.as_deref(), "Memory max (MiB)")?,
                parse_optional_u64(form.cpu_min.as_deref(), "CPU min")?,
                parse_optional_u64(form.cpu_max.as_deref(), "CPU max")?,
                parse_optional_u64(form.fd_min.as_deref(), "Open files min")?,
                parse_optional_u64(form.fd_max.as_deref(), "Open files max")?,
                parse_optional_u64(form.procs_min.as_deref(), "Processes min")?,
                parse_optional_u64(form.procs_max.as_deref(), "Processes max")?,
            ))
        })() {
            Ok(vals) => vals,
            Err(msg) => return render_policy_banner(&state.store, &actor, Banner::error(msg)).await,
        };

    mutate_and_publish(&state, &actor, |policy| {
        policy.rlimits.max_memory_bytes = PolicyScalar::Bounded {
            default: mem_default,
            min: mem_min,
            max: mem_max,
        };
        policy.rlimits.max_cpu_secs = PolicyScalar::Bounded {
            default: form.cpu_default,
            min: cpu_min,
            max: cpu_max,
        };
        policy.rlimits.max_open_files = PolicyScalar::Bounded {
            default: form.fd_default,
            min: fd_min,
            max: fd_max,
        };
        policy.rlimits.max_processes = PolicyScalar::Bounded {
            default: form.procs_default,
            min: procs_min,
            max: procs_max,
        };
        Ok("Updated sandbox resource limits".into())
    })
    .await
}

pub async fn update_mcp_config_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<McpConfigForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;

    let unlisted_access_tier = match parse_mcp_access_mode(&form.unlisted_access_tier) {
        Ok(mode) => mode,
        Err(msg) => return render_policy_banner(&state.store, &actor, Banner::error(msg)).await,
    };

    let mut unlisted_roles = BTreeSet::new();
    if form.unlisted_role_planner.is_some() {
        unlisted_roles.insert(AgentRole::Planner);
    }
    if form.unlisted_role_worker.is_some() {
        unlisted_roles.insert(AgentRole::Worker);
    }
    if form.unlisted_role_auditor.is_some() {
        unlisted_roles.insert(AgentRole::Auditor);
    }

    mutate_and_publish(&state, &actor, |policy| {
        policy.mcp.require_upstream_mtls = form.require_upstream_mtls.is_some();
        policy.mcp.allow_stdio_servers = form.allow_stdio_servers.is_some();
        policy.mcp.unlisted_allowed = form.unlisted_allowed.is_some();
        policy.mcp.unlisted_access_tier = unlisted_access_tier;
        policy.mcp.unlisted_allowed_roles = unlisted_roles.clone();
        Ok("Updated MCP global settings".into())
    })
    .await
}

pub async fn add_mcp_upstream_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<UpstreamForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let rule = match parse_upstream_form(&form) {
        Ok(r) => r,
        Err(msg) => return render_policy_banner(&state.store, &actor, Banner::error(msg)).await,
    };

    mutate_and_publish(&state, &actor, |policy| {
        policy.mcp.allowed_upstreams.insert(rule.clone());
        Ok(format!("Added allowed MCP upstream '{}'", rule.host))
    })
    .await
}

pub async fn remove_mcp_upstream_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<UpstreamForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let rule = match parse_upstream_form(&form) {
        Ok(r) => r,
        Err(msg) => return render_policy_banner(&state.store, &actor, Banner::error(msg)).await,
    };

    mutate_and_publish(&state, &actor, |policy| {
        if !policy.mcp.allowed_upstreams.remove(&rule) {
            return Err(format!(
                "MCP upstream '{}' was not found in policy.",
                rule.host
            ));
        }
        Ok(format!("Removed allowed MCP upstream '{}'", rule.host))
    })
    .await
}

pub async fn upsert_mcp_server_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<UpsertMcpServerForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let id = form.server_id.trim().to_string();
    if id.is_empty() {
        return render_policy_banner(
            &state.store,
            &actor,
            Banner::error("MCP server ID must not be empty."),
        )
        .await;
    }

    let access_tier = match parse_mcp_access_mode(&form.access_tier) {
        Ok(mode) => mode,
        Err(msg) => return render_policy_banner(&state.store, &actor, Banner::error(msg)).await,
    };

    let mut allowed_roles = BTreeSet::new();
    if form.role_planner.is_some() {
        allowed_roles.insert(AgentRole::Planner);
    }
    if form.role_worker.is_some() {
        allowed_roles.insert(AgentRole::Worker);
    }
    if form.role_auditor.is_some() {
        allowed_roles.insert(AgentRole::Auditor);
    }
    if allowed_roles.is_empty() {
        return render_policy_banner(
            &state.store,
            &actor,
            Banner::error("Select at least one allowed role for the MCP server."),
        )
        .await;
    }

    let auth_scheme = match form.auth_scheme_mode.as_str() {
        "none" => None,
        "bearer" => Some(McpAuthScheme::Bearer),
        "raw_header" => {
            let name = form
                .auth_header_name
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .to_string();
            if name.is_empty() {
                return render_policy_banner(
                    &state.store,
                    &actor,
                    Banner::error("Raw Header auth scheme requires a header name."),
                )
                .await;
            }
            Some(McpAuthScheme::RawHeader { name })
        }
        other => {
            return render_policy_banner(
                &state.store,
                &actor,
                Banner::error(format!("Invalid auth_scheme_mode '{other}'.")),
            )
            .await;
        }
    };

    let url = form
        .url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let api_key_ref = form
        .api_key_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| SecretReference(s.to_string()));
    let allowed_tools: Option<BTreeSet<String>> = form.allowed_tools.as_deref().and_then(|raw| {
        let set: BTreeSet<String> = raw
            .split([',', '\n', '\r'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        (!set.is_empty()).then_some(set)
    });

    let server_policy = McpServerPolicy {
        enabled: form.enabled.is_some(),
        allowed_roles,
        access_tier,
        url,
        auth_scheme,
        allowed_tools,
        api_key_ref,
    };

    mutate_and_publish(&state, &actor, |policy| {
        policy
            .mcp
            .servers
            .insert(McpServerId(id.clone()), server_policy.clone());
        Ok(format!("Saved MCP server '{id}'"))
    })
    .await
}

pub async fn toggle_mcp_server_enabled_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<McpServerIdForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let key = McpServerId(form.server_id.trim().to_string());

    mutate_and_publish(&state, &actor, |policy| {
        let Some(spec) = policy.mcp.servers.get_mut(&key) else {
            return Err(format!("Unknown MCP server '{}'.", key.0));
        };
        spec.enabled = !spec.enabled;
        let next = if spec.enabled { "enabled" } else { "disabled" };
        Ok(format!("MCP server '{}' is now {next}", key.0))
    })
    .await
}

pub async fn delete_mcp_server_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<McpServerIdForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let key = McpServerId(form.server_id.trim().to_string());

    mutate_and_publish(&state, &actor, |policy| {
        if policy.mcp.servers.remove(&key).is_none() {
            return Err(format!("Unknown MCP server '{}'.", key.0));
        }
        Ok(format!("Deleted MCP server '{}'", key.0))
    })
    .await
}

pub async fn rollback_policy_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(target_ver): Path<u64>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let current = state.store.latest_policy().await?;
    let banner = match state
        .store
        .rollback_policy(PolicyVersion(target_ver), &actor, Some(current.version.0))
        .await
    {
        Ok((published, env)) => {
            state.hub.publish(env);
            Banner::notice(format!(
                "Rolled back to v{target_ver} as policy v{}.",
                published.version.0
            ))
        }
        Err(err) => Banner::error(format!("Rollback failed: {err}")),
    };

    render_policy_banner(&state.store, &actor, banner).await
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn mutate_and_publish<S: SwarmStore>(
    state: &AppState<S>,
    actor: &str,
    mutate: impl FnOnce(&mut AdminPolicy) -> Result<String, String>,
) -> Result<Html<String>, UiError> {
    let mut policy = state.store.latest_policy().await?;
    let expected_ver = policy.version.0;

    let msg = match mutate(&mut policy) {
        Ok(m) => m,
        Err(err_msg) => {
            return render_policy_banner(&state.store, actor, Banner::error(err_msg)).await;
        }
    };

    let banner = match state
        .store
        .publish_policy(policy, actor, Some(expected_ver))
        .await
    {
        Ok((published, env)) => {
            state.hub.publish(env);
            Banner::notice(format!(
                "{msg} (published policy v{}).",
                published.version.0
            ))
        }
        Err(err) => Banner::error(format!("Failed to publish policy: {err}")),
    };

    render_policy_banner(&state.store, actor, banner).await
}

async fn render_policy_banner<S: SwarmStore>(
    store: &S,
    actor: &str,
    banner: Banner,
) -> Result<Html<String>, UiError> {
    let live = load_policy_live(store, actor, Some(banner)).await?;
    render_html(PolicyLiveTemplate { live })
}

async fn load_policy_live<S: SwarmStore>(
    store: &S,
    actor: &str,
    banner: Option<Banner>,
) -> Result<PolicyLiveData, UiError> {
    let policy = store.latest_policy().await?;
    load_policy_live_with(store, policy, actor, banner).await
}

async fn load_policy_live_with<S: SwarmStore>(
    store: &S,
    policy: AdminPolicy,
    actor: &str,
    banner: Option<Banner>,
) -> Result<PolicyLiveData, UiError> {
    let history = store.list_policy_versions(20).await?;

    let allowed_users = effective_set_entries(&policy.access.allowed_users);
    let admins = effective_set_entries(&policy.access.admin_users);
    let can_remove_admin = admins.len() > 1;
    let admin_rows = admins
        .into_iter()
        .map(|email| AdminRow {
            can_revoke: can_remove_admin && email != actor,
            email,
        })
        .collect();

    let upstreams = map_upstream_rows(&policy.models.allowed_upstreams);

    let models = policy
        .models
        .models
        .iter()
        .map(|(id, spec)| {
            let roles: Vec<&str> = [AgentRole::Planner, AgentRole::Worker, AgentRole::Auditor]
                .into_iter()
                .filter(|r| match &spec.allowed_roles {
                    PolicySet::Locked { values } => values.contains(r),
                    PolicySet::SubsetOf { allowed, .. } => allowed.contains(r),
                    PolicySet::SupersetOf { default, .. } => default.contains(r),
                })
                .map(agent_role_label)
                .collect();
            let fs_label = match &spec.fs_access_mode {
                PolicyScalar::Locked { value } => format!("locked ({value})"),
                PolicyScalar::Bounded { max: Some(hi), .. } => format!("up to {hi}"),
                _ => "read-write".into(),
            };
            ModelRow {
                id_encoded: encode_query_component(&id.0),
                id: id.0.clone(),
                description: spec.description.clone(),
                enabled: spec.enabled,
                roles_label: roles.join(", "),
                fs_label,
                max_context: format_tokens(spec.max_context_size),
                base_url: spec
                    .base_url
                    .clone()
                    .unwrap_or_else(|| format!("default ({})", policy.models.default_base_url)),
                tls_server_name: spec.tls_server_name.clone().unwrap_or_default(),
            }
        })
        .collect();

    let unlisted_fs_mode = match &policy.models.unlisted_fs_access_mode {
        PolicyScalar::Locked {
            value: FsAccessMode::ReadOnly,
        }
        | PolicyScalar::Bounded {
            max: Some(FsAccessMode::ReadOnly),
            ..
        } => "read_only".into(),
        _ => "read_write".into(),
    };

    let (workers_default, workers_max) = scalar_default_max(&policy.problems.max_parallel_workers);
    let (turns_default, turns_max) = scalar_default_max(&policy.problems.max_planner_turns);
    let (timeout_default, timeout_max) = scalar_default_max(&policy.problems.task_timeout_secs);

    let (reviewed_tools_mode, def_set, req_set) = match &policy.audit.reviewed_tools {
        PolicySet::Locked { values } => ("locked", values.clone(), values.clone()),
        PolicySet::SubsetOf { default, .. } => ("subset_of", default.clone(), BTreeSet::new()),
        PolicySet::SupersetOf { default, required } => {
            ("superset_of", default.clone(), required.clone())
        }
    };
    let all_tools = [
        (ToolCategory::ShellExec, "shell_exec"),
        (ToolCategory::FileWrite, "file_write"),
        (ToolCategory::FileDelete, "file_delete"),
        (ToolCategory::Network, "network"),
        (ToolCategory::Subagent, "subagent"),
        (ToolCategory::McpTool, "mcp_tool"),
    ];
    let tools: Vec<ToolAuditRow> = all_tools
        .iter()
        .map(|&(cat, key)| ToolAuditRow {
            key,
            in_default: def_set.contains(&cat),
            in_required: req_set.contains(&cat),
        })
        .collect();
    let reviewed_summary = {
        let names: Vec<&str> = all_tools
            .iter()
            .filter(|(cat, _)| def_set.contains(cat))
            .map(|(_, key)| *key)
            .collect();
        if names.is_empty() {
            "none".into()
        } else {
            names.join(", ")
        }
    };
    let (tp_val, tp_label) = format_policy_toggle(policy.audit.on_task_proposed);
    let (wt_val, wt_label) = format_policy_toggle(policy.audit.on_worker_tool);
    let audit = AuditSnapshot {
        on_task_proposed: tp_val.into(),
        on_task_proposed_label: tp_label.into(),
        on_worker_tool: wt_val.into(),
        on_worker_tool_label: wt_label.into(),
        fail_closed_on_error: policy.audit.fail_closed_on_error,
        reviewed_tools_mode: reviewed_tools_mode.into(),
        reviewed_summary,
        tools,
    };

    let rlimits = RLimitsSnapshot {
        memory_mib: rlimit_field_snapshot(&policy.rlimits.max_memory_bytes, MIB, " MiB"),
        cpu_secs: rlimit_field_snapshot(&policy.rlimits.max_cpu_secs, 1, "s"),
        open_files: rlimit_field_snapshot(&policy.rlimits.max_open_files, 1, ""),
        processes: rlimit_field_snapshot(&policy.rlimits.max_processes, 1, ""),
    };

    let mcp_servers = policy
        .mcp
        .servers
        .iter()
        .map(|(id, spec)| {
            let roles: Vec<&str> = [AgentRole::Planner, AgentRole::Worker, AgentRole::Auditor]
                .into_iter()
                .filter(|r| spec.allowed_roles.contains(r))
                .map(agent_role_label)
                .collect();
            let auth_label = match &spec.auth_scheme {
                None => "default (bearer)".into(),
                Some(McpAuthScheme::Bearer) => "bearer".into(),
                Some(McpAuthScheme::RawHeader { name }) => format!("header: {name}"),
            };
            let tools_label = match &spec.allowed_tools {
                None => "unrestricted".into(),
                Some(set) => set.iter().cloned().collect::<Vec<_>>().join(", "),
            };
            McpServerRow {
                id_encoded: encode_query_component(&id.0),
                id: id.0.clone(),
                enabled: spec.enabled,
                access_tier: mcp_access_as_str(spec.access_tier).into(),
                roles_label: roles.join(", "),
                url_label: spec
                    .url
                    .clone()
                    .unwrap_or_else(|| "host-local / stdio".into()),
                auth_label,
                tools_label,
                api_key_ref: spec
                    .api_key_ref
                    .as_ref()
                    .map(|r| r.0.clone())
                    .unwrap_or_default(),
            }
        })
        .collect();

    let mcp = McpSnapshot {
        require_upstream_mtls: policy.mcp.require_upstream_mtls,
        allow_stdio_servers: policy.mcp.allow_stdio_servers,
        unlisted_allowed: policy.mcp.unlisted_allowed,
        unlisted_access_tier: mcp_access_as_str(policy.mcp.unlisted_access_tier).into(),
        unlisted_role_planner: policy
            .mcp
            .unlisted_allowed_roles
            .contains(&AgentRole::Planner),
        unlisted_role_worker: policy
            .mcp
            .unlisted_allowed_roles
            .contains(&AgentRole::Worker),
        unlisted_role_auditor: policy
            .mcp
            .unlisted_allowed_roles
            .contains(&AgentRole::Auditor),
        upstreams: map_upstream_rows(&policy.mcp.allowed_upstreams),
        servers: mcp_servers,
    };

    Ok(PolicyLiveData {
        version: policy.version.0,
        default_base_url: policy.models.default_base_url,
        default_tls_server_name: policy.models.default_tls_server_name.unwrap_or_default(),
        require_upstream_mtls: policy.models.require_upstream_mtls,
        unlisted_models_allowed: policy.models.unlisted_allowed,
        unlisted_fs_mode,
        allowed_users,
        admin_rows,
        upstreams,
        models,
        limits: LimitsSnapshot {
            workers_default,
            workers_max,
            turns_default,
            turns_max,
            timeout_default,
            timeout_max,
        },
        audit,
        rlimits,
        mcp,
        history,
        banner,
    })
}

fn default_model_form(default_base_url: &str) -> ModelFormData {
    ModelFormData {
        is_edit: false,
        model_id: String::new(),
        description: String::new(),
        max_context_size: DEFAULT_MAX_CONTEXT_SIZE,
        role_planner: false,
        role_worker: true,
        role_auditor: false,
        max_fs_mode: "read_only".into(),
        base_url: String::new(),
        default_base_url: default_base_url.to_string(),
        tls_server_name: String::new(),
        api_key_ref: String::new(),
        enabled: true,
    }
}

fn default_mcp_form() -> McpServerFormData {
    McpServerFormData {
        is_edit: false,
        server_id: String::new(),
        access_tier: "read_only".into(),
        role_planner: false,
        role_worker: true,
        role_auditor: false,
        url: String::new(),
        auth_scheme_mode: "none".into(),
        auth_header_name: String::new(),
        api_key_ref: String::new(),
        allowed_tools: String::new(),
        enabled: true,
    }
}

fn build_raw_policy_form(policy: &AdminPolicy) -> RawPolicyFormData {
    RawPolicyFormData {
        version: policy.version.0,
        policy_json: serde_json::to_string_pretty(policy).unwrap_or_else(|_| "{}".into()),
    }
}

fn map_upstream_rows(set: &BTreeSet<AllowedUpstream>) -> Vec<UpstreamRow> {
    set.iter()
        .map(|u| {
            let scheme = match u.scheme {
                AllowedScheme::HttpsOnly => "https_only",
                AllowedScheme::HttpOrHttps => "http_or_https",
            }
            .to_string();
            let (port_mode, port_exact, port_min, port_max, port_disp) = match u.port {
                PortRule::Any => (
                    "any",
                    String::new(),
                    String::new(),
                    String::new(),
                    "*".into(),
                ),
                PortRule::Exact { port } => (
                    "exact",
                    port.to_string(),
                    String::new(),
                    String::new(),
                    port.to_string(),
                ),
                PortRule::Range { min, max } => (
                    "range",
                    String::new(),
                    min.to_string(),
                    max.to_string(),
                    format!("{min}-{max}"),
                ),
            };
            let scheme_disp = match u.scheme {
                AllowedScheme::HttpsOnly => "https",
                AllowedScheme::HttpOrHttps => "http|https",
            };
            UpstreamRow {
                display: format!("{scheme_disp}://{}:{port_disp}", u.host),
                scheme,
                host: u.host.clone(),
                port_mode: port_mode.to_string(),
                port_exact,
                port_min,
                port_max,
            }
        })
        .collect()
}

fn rlimit_field_snapshot(
    rule: &PolicyScalar<u64>,
    divisor: u64,
    unit: &str,
) -> RLimitFieldSnapshot {
    let div = divisor.max(1);
    match rule {
        PolicyScalar::Locked { value } => {
            let v = value / div;
            RLimitFieldSnapshot {
                default: v,
                min_str: v.to_string(),
                max_str: v.to_string(),
                display: format!("locked at {v}{unit}"),
            }
        }
        PolicyScalar::Bounded { default, min, max } => {
            let d = default / div;
            let lo = min.map(|v| v.div_ceil(div));
            let hi = max.map(|v| v / div);
            let bounds = match (lo, hi) {
                (Some(a), Some(b)) => format!("min {a}{unit}, max {b}{unit}"),
                (Some(a), None) => format!("min {a}{unit}"),
                (None, Some(b)) => format!("max {b}{unit}"),
                (None, None) => "unbounded".into(),
            };
            RLimitFieldSnapshot {
                default: d,
                min_str: lo.map(|v| v.to_string()).unwrap_or_default(),
                max_str: hi.map(|v| v.to_string()).unwrap_or_default(),
                display: format!("default {d}{unit} ({bounds})"),
            }
        }
        PolicyScalar::Default { value } => {
            let v = value / div;
            RLimitFieldSnapshot {
                default: v,
                min_str: String::new(),
                max_str: String::new(),
                display: format!("default {v}{unit} (unbounded)"),
            }
        }
    }
}

fn format_policy_toggle(rule: PolicyToggle) -> (&'static str, &'static str) {
    match rule {
        PolicyToggle::Locked { value: true } => ("locked_true", "locked on"),
        PolicyToggle::Locked { value: false } => ("locked_false", "locked off"),
        PolicyToggle::Default { value: true } => ("default_true", "default on"),
        PolicyToggle::Default { value: false } => ("default_false", "default off"),
    }
}

fn parse_policy_toggle(raw: &str) -> Result<PolicyToggle, String> {
    match raw {
        "locked_true" => Ok(PolicyToggle::Locked { value: true }),
        "locked_false" => Ok(PolicyToggle::Locked { value: false }),
        "default_true" => Ok(PolicyToggle::Default { value: true }),
        "default_false" => Ok(PolicyToggle::Default { value: false }),
        other => Err(format!("Invalid toggle value '{other}'.")),
    }
}

fn mcp_access_as_str(mode: McpAccessMode) -> &'static str {
    match mode {
        McpAccessMode::ReadOnly => "read_only",
        McpAccessMode::Mutating => "mutating",
    }
}

fn parse_mcp_access_mode(raw: &str) -> Result<McpAccessMode, String> {
    match raw {
        "read_only" => Ok(McpAccessMode::ReadOnly),
        "mutating" => Ok(McpAccessMode::Mutating),
        other => Err(format!("Invalid MCP access_tier '{other}'.")),
    }
}

fn agent_role_label(role: AgentRole) -> &'static str {
    match role {
        AgentRole::Planner => "planner",
        AgentRole::Worker => "worker",
        AgentRole::Auditor => "auditor",
    }
}

fn encode_query_component(raw: &str) -> String {
    url::form_urlencoded::byte_serialize(raw.as_bytes()).collect()
}

fn parse_optional_u64(raw: Option<&str>, label: &str) -> Result<Option<u64>, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    s.parse::<u64>()
        .map(Some)
        .map_err(|_| format!("{label} must be a non-negative integer."))
}

fn parse_upstream_form(form: &UpstreamForm) -> Result<AllowedUpstream, String> {
    let host = form.host.trim().to_ascii_lowercase();
    if host.is_empty()
        || host.contains('/')
        || host.contains(':')
        || host.contains(char::is_whitespace)
    {
        return Err("Host must be a bare hostname or IPv4 address (no scheme or port).".into());
    }
    let scheme = match form.scheme.as_str() {
        "https_only" => AllowedScheme::HttpsOnly,
        "http_or_https" => AllowedScheme::HttpOrHttps,
        other => return Err(format!("Invalid scheme '{other}'.")),
    };
    let port = match form.port_mode.as_str() {
        "any" => PortRule::Any,
        "exact" => {
            let p = form
                .port_exact
                .as_deref()
                .unwrap_or("")
                .trim()
                .parse::<u16>()
                .map_err(|_| "Exact port must be a number between 1 and 65535.".to_string())?;
            if p == 0 {
                return Err("Exact port must be nonzero".into());
            }
            PortRule::Exact { port: p }
        }
        "range" => {
            let min = form
                .port_min
                .as_deref()
                .unwrap_or("")
                .trim()
                .parse::<u16>()
                .map_err(|_| "Port min must be a valid u16.".to_string())?;
            let max = form
                .port_max
                .as_deref()
                .unwrap_or("")
                .trim()
                .parse::<u16>()
                .map_err(|_| "Port max must be a valid u16.".to_string())?;
            PortRule::Range { min, max }
        }
        other => return Err(format!("Invalid port_mode '{other}'.")),
    };
    Ok(AllowedUpstream { scheme, host, port })
}

fn scalar_default_max(rule: &PolicyScalar<u64>) -> (u64, u64) {
    match rule {
        PolicyScalar::Locked { value } => (*value, *value),
        PolicyScalar::Bounded { default, max, .. } => (*default, max.unwrap_or(*default)),
        PolicyScalar::Default { value } => (*value, *value),
    }
}

fn effective_set_entries(rule: &PolicySet<String>) -> Vec<String> {
    match rule {
        PolicySet::Locked { values } => values.iter().cloned().collect(),
        PolicySet::SubsetOf { default, .. } | PolicySet::SupersetOf { default, .. } => {
            default.iter().cloned().collect()
        }
    }
}

fn mutate_set_add(rule: &mut PolicySet<String>, email: &str, field: &str) -> Result<(), String> {
    match rule {
        PolicySet::SupersetOf { default, .. } => {
            default.insert(email.to_string());
            Ok(())
        }
        PolicySet::SubsetOf { default, allowed } => {
            if !allowed.contains(email) {
                return Err(format!(
                    "'{email}' is outside policy allowed set for {field}."
                ));
            }
            default.insert(email.to_string());
            Ok(())
        }
        PolicySet::Locked { .. } => Err(format!(
            "access.{field} is locked by policy; use the Raw JSON editor or API to modify."
        )),
    }
}

fn mutate_set_remove(rule: &mut PolicySet<String>, email: &str, field: &str) -> Result<(), String> {
    match rule {
        PolicySet::SupersetOf { default, required } => {
            if required.contains(email) {
                return Err(format!(
                    "'{email}' is in required {field} and cannot be removed."
                ));
            }
            default.remove(email);
            Ok(())
        }
        PolicySet::SubsetOf { default, .. } => {
            default.remove(email);
            Ok(())
        }
        PolicySet::Locked { .. } => Err(format!(
            "access.{field} is locked by policy; use the Raw JSON editor or API to modify."
        )),
    }
}
