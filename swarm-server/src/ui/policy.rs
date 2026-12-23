use std::collections::BTreeSet;

use askama::Template;
use axum::{
    Extension,
    extract::{Form, Path, State},
    response::Html,
};
use serde::Deserialize;

use swarm_core::config::{
    policy::{AdminPolicy, ModelSpec},
    primitives::{
        AgentRole, AllowedScheme, AllowedUpstream, FsAccessMode, ModelId, PolicyScalar, PolicySet,
        PolicyVersion, PortRule, SecretReference,
    },
};
use swarm_store::{PolicyVersionSummary, SwarmStore};

use crate::{
    state::AppState,
    tls::{AuthenticatedClient, ensure_admin_user},
    ui::{Banner, UiError, render_html},
};

// ---------------------------------------------------------------------------
// Forms
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct EmailForm {
    pub email: String,
}

#[derive(Deserialize)]
pub struct ModelsConfigForm {
    pub default_base_url: String,
    pub require_upstream_mtls: Option<String>,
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
    pub role_planner: Option<String>,
    pub role_worker: Option<String>,
    pub role_auditor: Option<String>,
    pub max_fs_mode: String,
    pub base_url: Option<String>,
    pub api_key_ref: Option<String>,
    pub enabled: Option<String>,
}

#[derive(Deserialize)]
pub struct ModelIdForm {
    pub model_id: String,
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
    description: String,
    enabled: bool,
    roles_label: String,
    fs_label: String,
    base_url: String,
}

struct LimitsSnapshot {
    workers_default: u64,
    workers_max: u64,
    turns_default: u64,
    turns_max: u64,
    timeout_default: u64,
    timeout_max: u64,
}

struct PolicyLiveData {
    version: u64,
    default_base_url: String,
    require_upstream_mtls: bool,
    allowed_users: Vec<String>,
    admin_rows: Vec<AdminRow>,
    upstreams: Vec<UpstreamRow>,
    models: Vec<ModelRow>,
    limits: LimitsSnapshot,
    history: Vec<PolicyVersionSummary>,
    banner: Option<Banner>,
}

#[derive(Template)]
#[template(path = "policy.html")]
struct PolicyPageTemplate {
    title: String,
    actor: String,
    is_admin: bool,
    live: PolicyLiveData,
}

#[derive(Template)]
#[template(path = "partials/policy_live.html")]
struct PolicyLiveTemplate {
    live: PolicyLiveData,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

pub async fn policy_page<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let live = load_policy_live(&state.store, &actor, None).await?;
    render_html(PolicyPageTemplate {
        title: "Policy & Access".into(),
        actor,
        is_admin: true,
        live,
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

    mutate_and_publish(&state, &actor, |policy| {
        policy.models.default_base_url = base_url.clone();
        policy.models.require_upstream_mtls = form.require_upstream_mtls.is_some();
        Ok("Updated default upstream URL & mTLS setting".into())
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
        Ok(format!("Added allowed upstream '{}'", rule.host))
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
        Ok(format!("Removed allowed upstream '{}'", rule.host))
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

    let spec = ModelSpec {
        enabled: form.enabled.is_some(),
        allowed_roles: PolicySet::Locked { values: roles },
        description: form.description.trim().to_string(),
        max_context_size: swarm_core::config::defaults::DEFAULT_MAX_CONTEXT_SIZE,
        fs_access_mode,
        base_url,
        tls_server_name: None,
        api_key_ref,
    };

    mutate_and_publish(&state, &actor, |policy| {
        let mut spec = spec.clone();
        if let Some(existing) = policy.models.models.get(&ModelId(id.clone())) {
            spec.tls_server_name = existing.tls_server_name.clone();
            spec.max_context_size = existing.max_context_size;
        }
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

    let upstreams = policy
        .models
        .allowed_upstreams
        .iter()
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
        .collect();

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
                .map(|r| match r {
                    AgentRole::Planner => "planner",
                    AgentRole::Worker => "worker",
                    AgentRole::Auditor => "auditor",
                })
                .collect();
            let fs_label = match &spec.fs_access_mode {
                PolicyScalar::Locked { value } => format!("locked ({value})"),
                PolicyScalar::Bounded { max: Some(hi), .. } => format!("up to {hi}"),
                _ => "read-write".into(),
            };
            ModelRow {
                id: id.0.clone(),
                description: spec.description.clone(),
                enabled: spec.enabled,
                roles_label: roles.join(", "),
                fs_label,
                base_url: spec
                    .base_url
                    .clone()
                    .unwrap_or_else(|| format!("default ({})", policy.models.default_base_url)),
            }
        })
        .collect();

    let (workers_default, workers_max) = scalar_default_max(&policy.problems.max_parallel_workers);
    let (turns_default, turns_max) = scalar_default_max(&policy.problems.max_planner_turns);
    let (timeout_default, timeout_max) = scalar_default_max(&policy.problems.task_timeout_secs);

    Ok(PolicyLiveData {
        version: policy.version.0,
        default_base_url: policy.models.default_base_url,
        require_upstream_mtls: policy.models.require_upstream_mtls,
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
        history,
        banner,
    })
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
            "access.{field} is locked by policy; publish via API to modify."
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
            "access.{field} is locked by policy; publish via API to modify."
        )),
    }
}
