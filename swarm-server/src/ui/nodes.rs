use askama::Template;
use axum::{
    Extension,
    extract::{Path, State},
    response::Html,
};

use swarm_core::{
    config::{
        host::HostMcpServerConfig,
        primitives::{HarnessKind, McpAuthScheme},
    },
    protocol::{NodeId, SseEvent},
};
use swarm_store::SwarmStore;

use crate::{
    state::AppState,
    tls::{AuthenticatedClient, ensure_node_owner, ensure_user_allowed},
    ui::{Banner, UiError, format_tokens, is_admin_client, render_html},
};

// ---------------------------------------------------------------------------
// View Models & Askama Templates
// ---------------------------------------------------------------------------

struct PendingWorkItemView {
    kind: String,
    problem_id: String,
    detail: String,
}

struct HarnessRowView {
    kind: String,
    bin: String,
    runtime_ro_dirs: String,
}

struct HostModelRowView {
    id: String,
    max_context: String,
    max_fs_mode: String,
    endpoint: String,
    has_local_api_key: bool,
}

struct HostMcpRowView {
    id: String,
    transport: String,
    target: String,
    details: String,
}

struct RLimitCapView {
    max_memory: String,
    max_cpu: String,
    max_open_files: String,
    max_processes: String,
}

struct NodeCardView {
    node_id: String,
    username: String,
    hostname: String,
    owner_email: String,
    profile_hash: String,
    updated_at: String,
    outbox_head_seq: i64,
    pending_items: Vec<PendingWorkItemView>,
    planner_harness: String,
    planner_model: String,
    worker_harness: String,
    worker_models: String,
    worker_inherit_policy: bool,
    auditor_harness: String,
    auditor_model: String,
    bwrap_bin: String,
    bwrap_version: String,
    pasta_bin: String,
    pasta_version: String,
    default_scratch_dir: String,
    cap_userns: bool,
    cap_die_with_parent: bool,
    cap_clearenv: bool,
    ca_bundle_path: String,
    pfx_path: String,
    local_rlimits_cap: Option<RLimitCapView>,
    harnesses: Vec<HarnessRowView>,
    models: Vec<HostModelRowView>,
    mcps: Vec<HostMcpRowView>,
}

struct NodesLiveData {
    nodes: Vec<NodeCardView>,
    banner: Option<Banner>,
}

#[derive(Template)]
#[template(path = "nodes.html")]
struct NodesPageTemplate {
    title: String,
    actor: String,
    is_admin: bool,
    live: NodesLiveData,
}

#[derive(Template)]
#[template(path = "partials/nodes_list.html")]
struct NodesListPartialTemplate {
    live: NodesLiveData,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

pub async fn nodes_page<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_user_allowed(&state.store, &client).await?;
    let is_admin = is_admin_client(&state.store, &client).await;
    let owner_filter = (!is_admin).then_some(actor.as_str());
    let live = load_nodes_live(&state.store, owner_filter, None).await?;

    render_html(NodesPageTemplate {
        title: "Registered Nodes".into(),
        actor,
        is_admin,
        live,
    })
}

pub async fn nodes_partial<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_user_allowed(&state.store, &client).await?;
    let is_admin = is_admin_client(&state.store, &client).await;
    let owner_filter = (!is_admin).then_some(actor.as_str());
    let live = load_nodes_live(&state.store, owner_filter, None).await?;

    render_html(NodesListPartialTemplate { live })
}

pub async fn reconcile_node_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(node_id): Path<NodeId>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_user_allowed(&state.store, &client).await?;
    ensure_node_owner(&state.store, &client, &node_id).await?;
    let is_admin = is_admin_client(&state.store, &client).await;
    let owner_filter = (!is_admin).then_some(actor.as_str());

    let banner = match state.store.reconcile_node_on_startup(&node_id).await {
        Ok(outbox) => {
            let emitted = outbox.len();
            state.hub.publish_all(outbox);
            if emitted == 0 {
                Banner::notice(format!(
                    "Node '{}' is clean (no orphaned tasks or planner turns found).",
                    node_id.0
                ))
            } else {
                Banner::notice(format!(
                    "Reconciled node '{}' ({emitted} outbox event(s) emitted).",
                    node_id.0
                ))
            }
        }
        Err(err) => Banner::error(format!("Failed to reconcile node '{}': {err}", node_id.0)),
    };

    let live = load_nodes_live(&state.store, owner_filter, Some(banner)).await?;
    render_html(NodesListPartialTemplate { live })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn load_nodes_live<S: SwarmStore>(
    store: &S,
    owner_filter: Option<&str>,
    banner: Option<Banner>,
) -> Result<NodesLiveData, UiError> {
    let summaries = store.list_nodes(owner_filter).await?;
    let mut nodes = Vec::with_capacity(summaries.len());

    for n in summaries {
        let owner_email = store
            .node_owner_email(&n.node_id)
            .await?
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unassigned".to_string());
        let pending = store.pending_work_for_node(&n.node_id).await?;

        let pending_items = pending
            .events
            .into_iter()
            .filter_map(|ev| match ev {
                SseEvent::WakePlanner {
                    problem_id,
                    revision,
                    ..
                } => Some(PendingWorkItemView {
                    kind: "wake_planner".into(),
                    problem_id: problem_id.0,
                    detail: format!("rev {revision}"),
                }),
                SseEvent::AuditTaskProposal {
                    problem_id,
                    task_id,
                    ..
                } => Some(PendingWorkItemView {
                    kind: "audit_proposal".into(),
                    problem_id: problem_id.0,
                    detail: format!("task {}", task_id.0),
                }),
                SseEvent::DispatchWorker {
                    problem_id,
                    task_id,
                    ..
                } => Some(PendingWorkItemView {
                    kind: "dispatch_worker".into(),
                    problem_id: problem_id.0,
                    detail: format!("task {}", task_id.0),
                }),
                SseEvent::KillWorker {
                    problem_id,
                    task_id,
                    ..
                } => Some(PendingWorkItemView {
                    kind: "kill_worker".into(),
                    problem_id: problem_id.0,
                    detail: format!("task {}", task_id.0),
                }),
                SseEvent::KillPlanner { problem_id, .. } => Some(PendingWorkItemView {
                    kind: "kill_planner".into(),
                    problem_id: problem_id.0,
                    detail: String::new(),
                }),
                SseEvent::PolicyUpdated { .. } | SseEvent::ProblemUpdated { .. } => None,
            })
            .collect();

        let p = n.profile;
        let harnesses = p
            .harnesses
            .iter()
            .map(|(kind, cfg)| HarnessRowView {
                kind: format_harness_kind(*kind).into(),
                bin: cfg.bin.display().to_string(),
                runtime_ro_dirs: cfg
                    .runtime_ro_dirs
                    .iter()
                    .map(|d| d.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
            })
            .collect();

        let models = p
            .models
            .iter()
            .map(|(id, cfg)| {
                let endpoint = match (&cfg.base_url, &cfg.tls_server_name) {
                    (Some(url), Some(sni)) => format!("{url} (TLS SAN: {sni})"),
                    (Some(url), None) => url.clone(),
                    (None, Some(sni)) => format!("policy default (TLS SAN: {sni})"),
                    (None, None) => "policy default".into(),
                };
                HostModelRowView {
                    id: id.0.clone(),
                    max_context: cfg
                        .max_context_size
                        .map(format_tokens)
                        .unwrap_or_else(|| "policy default".into()),
                    max_fs_mode: cfg
                        .max_fs_access_mode
                        .map(|m| m.to_string())
                        .unwrap_or_else(|| "policy default".into()),
                    endpoint,
                    has_local_api_key: cfg.has_local_api_key,
                }
            })
            .collect();

        let mcps = p
            .mcps
            .iter()
            .map(|(id, cfg)| match cfg {
                HostMcpServerConfig::Http {
                    url,
                    auth_scheme,
                    has_local_token,
                } => {
                    let auth = match auth_scheme {
                        Some(McpAuthScheme::Bearer) => "bearer",
                        Some(McpAuthScheme::RawHeader { name }) => name.as_str(),
                        None => "policy default",
                    };
                    HostMcpRowView {
                        id: id.0.clone(),
                        transport: "http".into(),
                        target: url.clone().unwrap_or_else(|| "policy default".into()),
                        details: format!(
                            "auth: {auth} · local token: {}",
                            if *has_local_token { "yes" } else { "no" }
                        ),
                    }
                }
                HostMcpServerConfig::Stdio {
                    bin,
                    args,
                    runtime_ro_dirs,
                } => {
                    let mut parts = Vec::new();
                    if !args.is_empty() {
                        parts.push(format!("args: {}", args.join(" ")));
                    }
                    if !runtime_ro_dirs.is_empty() {
                        let dirs = runtime_ro_dirs
                            .iter()
                            .map(|d| d.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", ");
                        parts.push(format!("ro_dirs: {dirs}"));
                    }
                    HostMcpRowView {
                        id: id.0.clone(),
                        transport: "stdio".into(),
                        target: bin.display().to_string(),
                        details: if parts.is_empty() {
                            "—".into()
                        } else {
                            parts.join(" · ")
                        },
                    }
                }
            })
            .collect();

        let local_rlimits_cap = p.local_rlimits_cap.map(|cap| RLimitCapView {
            max_memory: cap
                .max_memory_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "policy default".into()),
            max_cpu: cap
                .max_cpu_secs
                .map(|s| format!("{s}s"))
                .unwrap_or_else(|| "policy default".into()),
            max_open_files: cap
                .max_open_files
                .map(|n| n.to_string())
                .unwrap_or_else(|| "policy default".into()),
            max_processes: cap
                .max_processes
                .map(|n| n.to_string())
                .unwrap_or_else(|| "policy default".into()),
        });

        let worker_models = p
            .worker
            .models
            .iter()
            .map(|m| m.0.as_str())
            .collect::<Vec<_>>()
            .join(", ");

        nodes.push(NodeCardView {
            node_id: n.node_id.0,
            username: n.username,
            hostname: n.hostname,
            owner_email,
            profile_hash: n.profile_hash.0,
            updated_at: n.updated_at,
            outbox_head_seq: pending.outbox_head_seq,
            pending_items,
            planner_harness: format_harness_kind(p.planner.harness).into(),
            planner_model: p
                .planner
                .model
                .map(|m| m.0)
                .unwrap_or_else(|| "none".into()),
            worker_harness: format_harness_kind(p.worker.harness).into(),
            worker_models,
            worker_inherit_policy: p.worker.inherit_policy_models,
            auditor_harness: format_harness_kind(p.auditor.harness).into(),
            auditor_model: p
                .auditor
                .model
                .map(|m| m.0)
                .unwrap_or_else(|| "none".into()),
            bwrap_bin: p.sandbox.bwrap_bin.display().to_string(),
            bwrap_version: p.sandbox.bwrap_version_raw,
            pasta_bin: p.sandbox.pasta_bin.display().to_string(),
            pasta_version: p.sandbox.pasta_version_raw,
            default_scratch_dir: p.sandbox.default_scratch_dir.display().to_string(),
            cap_userns: p.sandbox.capabilities.user_namespaces_enabled,
            cap_die_with_parent: p.sandbox.capabilities.bwrap_die_with_parent,
            cap_clearenv: p.sandbox.capabilities.bwrap_clearenv,
            ca_bundle_path: p.identity.ca_bundle_path.display().to_string(),
            pfx_path: p.identity.pfx_path.display().to_string(),
            local_rlimits_cap,
            harnesses,
            models,
            mcps,
        });
    }

    Ok(NodesLiveData { nodes, banner })
}

fn format_harness_kind(kind: HarnessKind) -> &'static str {
    match kind {
        HarnessKind::Claude => "claude",
        HarnessKind::Codex => "codex",
        HarnessKind::Pi => "pi",
    }
}

fn format_bytes(bytes: u64) -> String {
    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;
    if bytes >= GIB && bytes.is_multiple_of(GIB) {
        format!("{} GiB", bytes / GIB)
    } else if bytes >= MIB && bytes.is_multiple_of(MIB) {
        format!("{} MiB", bytes / MIB)
    } else {
        format!("{} bytes", format_tokens(bytes))
    }
}
