use std::collections::BTreeSet;
use std::path::PathBuf;

use axum::extract::{Form, Path, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use serde::Deserialize;

use swarm_core::{
    config::{
        jobs::ProblemSpec,
        policy::AdminPolicy,
        primitives::{RLimitOverride, SetPolicy},
    },
    protocol::ProblemId,
    state::{PlannerStatus, ProblemStatus},
};
use swarm_store::{ProblemDetailView, ProblemSummary, SwarmStore};

use crate::errors::ApiError;
use crate::state::AppState;
use crate::tls::{AuthenticatedClient, ensure_admin_user, ensure_user_allowed};

const HTMX_SCRIPT_URL: &str = "https://unpkg.com/htmx.org@2.0.4";

pub fn ui_router<S: SwarmStore + Clone + 'static>() -> Router<AppState<S>> {
    Router::new()
        .route("/", get(problems_page::<S>))
        .route("/problems", get(problems_page::<S>).post(create_problem_ui::<S>))
        .route("/partials/problems", get(problems_partial::<S>))
        .route("/problems/{problem_id}", get(problem_detail_page::<S>))
        .route("/partials/problems/{problem_id}", get(problem_detail_partial::<S>))
        .route(
            "/problems/{problem_id}/messages",
            post(submit_message_ui::<S>),
        )
        .route("/problems/{problem_id}/cancel", post(cancel_problem_ui::<S>))
        .route("/policy", get(policy_page::<S>))
        .route("/partials/policy", get(policy_partial::<S>))
        .route("/policy/allowed-users/add", post(add_allowed_user_ui::<S>))
        .route(
            "/policy/allowed-users/remove",
            post(remove_allowed_user_ui::<S>),
        )
}

#[derive(Deserialize)]
pub struct ProblemsQuery {
    pub limit: Option<i64>,
}

#[derive(Deserialize)]
pub struct CreateProblemForm {
    pub target_node_id: String,
    pub statement: String,
    pub project_directory: String,
    pub task_timeout_secs: Option<String>,
    pub max_parallel_workers: Option<String>,
}

#[derive(Deserialize)]
pub struct MessageForm {
    pub body: String,
    pub expected_revision: Option<u64>,
}

#[derive(Deserialize)]
pub struct CancelForm {
    pub expected_revision: Option<u64>,
}

async fn problems_page<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Query(query): Query<ProblemsQuery>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_user_allowed(&state.store, &client).await?;
    let nodes = state.store.list_nodes().await?;
    let problems = state.store.list_problems(query.limit.unwrap_or(50)).await?;
    let policy_ver = state
        .store
        .latest_policy()
        .await
        .map(|p| p.version.0)
        .unwrap_or(0);

    let mut node_options = String::new();
    for n in &nodes {
        let label = format!("{} ({}@{})", n.node_id.0, n.username, n.hostname);
        node_options.push_str(&format!(
            "<option value=\"{}\">{}</option>\n",
            escape_attr(&n.node_id.0),
            escape_html(&label)
        ));
    }

    let table_html = render_problems_table(&problems);
    let body = format!(
        r##"
        <section class="grid">
          <article class="card">
            <h2>New Problem</h2>
            <p class="muted">Submitting as <strong>{actor}</strong> over mTLS.</p>
            <div id="create-problem-feedback"></div>
            <form hx-post="/ui/problems" hx-target="#create-problem-feedback" hx-swap="innerHTML">
              <label>
                Target Node
                <select name="target_node_id" required>
                  {node_options}
                </select>
              </label>
              <label>
                Project Directory (on target host)
                <input type="text" name="project_directory" placeholder="/path/to/project" required />
              </label>
              <label>
                Problem Statement
                <textarea name="statement" rows="4" placeholder="Describe the task for the Planner..." required></textarea>
              </label>
              <div class="row">
                <label>
                  Task Timeout (secs, optional)
                  <input type="number" name="task_timeout_secs" min="60" placeholder="default" />
                </label>
                <label>
                  Max Parallel Workers (optional)
                  <input type="number" name="max_parallel_workers" min="1" max="8" placeholder="default" />
                </label>
              </div>
              <button type="submit">Launch Problem</button>
            </form>
          </article>

          <article class="card">
            <div class="card-header">
              <h2>Problems</h2>
              <span class="badge">Policy v{policy_ver}</span>
            </div>
            <div id="problems-list"
                 hx-get="/ui/partials/problems"
                 hx-trigger="every 3s"
                 hx-swap="innerHTML">
              {table_html}
            </div>
          </article>
        </section>
        "##,
        actor = escape_html(&actor),
        node_options = node_options,
        policy_ver = policy_ver,
        table_html = table_html,
    );

    Ok(Html(wrap_layout("Swarm Problems", &actor, &body)))
}

async fn problems_partial<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Query(query): Query<ProblemsQuery>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_user_allowed(&state.store, &client).await?;
    let problems = state.store.list_problems(query.limit.unwrap_or(50)).await?;
    Ok(Html(render_problems_table(&problems)))
}

async fn create_problem_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<CreateProblemForm>,
) -> Result<Response, UiError> {
    let actor = ensure_user_allowed(&state.store, &client).await?;

    if form.target_node_id.trim().is_empty()
        || form.target_node_id.chars().any(|c| {
            matches!(c, '/' | '\\' | '?' | '#' | '%') || c.is_whitespace() || c.is_control()
        })
    {
        return Ok(alert_html(
            StatusCode::BAD_REQUEST,
            "Target node ID is missing or invalid.",
        ));
    }
    if form.statement.trim().is_empty() {
        return Ok(alert_html(
            StatusCode::BAD_REQUEST,
            "Problem statement must not be empty.",
        ));
    }
    if form.project_directory.trim().is_empty() {
        return Ok(alert_html(
            StatusCode::BAD_REQUEST,
            "Project directory must not be empty.",
        ));
    }

    let task_timeout_secs = match parse_optional_u64(form.task_timeout_secs.as_deref()) {
        Ok(v) => v,
        Err(msg) => return Ok(alert_html(StatusCode::BAD_REQUEST, &msg)),
    };
    let max_parallel_workers = match parse_optional_u64(form.max_parallel_workers.as_deref()) {
        Ok(v) => v,
        Err(msg) => return Ok(alert_html(StatusCode::BAD_REQUEST, &msg)),
    };

    let spec = ProblemSpec {
        statement: form.statement,
        project_directory: PathBuf::from(form.project_directory.trim()),
        agent_root_directory: None,
        scratch_directory: None,
        additional_mounts: vec![],
        planner: None,
        worker: None,
        auditor: None,
        mcp_servers: BTreeSet::new(),
        max_planner_turns: None,
        max_parallel_workers,
        task_timeout_secs,
        rlimits: RLimitOverride::default(),
        env: Default::default(),
    };

    let target_node = swarm_core::protocol::NodeId(form.target_node_id.trim().to_string());
    match state.store.create_problem(&target_node, &actor, spec).await {
        Ok((agg, outbox)) => {
            state.hub.publish_all(outbox);
            let mut headers = HeaderMap::new();
            let redirect_val = HeaderValue::from_str(&format!("/ui/problems/{}", agg.id.0))
                .unwrap_or_else(|_| HeaderValue::from_static("/ui/problems"));
            headers.insert("HX-Redirect", redirect_val);
            Ok((StatusCode::CREATED, headers, Html(String::new())).into_response())
        }
        Err(err) => Ok(alert_html(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!("Could not create problem: {err}"),
        )),
    }
}

async fn problem_detail_page<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_user_allowed(&state.store, &client).await?;
    let view = state.store.get_problem_view(&problem_id).await?;
    let inner = render_problem_detail(&view);
    let body = format!(
        r##"
        <div class="breadcrumb"><a href="/ui/problems">&larr; Back to Problems</a></div>
        <div id="problem-detail"
             hx-get="/ui/partials/problems/{pid}"
             hx-trigger="every 2s"
             hx-swap="innerHTML">
          {inner}
        </div>
        "##,
        pid = escape_attr(&problem_id.0),
        inner = inner,
    );
    Ok(Html(wrap_layout(
        &format!("Problem {}", problem_id.0),
        &actor,
        &body,
    )))
}

async fn problem_detail_partial<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_user_allowed(&state.store, &client).await?;
    let view = state.store.get_problem_view(&problem_id).await?;
    Ok(Html(render_problem_detail(&view)))
}

async fn submit_message_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
    Form(form): Form<MessageForm>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_user_allowed(&state.store, &client).await?;
    if form.body.trim().is_empty() {
        let view = state.store.get_problem_view(&problem_id).await?;
        let mut out = alert_banner("Message body must not be empty.");
        out.push_str(&render_problem_detail(&view));
        return Ok(Html(out));
    }

    match state
        .store
        .submit_user_message(&problem_id, form.body, form.expected_revision)
        .await
    {
        Ok((_, _, outbox)) => {
            state.hub.publish_all(outbox);
            let view = state.store.get_problem_view(&problem_id).await?;
            Ok(Html(render_problem_detail(&view)))
        }
        Err(err) => {
            let view = state.store.get_problem_view(&problem_id).await?;
            let mut out = alert_banner(&format!("Message rejected: {err}"));
            out.push_str(&render_problem_detail(&view));
            Ok(Html(out))
        }
    }
}

async fn cancel_problem_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(problem_id): Path<ProblemId>,
    Form(form): Form<CancelForm>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_user_allowed(&state.store, &client).await?;
    match state
        .store
        .apply_problem_event(
            &problem_id,
            form.expected_revision,
            swarm_core::state::ProblemEvent::UserCancelledProblem,
        )
        .await
    {
        Ok((_, outbox)) => {
            state.hub.publish_all(outbox);
            let view = state.store.get_problem_view(&problem_id).await?;
            Ok(Html(render_problem_detail(&view)))
        }
        Err(err) => {
            let view = state.store.get_problem_view(&problem_id).await?;
            let mut out = alert_banner(&format!("Cancel failed: {err}"));
            out.push_str(&render_problem_detail(&view));
            Ok(Html(out))
        }
    }
}

fn render_problems_table(problems: &[ProblemSummary]) -> String {
    if problems.is_empty() {
        return "<p class=\"muted\">No problems yet.</p>".to_string();
    }

    let mut rows = String::new();
    for p in problems {
        rows.push_str(&format!(
            r##"
            <tr>
              <td><a href="/ui/problems/{id}"><code>{id_text}</code></a></td>
              <td><span class="badge status-{status}">{status_text}</span></td>
              <td><code>{planner}</code></td>
              <td><code>{node}</code></td>
              <td>{creator}</td>
              <td>rev {rev}</td>
            </tr>
            "##,
            id = escape_attr(&p.problem_id.0),
            id_text = escape_html(&p.problem_id.0),
            status = escape_attr(&p.status),
            status_text = escape_html(&p.status),
            planner = escape_html(&p.planner_status),
            node = escape_html(&p.target_node_id.0),
            creator = escape_html(&p.created_by),
            rev = p.revision,
        ));
    }

    format!(
        r##"
        <table>
          <thead>
            <tr>
              <th>Problem</th>
              <th>Status</th>
              <th>Planner</th>
              <th>Node</th>
              <th>Created By</th>
              <th>Revision</th>
            </tr>
          </thead>
          <tbody>{rows}</tbody>
        </table>
        "##
    )
}

fn render_problem_detail(view: &ProblemDetailView) -> String {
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

    let cancel_btn = if can_cancel {
        format!(
            r##"
            <form hx-post="/ui/problems/{pid}/cancel" hx-target="#problem-detail" hx-swap="innerHTML" class="inline">
              <input type="hidden" name="expected_revision" value="{rev}" />
              <button type="submit" class="danger">Cancel Problem</button>
            </form>
            "##,
            pid = escape_attr(&view.problem_id.0),
            rev = view.aggregate.revision,
        )
    } else {
        String::new()
    };

    let mut tasks_html = String::new();
    if view.tasks.is_empty() {
        tasks_html.push_str("<p class=\"muted\">No tasks spawned yet.</p>");
    } else {
        for t in &view.tasks {
            tasks_html.push_str(&format!(
                r##"
                <div class="subcard">
                  <div><strong>{}</strong> &middot; model <code>{}</code> &middot; <span class="badge">{}</span></div>
                  <div class="muted">ID: <code>{}</code></div>
                  <pre>{}</pre>
                </div>
                "##,
                escape_html(&t.spec.role),
                escape_html(&t.spec.model.0),
                escape_html(&t.state),
                escape_html(&t.task_id.0),
                escape_html(t.output.as_deref().unwrap_or(&t.spec.instructions)),
            ));
        }
    }

    let mut audits_html = String::new();
    if view.audit_events.is_empty() {
        audits_html.push_str("<p class=\"muted\">No audit events recorded.</p>");
    } else {
        for a in &view.audit_events {
            let verdict = if a.approved { "approved" } else { "denied" };
            audits_html.push_str(&format!(
                "<li>#{id} <code>{phase:?}</code> &rarr; <strong>{verdict}</strong> {reason}</li>",
                id = a.id,
                phase = a.phase,
                verdict = verdict,
                reason = if a.reason.is_empty() {
                    String::new()
                } else {
                    format!("({})", escape_html(&a.reason))
                },
            ));
        }
    }

    let mut msgs_html = String::new();
    for m in &view.messages {
        msgs_html.push_str(&format!(
            r##"
            <div class="subcard">
              <div class="muted"><strong>{sender}</strong>{blk} &middot; {ts}</div>
              <div>{body}</div>
            </div>
            "##,
            sender = escape_html(&m.sender),
            blk = if m.blocking { " [blocking]" } else { "" },
            ts = escape_html(&m.created_at),
            body = escape_html(&m.body),
        ));
    }

    format!(
        r##"
        <article class="card">
          <div class="card-header">
            <div>
              <h2>Problem <code>{pid_text}</code></h2>
              <div class="muted">Node: <code>{node}</code> &middot; Created by: <strong>{creator}</strong> &middot; Turns: {turns}/{limit} &middot; Rev {rev}</div>
            </div>
            <div class="actions">
              <span class="badge">{status}</span>
              <span class="badge">{planner}</span>
              {cancel_btn}
            </div>
          </div>
          <p><strong>Statement:</strong> {statement}</p>
          <p class="muted">Workspace: <code>{proj}</code></p>
        </article>

        <section class="grid">
          <article class="card">
            <h3>Conversation &amp; Follow-Up</h3>
            <div class="stack">{msgs_html}</div>
            <form hx-post="/ui/problems/{pid}/messages" hx-target="#problem-detail" hx-swap="innerHTML">
              <input type="hidden" name="expected_revision" value="{rev}" />
              <textarea name="body" rows="3" placeholder="Reply to a suspended question or send guidance..." required></textarea>
              <button type="submit">Send Message</button>
            </form>
          </article>

          <article class="card">
            <h3>Tasks</h3>
            {tasks_html}
            <h3>Audit Events</h3>
            <ul>{audits_html}</ul>
          </article>
        </section>
        "##,
        pid = escape_attr(&view.problem_id.0),
        pid_text = escape_html(&view.problem_id.0),
        node = escape_html(&view.target_node_id.0),
        creator = escape_html(&view.created_by),
        turns = view.aggregate.turns_used,
        limit = view.aggregate.turn_limit,
        rev = view.aggregate.revision,
        status = escape_html(&status_label),
        planner = escape_html(&planner_label),
        cancel_btn = cancel_btn,
        statement = escape_html(&view.spec.statement),
        proj = escape_html(&view.spec.project_directory.display().to_string()),
        msgs_html = msgs_html,
        tasks_html = tasks_html,
        audits_html = audits_html,
    )
}

fn wrap_layout(title: &str, actor: &str, body: &str) -> String {
    format!(
        r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{title}</title>
  <script src="{htmx_url}"></script>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }}
    header {{ display: flex; justify-content: space-between; align-items: center; padding: 1rem 1.5rem; background: #1e293b; border-bottom: 1px solid #334155; }}
    header a {{ color: #93c5fd; text-decoration: none; font-weight: 600; }}
    main {{ max-width: 1200px; margin: 1.5rem auto; padding: 0 1rem; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 1rem; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 1rem; margin-bottom: 1rem; }}
    .subcard {{ background: #0f172a; border: 1px solid #334155; border-radius: 6px; padding: 0.75rem; margin-bottom: 0.5rem; }}
    .card-header {{ display: flex; justify-content: space-between; align-items: center; gap: 0.75rem; }}
    .row {{ display: grid; grid-template-columns: 1fr 1fr; gap: 0.75rem; }}
    label {{ display: flex; flex-direction: column; gap: 0.35rem; margin-bottom: 0.75rem; font-size: 0.9rem; }}
    input, select, textarea {{ background: #0f172a; color: #f8fafc; border: 1px solid #475569; border-radius: 6px; padding: 0.5rem; font-family: inherit; }}
    button {{ background: #2563eb; color: #fff; border: none; border-radius: 6px; padding: 0.5rem 0.9rem; font-weight: 600; cursor: pointer; }}
    button.danger {{ background: #dc2626; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    th, td {{ text-align: left; padding: 0.5rem; border-bottom: 1px solid #334155; }}
    .badge {{ background: #334155; padding: 0.2rem 0.5rem; border-radius: 999px; font-size: 0.8rem; }}
    .muted {{ color: #94a3b8; font-size: 0.85rem; }}
    .alert {{ background: #450a0a; border: 1px solid #dc2626; color: #fecaca; padding: 0.6rem 0.8rem; border-radius: 6px; margin-bottom: 0.75rem; }}
    .breadcrumb {{ margin-bottom: 0.75rem; }}
    .breadcrumb a {{ color: #93c5fd; text-decoration: none; }}
    .inline {{ display: inline; }}
    .notice {{ background: #052e16; border: 1px solid #16a34a; color: #bbf7d0; padding: 0.6rem 0.8rem; border-radius: 6px; margin-bottom: 0.75rem; }}
    pre {{ white-space: pre-wrap; word-break: break-word; font-size: 0.85rem; margin: 0.35rem 0 0; }}
  </style>
</head>
<body>
  <header>
    <div><a href="/ui/problems">Swarm Control Plane</a></div>
    <div class="muted">mTLS user: <strong>{actor}</strong></div>
  </header>
  <main>{body}</main>
</body>
</html>"##,
        title = escape_html(title),
        htmx_url = escape_attr(HTMX_SCRIPT_URL),
        actor = escape_html(actor),
        body = body,
    )
}

fn alert_banner(msg: &str) -> String {
    format!("<div class=\"alert\">{}</div>", escape_html(msg))
}

fn alert_html(status: StatusCode, msg: &str) -> Response {
    (status, Html(alert_banner(msg))).into_response()
}

fn parse_optional_u64(raw: Option<&str>) -> Result<Option<u64>, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    s.parse::<u64>()
        .map(Some)
        .map_err(|_| format!("invalid integer '{s}'"))
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn escape_attr(s: &str) -> String {
    escape_html(s)
}

pub struct UiError(ApiError);

impl From<ApiError> for UiError {
    fn from(err: ApiError) -> Self {
        Self(err)
    }
}

impl From<swarm_store::StoreError> for UiError {
    fn from(err: swarm_store::StoreError) -> Self {
        Self(ApiError::from(err))
    }
}

impl IntoResponse for UiError {
    fn into_response(self) -> Response {
        let api_resp = self.0.into_response();
        let status = api_resp.status();
        let msg = if status == StatusCode::FORBIDDEN {
            "Access denied: your certificate identity is not in the approved users allowlist."
        } else if status == StatusCode::NOT_FOUND {
            "Requested resource was not found."
        } else {
            "Request could not be completed."
        };
        let html = wrap_layout("Error", "unknown", &alert_banner(msg));
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        (status, headers, Html(html)).into_response()
    }
}

#[derive(Deserialize)]
pub struct AddAllowedUserForm {
    pub email: String,
}

#[derive(Deserialize)]
pub struct RemoveAllowedUserForm {
    pub email: String,
}

fn mutate_allowed_users_add(rule: &mut SetPolicy<String>, email: &str) -> Result<(), String> {
    match rule {
        SetPolicy::SupersetOf { default, .. } => {
            default.insert(email.to_string());
            Ok(())
        }
        SetPolicy::SubsetOf { default, allowed } => {
            if !allowed.contains(email) {
                return Err(format!(
                    "'{email}' is outside policy allowed set; update policy bounds via API first"
                ));
            }
            default.insert(email.to_string());
            Ok(())
        }
        SetPolicy::Locked { .. } => {
            Err("access.allowed_users is locked by policy; publish a new policy via API first".into())
        }
    }
}

fn mutate_allowed_users_remove(rule: &mut SetPolicy<String>, email: &str) -> Result<(), String> {
    match rule {
        SetPolicy::SupersetOf { default, required } => {
            if required.contains(email) {
                return Err(format!("'{email}' is in required users and cannot be removed"));
            }
            default.remove(email);
            Ok(())
        }
        SetPolicy::SubsetOf { default, .. } => {
            default.remove(email);
            Ok(())
        }
        SetPolicy::Locked { .. } => {
            Err("access.allowed_users is locked by policy; publish a new policy via API first".into())
        }
    }
}

fn effective_allowed_users(rule: &SetPolicy<String>) -> Vec<String> {
    match rule {
        SetPolicy::Locked { values } => values.iter().cloned().collect(),
        SetPolicy::SubsetOf { default, .. } | SetPolicy::SupersetOf { default, .. } => {
            default.iter().cloned().collect()
        }
    }
}

async fn policy_page<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let policy = state.store.latest_policy().await?;
    let panel = render_policy_panel(&policy, None);
    let body = format!(
        r##"
        <div id="policy-panel"
             hx-get="/ui/partials/policy"
             hx-trigger="every 5s"
             hx-swap="innerHTML">
          {panel}
        </div>
        "##
    );
    Ok(Html(wrap_layout("Policy & Allowlist", &actor, &body)))
}

async fn policy_partial<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_admin_user(&state.store, &client).await?;
    let policy = state.store.latest_policy().await?;
    Ok(Html(render_policy_panel(&policy, None)))
}

async fn add_allowed_user_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<AddAllowedUserForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let email = form.email.trim().to_ascii_lowercase();
    let mut policy = state.store.latest_policy().await?;

    if email.is_empty() || !email.contains('@') {
        let feedback = alert_banner("Enter a valid email address (for example, analyst@corp.example.com).");
        return Ok(Html(render_policy_panel(&policy, Some(&feedback))));
    }

    if let Err(msg) = mutate_allowed_users_add(&mut policy.access.allowed_users, &email) {
        let feedback = alert_banner(&msg);
        return Ok(Html(render_policy_panel(&policy, Some(&feedback))));
    }

    match state.store.publish_policy(policy, &actor).await {
        Ok((published, envelope)) => {
            state.hub.publish(envelope);
            let notice = format!(
                "<div class=\"notice\">Added <code>{}</code> and published policy v{}.</div>",
                escape_html(&email),
                published.version.0
            );
            Ok(Html(render_policy_panel(&published, Some(&notice))))
        }
        Err(err) => {
            let current = state.store.latest_policy().await?;
            let feedback = alert_banner(&format!("Failed to publish policy: {err}"));
            Ok(Html(render_policy_panel(&current, Some(&feedback))))
        }
    }
}

async fn remove_allowed_user_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<RemoveAllowedUserForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let email = form.email.trim().to_ascii_lowercase();
    let mut policy = state.store.latest_policy().await?;

    if let Err(msg) = mutate_allowed_users_remove(&mut policy.access.allowed_users, &email) {
        let feedback = alert_banner(&msg);
        return Ok(Html(render_policy_panel(&policy, Some(&feedback))));
    }

    match state.store.publish_policy(policy, &actor).await {
        Ok((published, envelope)) => {
            state.hub.publish(envelope);
            let notice = format!(
                "<div class=\"notice\">Removed <code>{}</code> and published policy v{}.</div>",
                escape_html(&email),
                published.version.0
            );
            Ok(Html(render_policy_panel(&published, Some(&notice))))
        }
        Err(err) => {
            let current = state.store.latest_policy().await?;
            let feedback = alert_banner(&format!("Failed to publish policy: {err}"));
            Ok(Html(render_policy_panel(&current, Some(&feedback))))
        }
    }
}

fn render_policy_panel(policy: &AdminPolicy, banner: Option<&str>) -> String {
    let users = effective_allowed_users(&policy.access.allowed_users);
    let mut rows = String::new();
    for u in users {
        rows.push_str(&format!(
            r##"
            <tr>
              <td><code>{u_text}</code></td>
              <td>
                <form hx-post="/ui/policy/allowed-users/remove"
                      hx-target="#policy-panel"
                      hx-swap="innerHTML"
                      class="inline">
                  <input type="hidden" name="email" value="{u_attr}" />
                  <button type="submit" class="danger">Remove</button>
                </form>
              </td>
            </tr>
            "##,
            u_text = escape_html(&u),
            u_attr = escape_attr(&u),
        ));
    }

    if rows.is_empty() {
        rows.push_str("<tr><td colspan=\"2\" class=\"muted\">No users in allowlist.</td></tr>");
    }

    let banner_html = banner.unwrap_or("");
    let enabled_models: Vec<String> = policy
        .models
        .models
        .iter()
        .filter(|(_, m)| m.enabled)
        .map(|(id, _)| id.0.clone())
        .collect();

    format!(
        r##"
        {banner_html}
        <section class="grid">
          <article class="card">
            <div class="card-header">
              <h2>Approved Users (Allowlist)</h2>
              <span class="badge">Policy v{ver}</span>
            </div>
            <p class="muted">Users whose mTLS client certificate email matches an entry below can access the UI and API.</p>
            <form hx-post="/ui/policy/allowed-users/add"
                  hx-target="#policy-panel"
                  hx-swap="innerHTML"
                  class="row">
              <input type="email" name="email" placeholder="user@corp.example.com" required />
              <button type="submit">Add User</button>
            </form>
            <table>
              <thead>
                <tr>
                  <th>Approved Email</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>{rows}</tbody>
            </table>
          </article>

          <article class="card">
            <h3>Active Policy Summary</h3>
            <p><strong>Upstream LLM mTLS required:</strong> <code>{llm_mtls}</code></p>
            <p><strong>Default upstream URL:</strong> <code>{base_url}</code></p>
            <p><strong>Enabled models:</strong> <code>{models}</code></p>
          </article>
        </section>
        "##,
        banner_html = banner_html,
        ver = policy.version.0,
        rows = rows,
        llm_mtls = policy.models.require_upstream_mtls,
        base_url = escape_html(&policy.models.default_base_url),
        models = escape_html(&if enabled_models.is_empty() {
            "none".to_string()
        } else {
            enabled_models.join(", ")
        }),
    )
}
