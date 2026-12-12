use std::collections::BTreeSet;
use std::path::PathBuf;

use axum::extract::{Form, Path, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderName};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use serde::Deserialize;

use swarm_core::protocol::TaskId;
use swarm_core::state::ProblemEvent;
use swarm_core::{
    config::{
        jobs::{PlannerSpec, ProblemSpec, WorkerSpec},
        policy::AdminPolicy,
        primitives::{AgentRole, ModelId, RLimitOverride, SetPolicy},
    },
    protocol::ProblemId,
    state::{PlannerStatus, ProblemStatus},
};
use swarm_store::{ProblemDetailView, ProblemSummary, SwarmStore};

use crate::errors::ApiError;
use crate::state::AppState;
use crate::tls::{AuthenticatedClient, ensure_admin_user, ensure_user_allowed};

const HTMX_JS: &str = include_str!("../assets/htmx.min.js");
const HTMX_SCRIPT_URL: &str = "/ui/static/htmx.min.js";

pub fn ui_router<S: SwarmStore + Clone + 'static>() -> Router<AppState<S>> {
    Router::new()
        .route("/static/htmx.min.js", get(serve_htmx_js))
        .route("/", get(problems_page::<S>))
        .route(
            "/problems",
            get(problems_page::<S>).post(create_problem_ui::<S>),
        )
        .route("/partials/problems", get(problems_partial::<S>))
        .route("/problems/{problem_id}", get(problem_detail_page::<S>))
        .route(
            "/partials/problems/{problem_id}",
            get(problem_detail_partial::<S>),
        )
        .route(
            "/problems/{problem_id}/messages",
            post(submit_message_ui::<S>),
        )
        .route(
            "/problems/{problem_id}/cancel",
            post(cancel_problem_ui::<S>),
        )
        .route("/policy", get(policy_page::<S>))
        .route("/partials/policy", get(policy_partial::<S>))
        .route("/policy/allowed-users/add", post(add_allowed_user_ui::<S>))
        .route(
            "/policy/allowed-users/remove",
            post(remove_allowed_user_ui::<S>),
        )
        .route("/policy/admin-users/add", post(add_admin_user_ui::<S>))
        .route(
            "/policy/admin-users/remove",
            post(remove_admin_user_ui::<S>),
        )
        .route("/policy/models-config", post(update_models_config_ui::<S>))
        .route("/policy/models/toggle", post(toggle_model_enabled_ui::<S>))
        .route(
            "/problems/{problem_id}/tasks/{task_id}/cancel",
            post(cancel_task_ui::<S>),
        )
        .layer(middleware::from_fn(csrf_guard_mw))
        .layer(middleware::from_fn(security_headers_mw))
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
    pub planner_model: Option<String>,
    #[serde(default)]
    pub worker_models: Vec<String>,
    pub max_planner_turns: Option<String>,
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
    let policy_opt = state.store.latest_policy().await.ok();
    let policy_ver = state
        .store
        .latest_policy()
        .await
        .map(|p| p.version.0)
        .unwrap_or(0);

    let mut planner_options = String::from("<option value=\"\">Policy default</option>\n");
    let mut worker_checkboxes = String::new();

    if let Some(ref policy) = policy_opt {
        for m in legal_models_for_role(policy, AgentRole::Planner) {
            planner_options.push_str(&format!(
                "<option value=\"{}\">{}</option>\n",
                escape_attr(&m),
                escape_html(&m)
            ));
        }

        for m in legal_models_for_role(policy, AgentRole::Worker) {
            worker_checkboxes.push_str(&format!(
                "<label class=\"inline-check\"><input type=\"checkbox\" name=\"worker_models\" value=\"{}\" /> <code>{}</code></label>\n",
                escape_attr(&m),
                escape_html(&m)
            ));
        }
    }

    if worker_checkboxes.is_empty() {
        worker_checkboxes.push_str(
            "<span class=\"muted\">No enabled worker models; policy default applies.</span>",
        );
    }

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
                  Orchestrator (Planner) Model
                  <select name="planner_model">
                    {planner_options}
                  </select>
                </label>
                <div>
                  <div class="field-label">Worker Model(s)</div>
                  <div class="checks">{worker_checkboxes}</div>
                </div>
              </div>
              <div class="row-3">
                <label>
                  Max Planner Turns
                  <input type="number" name="max_planner_turns" min="1" placeholder="policy default" />
                </label>
                <label>
                  Max Parallel Workers
                  <input type="number" name="max_parallel_workers" min="1" max="8" placeholder="policy default" />
                </label>
                <label>
                  Task Timeout (secs)
                  <input type="number" name="task_timeout_secs" min="60" placeholder="policy default" />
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
        planner_options = planner_options,
        worker_checkboxes = worker_checkboxes,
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

    let max_planner_turns = match parse_optional_u64(form.max_planner_turns.as_deref()) {
        Ok(v) => v,
        Err(msg) => return Ok(alert_html(StatusCode::BAD_REQUEST, &msg)),
    };
    let task_timeout_secs = match parse_optional_u64(form.task_timeout_secs.as_deref()) {
        Ok(v) => v,
        Err(msg) => return Ok(alert_html(StatusCode::BAD_REQUEST, &msg)),
    };
    let max_parallel_workers = match parse_optional_u64(form.max_parallel_workers.as_deref()) {
        Ok(v) => v,
        Err(msg) => return Ok(alert_html(StatusCode::BAD_REQUEST, &msg)),
    };

    let planner = form
        .planner_model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|m| PlannerSpec {
            model: Some(ModelId(m.to_string())),
            harness: None,
        });

    let selected_workers: BTreeSet<ModelId> = form
        .worker_models
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|m| ModelId(m.to_string()))
        .collect();

    let worker = if selected_workers.is_empty() {
        None
    } else {
        Some(WorkerSpec {
            models: Some(selected_workers),
            harness: None,
        })
    };

    let spec = ProblemSpec {
        statement: form.statement,
        project_directory: PathBuf::from(form.project_directory.trim()),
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
        .submit_user_message(&problem_id, form.body, None)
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
    Form(_form): Form<CancelForm>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_user_allowed(&state.store, &client).await?;
    match state
        .store
        .apply_problem_event(
            &problem_id,
            None,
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
              <input type="hidden" value="{rev}" />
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
            let can_cancel_task = matches!(
                t.state.as_str(),
                "auditing_proposal" | "queued" | "dispatched" | "running"
            );
            let task_cancel_btn = if can_cancel_task {
                format!(
                    r##"
                    <form hx-post="/ui/problems/{pid}/tasks/{tid}/cancel"
                          hx-target="#problem-detail"
                          hx-swap="innerHTML"
                          class="inline">
                      <button type="submit" class="danger">Cancel Task</button>
                    </form>
                    "##,
                    pid = escape_attr(&view.problem_id.0),
                    tid = escape_attr(&t.task_id.0),
                )
            } else {
                String::new()
            };

            tasks_html.push_str(&format!(
                r##"
                <div class="subcard">
                  <div class="card-header">
                    <div><strong>{role}</strong> &middot; model <code>{model}</code> &middot; <span class="badge">{state}</span></div>
                    {task_cancel_btn}
                  </div>
                  <div class="muted">ID: <code>{tid}</code></div>
                  <pre>{body}</pre>
                </div>
                "##,
                role = escape_html(&t.spec.role),
                model = escape_html(&t.spec.model.0),
                state = escape_html(&t.state),
                task_cancel_btn = task_cancel_btn,
                tid = escape_html(&t.task_id.0),
                body = escape_html(t.output.as_deref().unwrap_or(&t.spec.instructions)),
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
              <input type="hidden" value="{rev}" />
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
    .row-3 {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 0.75rem; }}
    .field-label {{ font-size: 0.9rem; margin-bottom: 0.35rem; }}
    .checks {{ display: flex; flex-wrap: wrap; gap: 0.6rem; margin-bottom: 0.75rem; }}
    .inline-check {{ display: inline-flex; align-items: center; gap: 0.3rem; margin-bottom: 0; font-size: 0.85rem; }}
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
        SetPolicy::Locked { .. } => Err(
            "access.allowed_users is locked by policy; publish a new policy via API first".into(),
        ),
    }
}

fn mutate_allowed_users_remove(rule: &mut SetPolicy<String>, email: &str) -> Result<(), String> {
    match rule {
        SetPolicy::SupersetOf { default, required } => {
            if required.contains(email) {
                return Err(format!(
                    "'{email}' is in required users and cannot be removed"
                ));
            }
            default.remove(email);
            Ok(())
        }
        SetPolicy::SubsetOf { default, .. } => {
            default.remove(email);
            Ok(())
        }
        SetPolicy::Locked { .. } => Err(
            "access.allowed_users is locked by policy; publish a new policy via API first".into(),
        ),
    }
}

async fn policy_page<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let policy = state.store.latest_policy().await?;
    let panel = render_policy_panel(&policy, &actor, None);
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
    let actor = ensure_admin_user(&state.store, &client).await?;
    let policy = state.store.latest_policy().await?;
    Ok(Html(render_policy_panel(&policy, &actor, None)))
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
        let feedback =
            alert_banner("Enter a valid email address (for example, analyst@corp.example.com).");
        return Ok(Html(render_policy_panel(&policy, &actor, Some(&feedback))));
    }

    if let Err(msg) = mutate_allowed_users_add(&mut policy.access.allowed_users, &email) {
        let feedback = alert_banner(&msg);
        return Ok(Html(render_policy_panel(&policy, &actor, Some(&feedback))));
    }

    match state.store.publish_policy(policy, &actor).await {
        Ok((published, envelope)) => {
            state.hub.publish(envelope);
            let notice = format!(
                "<div class=\"notice\">Added <code>{}</code> and published policy v{}.</div>",
                escape_html(&email),
                published.version.0
            );
            Ok(Html(render_policy_panel(&published, &actor, Some(&notice))))
        }
        Err(err) => {
            let current = state.store.latest_policy().await?;
            let feedback = alert_banner(&format!("Failed to publish policy: {err}"));
            Ok(Html(render_policy_panel(&current, &actor, Some(&feedback))))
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
        return Ok(Html(render_policy_panel(&policy, &actor, Some(&feedback))));
    }

    match state.store.publish_policy(policy, &actor).await {
        Ok((published, envelope)) => {
            state.hub.publish(envelope);
            let notice = format!(
                "<div class=\"notice\">Removed <code>{}</code> and published policy v{}.</div>",
                escape_html(&email),
                published.version.0
            );
            Ok(Html(render_policy_panel(&published, &actor, Some(&notice))))
        }
        Err(err) => {
            let current = state.store.latest_policy().await?;
            let feedback = alert_banner(&format!("Failed to publish policy: {err}"));
            Ok(Html(render_policy_panel(&current, &actor, Some(&feedback))))
        }
    }
}

fn render_policy_panel(policy: &AdminPolicy, actor: &str, banner: Option<&str>) -> String {
    let allowed_users = effective_set_entries(&policy.access.allowed_users);
    let admin_users = effective_set_entries(&policy.access.admin_users);
    let can_remove_admin = admin_users.len() > 1;

    let mut allowed_rows = String::new();
    for u in &allowed_users {
        allowed_rows.push_str(&format!(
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
            u_text = escape_html(u),
            u_attr = escape_attr(u),
        ));
    }
    if allowed_rows.is_empty() {
        allowed_rows
            .push_str("<tr><td colspan=\"2\" class=\"muted\">No standard users listed.</td></tr>");
    }

    let mut admin_rows = String::new();
    for u in &admin_users {
        let action_cell = if can_remove_admin && u != actor {
            format!(
                r##"
                <form hx-post="/ui/policy/admin-users/remove"
                      hx-target="#policy-panel"
                      hx-swap="innerHTML"
                      class="inline">
                  <input type="hidden" name="email" value="{u_attr}" />
                  <button type="submit" class="danger">Revoke Admin</button>
                </form>
                "##,
                u_attr = escape_attr(u),
            )
        } else {
            "<span class=\"muted\">protected</span>".to_string()
        };

        admin_rows.push_str(&format!(
            r##"
            <tr>
              <td><code>{u_text}</code></td>
              <td>{action_cell}</td>
            </tr>
            "##,
            u_text = escape_html(u),
            action_cell = action_cell,
        ));
    }

    let mut model_rows = String::new();
    for (model_id, spec) in &policy.models.models {
        let status_badge = if spec.enabled {
            "<span class=\"badge\">enabled</span>"
        } else {
            "<span class=\"badge\">disabled</span>"
        };
        let btn_label = if spec.enabled { "Disable" } else { "Enable" };
        model_rows.push_str(&format!(
            r##"
            <tr>
              <td><code>{mid_text}</code></td>
              <td>{status_badge}</td>
              <td>
                <form hx-post="/ui/policy/models/toggle"
                      hx-target="#policy-panel"
                      hx-swap="innerHTML"
                      class="inline">
                  <input type="hidden" name="model_id" value="{mid_attr}" />
                  <button type="submit">{btn_label}</button>
                </form>
              </td>
            </tr>
            "##,
            mid_text = escape_html(&model_id.0),
            status_badge = status_badge,
            mid_attr = escape_attr(&model_id.0),
            btn_label = btn_label,
        ));
    }
    if model_rows.is_empty() {
        model_rows
            .push_str("<tr><td colspan=\"3\" class=\"muted\">No models configured.</td></tr>");
    }

    let checked_attr = if policy.models.require_upstream_mtls {
        " checked"
    } else {
        ""
    };
    let banner_html = banner.unwrap_or("");

    format!(
        r##"
        {banner_html}
        <div class="card-header">
          <h2>Control Plane Policy</h2>
          <span class="badge">Policy v{ver}</span>
        </div>

        <section class="grid">
          <article class="card">
            <h3>Allowed Users</h3>
            <p class="muted">Permitted mTLS client certificate emails.</p>
            <form hx-post="/ui/policy/allowed-users/add"
                  hx-target="#policy-panel"
                  hx-swap="innerHTML"
                  class="row">
              <input type="email" name="email" placeholder="user@corp.example.com" required />
              <button type="submit">Add User</button>
            </form>
            <table>
              <thead><tr><th>Email</th><th>Action</th></tr></thead>
              <tbody>{allowed_rows}</tbody>
            </table>
          </article>

          <article class="card">
            <h3>Admin Users</h3>
            <p class="muted">Permitted to publish policies and manage access.</p>
            <form hx-post="/ui/policy/admin-users/add"
                  hx-target="#policy-panel"
                  hx-swap="innerHTML"
                  class="row">
              <input type="email" name="email" placeholder="admin@corp.example.com" required />
              <button type="submit">Add Admin</button>
            </form>
            <table>
              <thead><tr><th>Admin Email</th><th>Action</th></tr></thead>
              <tbody>{admin_rows}</tbody>
            </table>
          </article>
        </section>

        <section class="grid">
          <article class="card">
            <h3>Upstream TLS &amp; Base URL</h3>
            <form hx-post="/ui/policy/models-config"
                  hx-target="#policy-panel"
                  hx-swap="innerHTML">
              <label>
                Default Upstream Base URL
                <input type="text" name="default_base_url" value="{base_url}" required />
              </label>
              <label class="inline">
                <input type="checkbox" name="require_upstream_mtls" value="true"{checked} />
                Require upstream mTLS
              </label>
              <div>
                <button type="submit">Save Model Settings</button>
              </div>
            </form>
          </article>

          <article class="card">
            <h3>Configured Models</h3>
            <table>
              <thead><tr><th>Model</th><th>State</th><th>Action</th></tr></thead>
              <tbody>{model_rows}</tbody>
            </table>
          </article>
        </section>
        "##,
        banner_html = banner_html,
        ver = policy.version.0,
        allowed_rows = allowed_rows,
        admin_rows = admin_rows,
        base_url = escape_attr(&policy.models.default_base_url),
        checked = checked_attr,
        model_rows = model_rows,
    )
}

#[derive(Deserialize)]
pub struct AdminUserForm {
    pub email: String,
}

#[derive(Deserialize)]
pub struct ModelsConfigForm {
    pub default_base_url: String,
    pub require_upstream_mtls: Option<String>,
}

#[derive(Deserialize)]
pub struct ToggleModelForm {
    pub model_id: String,
}

fn effective_set_entries(rule: &SetPolicy<String>) -> Vec<String> {
    match rule {
        SetPolicy::Locked { values } => values.iter().cloned().collect(),
        SetPolicy::SubsetOf { default, .. } | SetPolicy::SupersetOf { default, .. } => {
            default.iter().cloned().collect()
        }
    }
}

fn mutate_admin_users_add(rule: &mut SetPolicy<String>, email: &str) -> Result<(), String> {
    match rule {
        SetPolicy::SupersetOf { default, .. } => {
            default.insert(email.to_string());
            Ok(())
        }
        SetPolicy::SubsetOf { default, allowed } => {
            if !allowed.contains(email) {
                return Err(format!(
                    "'{email}' is outside policy allowed set for admin_users"
                ));
            }
            default.insert(email.to_string());
            Ok(())
        }
        SetPolicy::Locked { .. } => {
            Err("access.admin_users is locked by policy; publish via API to modify".into())
        }
    }
}

fn mutate_admin_users_remove(
    rule: &mut SetPolicy<String>,
    email: &str,
    actor: &str,
) -> Result<(), String> {
    let current = effective_set_entries(rule);
    if current.len() <= 1 && current.iter().any(|u| u == email) {
        return Err("Cannot remove the last admin user from policy.".into());
    }
    if email == actor && current.len() <= 1 {
        return Err("Cannot remove your own account as the sole admin.".into());
    }

    match rule {
        SetPolicy::SupersetOf { default, required } => {
            if required.contains(email) {
                return Err(format!(
                    "'{email}' is in required admin_users and cannot be removed"
                ));
            }
            default.remove(email);
            Ok(())
        }
        SetPolicy::SubsetOf { default, .. } => {
            default.remove(email);
            Ok(())
        }
        SetPolicy::Locked { .. } => {
            Err("access.admin_users is locked by policy; publish via API to modify".into())
        }
    }
}

async fn add_admin_user_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<AdminUserForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let email = form.email.trim().to_ascii_lowercase();
    let mut policy = state.store.latest_policy().await?;

    if email.is_empty() || !email.contains('@') {
        let feedback = alert_banner("Enter a valid email address.");
        return Ok(Html(render_policy_panel(&policy, &actor, Some(&feedback))));
    }

    if let Err(msg) = mutate_admin_users_add(&mut policy.access.admin_users, &email) {
        let feedback = alert_banner(&msg);
        return Ok(Html(render_policy_panel(&policy, &actor, Some(&feedback))));
    }

    // Ensure admins are also present in allowed_users if needed
    let _ = mutate_allowed_users_add(&mut policy.access.allowed_users, &email);

    match state.store.publish_policy(policy, &actor).await {
        Ok((published, envelope)) => {
            state.hub.publish(envelope);
            let notice = format!(
                "<div class=\"notice\">Added admin <code>{}</code> and published policy v{}.</div>",
                escape_html(&email),
                published.version.0
            );
            Ok(Html(render_policy_panel(&published, &actor, Some(&notice))))
        }
        Err(err) => {
            let current = state.store.latest_policy().await?;
            let feedback = alert_banner(&format!("Failed to publish policy: {err}"));
            Ok(Html(render_policy_panel(&current, &actor, Some(&feedback))))
        }
    }
}

async fn remove_admin_user_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<AdminUserForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let email = form.email.trim().to_ascii_lowercase();
    let mut policy = state.store.latest_policy().await?;

    if let Err(msg) = mutate_admin_users_remove(&mut policy.access.admin_users, &email, &actor) {
        let feedback = alert_banner(&msg);
        return Ok(Html(render_policy_panel(&policy, &actor, Some(&feedback))));
    }

    match state.store.publish_policy(policy, &actor).await {
        Ok((published, envelope)) => {
            state.hub.publish(envelope);
            let notice = format!(
                "<div class=\"notice\">Removed admin <code>{}</code> and published policy v{}.</div>",
                escape_html(&email),
                published.version.0
            );
            Ok(Html(render_policy_panel(&published, &actor, Some(&notice))))
        }
        Err(err) => {
            let current = state.store.latest_policy().await?;
            let feedback = alert_banner(&format!("Failed to publish policy: {err}"));
            Ok(Html(render_policy_panel(&current, &actor, Some(&feedback))))
        }
    }
}

async fn update_models_config_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<ModelsConfigForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let mut policy = state.store.latest_policy().await?;

    let base_url = form.default_base_url.trim();
    if base_url.is_empty() {
        let feedback = alert_banner("Default upstream base URL must not be empty.");
        return Ok(Html(render_policy_panel(&policy, &actor, Some(&feedback))));
    }

    policy.models.default_base_url = base_url.to_string();
    policy.models.require_upstream_mtls = form.require_upstream_mtls.is_some();

    match state.store.publish_policy(policy, &actor).await {
        Ok((published, envelope)) => {
            state.hub.publish(envelope);
            let notice = format!(
                "<div class=\"notice\">Updated model/TLS settings and published policy v{}.</div>",
                published.version.0
            );
            Ok(Html(render_policy_panel(&published, &actor, Some(&notice))))
        }
        Err(err) => {
            let current = state.store.latest_policy().await?;
            let feedback = alert_banner(&format!("Failed to publish policy: {err}"));
            Ok(Html(render_policy_panel(&current, &actor, Some(&feedback))))
        }
    }
}

async fn toggle_model_enabled_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Form(form): Form<ToggleModelForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_admin_user(&state.store, &client).await?;
    let mut policy = state.store.latest_policy().await?;

    let key = ModelId(form.model_id.trim().to_string());
    let Some(spec) = policy.models.models.get_mut(&key) else {
        let feedback = alert_banner(&format!("Unknown model '{}'.", key.0));
        return Ok(Html(render_policy_panel(&policy, &actor, Some(&feedback))));
    };

    spec.enabled = !spec.enabled;
    let next_state = if spec.enabled { "enabled" } else { "disabled" };

    match state.store.publish_policy(policy, &actor).await {
        Ok((published, envelope)) => {
            state.hub.publish(envelope);
            let notice = format!(
                "<div class=\"notice\">Model <code>{}</code> is now <strong>{}</strong> (policy v{}).</div>",
                escape_html(&key.0),
                next_state,
                published.version.0
            );
            Ok(Html(render_policy_panel(&published, &actor, Some(&notice))))
        }
        Err(err) => {
            let current = state.store.latest_policy().await?;
            let feedback = alert_banner(&format!("Failed to publish policy: {err}"));
            Ok(Html(render_policy_panel(&current, &actor, Some(&feedback))))
        }
    }
}

fn role_permitted_by_set(rule: &SetPolicy<AgentRole>, role: AgentRole) -> bool {
    match rule {
        SetPolicy::Locked { values } => values.contains(&role),
        SetPolicy::SubsetOf { default, allowed } => {
            default.contains(&role) || allowed.contains(&role)
        }
        SetPolicy::SupersetOf { default, required } => {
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

async fn serve_htmx_js() -> impl IntoResponse {
    (
        [
            (CONTENT_TYPE, "application/javascript; charset=utf-8"),
            (CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        HTMX_JS,
    )
}

async fn security_headers_mw(req: axum::extract::Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            // style-src needs 'unsafe-inline' for your <style> block and HTMX's indicator CSS.
            // script-src 'self' blocks all inline JS and external CDNs.
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
             object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        ),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

async fn csrf_guard_mw(req: axum::extract::Request, next: Next) -> Result<Response, StatusCode> {
    if matches!(
        *req.method(),
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    ) {
        return Ok(next.run(req).await);
    }

    // 1. All mutating UI forms use hx-post, so HTMX always sets `HX-Request: true`.
    let is_htmx = req
        .headers()
        .get("hx-request")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if !is_htmx {
        return Err(StatusCode::FORBIDDEN);
    }

    // 2. Verify same-origin via Sec-Fetch-Site (sent by all modern browsers),
    //    falling back to Origin == Host if Sec-Fetch-Site is absent.
    let same_origin = if let Some(sfs) = req
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
    {
        sfs == "same-origin" || sfs == "none"
    } else if let (Some(origin), Some(host)) = (
        req.headers().get("origin").and_then(|v| v.to_str().ok()),
        req.headers().get("host").and_then(|v| v.to_str().ok()),
    ) {
        origin == format!("https://{host}") || origin == format!("http://{host}")
    } else {
        false
    };

    if !same_origin {
        return Err(StatusCode::FORBIDDEN);
    }

    Ok(next.run(req).await)
}

async fn cancel_task_ui<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path((problem_id, task_id)): Path<(ProblemId, TaskId)>,
) -> Result<Html<String>, UiError> {
    let _ = ensure_user_allowed(&state.store, &client).await?;
    match state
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
            let view = state.store.get_problem_view(&problem_id).await?;
            Ok(Html(render_problem_detail(&view)))
        }
        Err(err) => {
            let view = state.store.get_problem_view(&problem_id).await?;
            let mut out = alert_banner(&format!("Task cancel failed: {err}"));
            out.push_str(&render_problem_detail(&view));
            Ok(Html(out))
        }
    }
}
