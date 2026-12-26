pub mod nodes;
pub mod policy;
pub mod problems;
pub mod usage;

use askama::Template;
use axum::{
    Router,
    http::{
        HeaderMap, StatusCode,
        header::{CACHE_CONTROL, CONTENT_TYPE, HeaderName, HeaderValue},
    },
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};

use swarm_store::SwarmStore;

use crate::{
    errors::ApiError,
    state::AppState,
    tls::{AuthenticatedClient, ensure_admin_user},
};

const HTMX_JS: &str = include_str!("../../assets/htmx.min.js");
const APP_JS: &str = include_str!("../../assets/app.js");

pub fn ui_router<S: SwarmStore + Clone + 'static>() -> Router<AppState<S>> {
    Router::new()
        .route("/static/htmx.min.js", get(serve_htmx_js))
        .route("/static/app.js", get(serve_app_js))
        // Problems
        .route("/", get(problems::problems_page::<S>))
        .route(
            "/problems",
            get(problems::problems_page::<S>).post(problems::create_problem_ui::<S>),
        )
        .route("/partials/problems", get(problems::problems_partial::<S>))
        .route(
            "/partials/node-options",
            get(problems::node_options_partial::<S>),
        )
        .route(
            "/problems/{problem_id}",
            get(problems::problem_detail_page::<S>),
        )
        .route(
            "/partials/problems/{problem_id}",
            get(problems::problem_detail_partial::<S>),
        )
        .route(
            "/partials/problems/{problem_id}/messages",
            get(problems::problem_messages_partial::<S>),
        )
        .route(
            "/partials/problems/{problem_id}/tasks",
            get(problems::problem_tasks_partial::<S>),
        )
        .route(
            "/partials/problems/{problem_id}/tasks/{task_id}",
            get(problems::task_detail_partial::<S>),
        )
        .route(
            "/partials/problems/{problem_id}/audits",
            get(problems::problem_audits_partial::<S>),
        )
        .route(
            "/problems/{problem_id}/messages",
            post(problems::submit_message_ui::<S>),
        )
        .route(
            "/problems/{problem_id}/cancel",
            post(problems::cancel_problem_ui::<S>),
        )
        .route(
            "/problems/{problem_id}/tasks/{task_id}/cancel",
            post(problems::cancel_task_ui::<S>),
        )
        .route(
            "/problems/{problem_id}/collaborators/add",
            post(problems::add_collaborator_ui::<S>),
        )
        .route(
            "/problems/{problem_id}/collaborators/remove",
            post(problems::remove_collaborator_ui::<S>),
        )
        // Nodes
        .route("/nodes", get(nodes::nodes_page::<S>))
        .route("/partials/nodes", get(nodes::nodes_partial::<S>))
        .route(
            "/nodes/{node_id}/reconcile",
            post(nodes::reconcile_node_ui::<S>),
        )
        // Admin Policy
        .route("/policy", get(policy::policy_page::<S>))
        .route(
            "/partials/policy-live",
            get(policy::policy_live_partial::<S>),
        )
        .route(
            "/policy/allowed-users/add",
            post(policy::add_allowed_user_ui::<S>),
        )
        .route(
            "/policy/allowed-users/remove",
            post(policy::remove_allowed_user_ui::<S>),
        )
        .route(
            "/policy/admin-users/add",
            post(policy::add_admin_user_ui::<S>),
        )
        .route(
            "/policy/admin-users/remove",
            post(policy::remove_admin_user_ui::<S>),
        )
        .route(
            "/policy/models-config",
            post(policy::update_models_config_ui::<S>),
        )
        .route("/policy/upstreams/add", post(policy::add_upstream_ui::<S>))
        .route(
            "/policy/upstreams/remove",
            post(policy::remove_upstream_ui::<S>),
        )
        .route("/policy/models/upsert", post(policy::upsert_model_ui::<S>))
        .route(
            "/policy/models/toggle",
            post(policy::toggle_model_enabled_ui::<S>),
        )
        .route("/policy/models/delete", post(policy::delete_model_ui::<S>))
        .route("/policy/limits", post(policy::update_limits_ui::<S>))
        .route(
            "/policy/rollback/{version}",
            post(policy::rollback_policy_ui::<S>),
        )
        .route(
            "/partials/policy/model-form",
            get(policy::model_form_partial::<S>),
        )
        .route("/policy/audit", post(policy::update_audit_ui::<S>))
        .route("/policy/rlimits", post(policy::update_rlimits_ui::<S>))
        .route("/policy/mcp-config", post(policy::update_mcp_config_ui::<S>))
        .route(
            "/policy/mcp-upstreams/add",
            post(policy::add_mcp_upstream_ui::<S>),
        )
        .route(
            "/policy/mcp-upstreams/remove",
            post(policy::remove_mcp_upstream_ui::<S>),
        )
        .route(
            "/partials/policy/mcp-server-form",
            get(policy::mcp_server_form_partial::<S>),
        )
        .route(
            "/policy/mcp-servers/upsert",
            post(policy::upsert_mcp_server_ui::<S>),
        )
        .route(
            "/policy/mcp-servers/toggle",
            post(policy::toggle_mcp_server_enabled_ui::<S>),
        )
        .route(
            "/policy/mcp-servers/delete",
            post(policy::delete_mcp_server_ui::<S>),
        )
        .route(
            "/partials/policy/version/{version}",
            get(policy::policy_version_partial::<S>),
        )
        .route(
            "/partials/policy/raw-form",
            get(policy::raw_policy_form_partial::<S>),
        )
        .route("/policy/raw", post(policy::publish_raw_policy_ui::<S>))
        .route("/usage", get(usage::usage_page::<S>))
        .route("/partials/usage", get(usage::usage_partial::<S>))
        .layer(middleware::from_fn(csrf_guard_mw))
        .layer(middleware::from_fn(security_headers_mw))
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

async fn serve_app_js() -> impl IntoResponse {
    (
        [
            (CONTENT_TYPE, "application/javascript; charset=utf-8"),
            (CACHE_CONTROL, "public, max-age=3600"),
        ],
        APP_JS,
    )
}

async fn security_headers_mw(req: axum::extract::Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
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

    let is_htmx = req
        .headers()
        .get("hx-request")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if !is_htmx {
        return Err(StatusCode::FORBIDDEN);
    }

    let host = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.as_str()));

    let same_origin = if let Some(sfs) = req
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
    {
        sfs.eq_ignore_ascii_case("same-origin")
    } else if let (Some(origin), Some(host)) = (
        req.headers().get("origin").and_then(|v| v.to_str().ok()),
        host,
    ) {
        origin.eq_ignore_ascii_case(&format!("https://{host}"))
            || origin.eq_ignore_ascii_case(&format!("http://{host}"))
    } else {
        false
    };

    if !same_origin {
        return Err(StatusCode::FORBIDDEN);
    }

    Ok(next.run(req).await)
}

pub(crate) fn render_html<T: Template>(tmpl: T) -> Result<Html<String>, UiError> {
    Ok(Html(tmpl.render()?))
}

pub(crate) fn format_tokens(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, ch) in s.chars().enumerate() {
        if idx > 0 && (s.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

pub(crate) async fn is_admin_client<S: SwarmStore>(
    store: &S,
    client: &AuthenticatedClient,
) -> bool {
    ensure_admin_user(store, client).await.is_ok()
}

#[derive(Clone)]
pub(crate) struct Banner {
    pub is_error: bool,
    pub message: String,
}

impl Banner {
    pub fn error(msg: impl Into<String>) -> Self {
        Self {
            is_error: true,
            message: msg.into(),
        }
    }

    pub fn notice(msg: impl Into<String>) -> Self {
        Self {
            is_error: false,
            message: msg.into(),
        }
    }
}

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorTemplate {
    title: String,
    actor: String,
    is_admin: bool,
    message: String,
}

pub enum UiError {
    Api(ApiError),
    Render(askama::Error),
}

impl From<ApiError> for UiError {
    fn from(err: ApiError) -> Self {
        Self::Api(err)
    }
}

impl From<swarm_store::StoreError> for UiError {
    fn from(err: swarm_store::StoreError) -> Self {
        Self::Api(ApiError::from(err))
    }
}

impl From<askama::Error> for UiError {
    fn from(err: askama::Error) -> Self {
        Self::Render(err)
    }
}

impl IntoResponse for UiError {
    fn into_response(self) -> Response {
        let (status, msg) = match self {
            Self::Api(api_err) => {
                let status = api_err.into_response().status();
                let msg = if status == StatusCode::FORBIDDEN {
                    "Access denied: your certificate identity is not permitted for this page."
                } else if status == StatusCode::NOT_FOUND {
                    "Requested resource was not found."
                } else {
                    "Request could not be completed."
                };
                (status, msg)
            }
            Self::Render(err) => {
                tracing::error!(error = %err, "template render failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Internal template rendering error.",
                )
            }
        };

        let body = ErrorTemplate {
            title: "Error".into(),
            actor: "unknown".into(),
            is_admin: false,
            message: msg.into(),
        }
        .render()
        .unwrap_or_else(|_| msg.to_string());

        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        (status, headers, Html(body)).into_response()
    }
}
