use askama::Template;
use axum::{
    Extension,
    extract::{Query, State},
    response::Html,
};
use serde::Deserialize;

use swarm_core::{
    config::primitives::AgentRole,
    protocol::{ProblemId, TaskId},
};
use swarm_store::{SwarmStore, UsageBreakdownRow, UsageQuery, UsageReport};

use crate::{
    state::AppState,
    tls::{AuthenticatedClient, ensure_user_allowed},
    ui::{UiError, format_tokens, is_admin_client, render_html},
};

#[derive(Default, Deserialize)]
pub struct UsageFilterForm {
    pub user_email: Option<String>,
    pub model: Option<String>,
    pub role: Option<String>,
    pub problem_id: Option<String>,
    pub task_id: Option<String>,
    pub since: Option<String>,
    pub until: Option<String>,
    pub limit: Option<String>,
}

struct UsageRowView {
    key: String,
    input_tokens: String,
    output_tokens: String,
    total_tokens: String,
    calls: u64,
}

struct UsageReportView {
    is_admin: bool,
    input_tokens: String,
    output_tokens: String,
    total_tokens: String,
    total_calls: u64,
    by_user: Vec<UsageRowView>,
    by_model: Vec<UsageRowView>,
    by_role: Vec<UsageRowView>,
    by_problem: Vec<UsageRowView>,
    by_task: Vec<UsageRowView>,
}

struct UsageFiltersView {
    user_email: String,
    model: String,
    role: String,
    problem_id: String,
    task_id: String,
    since: String,
    until: String,
    limit: i64,
}

#[derive(Template)]
#[template(path = "usage.html")]
struct UsagePageTemplate {
    title: String,
    actor: String,
    is_admin: bool,
    filters: UsageFiltersView,
    report: UsageReportView,
}

#[derive(Template)]
#[template(path = "partials/usage_report.html")]
struct UsageReportPartialTemplate {
    report: UsageReportView,
}

pub async fn usage_page<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Query(form): Query<UsageFilterForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_user_allowed(&state.store, &client).await?;
    let is_admin = is_admin_client(&state.store, &client).await;
    let (filters, query) = build_usage_query(&form, &actor, is_admin);
    let raw = state.store.query_usage(&query).await?;

    render_html(UsagePageTemplate {
        title: "Token Usage".into(),
        actor,
        is_admin,
        filters,
        report: map_report(raw, is_admin),
    })
}

pub async fn usage_partial<S: SwarmStore>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Query(form): Query<UsageFilterForm>,
) -> Result<Html<String>, UiError> {
    let actor = ensure_user_allowed(&state.store, &client).await?;
    let is_admin = is_admin_client(&state.store, &client).await;
    let (_, query) = build_usage_query(&form, &actor, is_admin);
    let raw = state.store.query_usage(&query).await?;

    render_html(UsageReportPartialTemplate {
        report: map_report(raw, is_admin),
    })
}

fn build_usage_query(
    form: &UsageFilterForm,
    actor: &str,
    is_admin: bool,
) -> (UsageFiltersView, UsageQuery) {
    let clean = |s: &Option<String>| {
        s.as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(String::from)
    };

    let user_email_filter = if is_admin {
        clean(&form.user_email)
    } else {
        Some(actor.to_string())
    };
    let model = clean(&form.model);
    let role_str = clean(&form.role);
    let role = match role_str.as_deref() {
        Some("planner") => Some(AgentRole::Planner),
        Some("worker") => Some(AgentRole::Worker),
        Some("auditor") => Some(AgentRole::Auditor),
        _ => None,
    };
    let problem_id = clean(&form.problem_id);
    let task_id = clean(&form.task_id);
    let since = clean(&form.since);
    let until = clean(&form.until);
    let limit = clean(&form.limit)
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(50)
        .clamp(1, 500);

    let filters = UsageFiltersView {
        user_email: if is_admin {
            user_email_filter.clone().unwrap_or_default()
        } else {
            actor.to_string()
        },
        model: model.clone().unwrap_or_default(),
        role: role_str.unwrap_or_default(),
        problem_id: problem_id.clone().unwrap_or_default(),
        task_id: task_id.clone().unwrap_or_default(),
        since: since.clone().unwrap_or_default(),
        until: until.clone().unwrap_or_default(),
        limit,
    };

    let query = UsageQuery {
        user_email: user_email_filter,
        model,
        role,
        problem_id: problem_id.map(ProblemId),
        task_id: task_id.map(TaskId),
        since,
        until,
        limit: Some(limit),
    };

    (filters, query)
}

fn map_report(raw: UsageReport, is_admin: bool) -> UsageReportView {
    let map_rows = |rows: Vec<UsageBreakdownRow>| {
        rows.into_iter()
            .map(|r| UsageRowView {
                key: r.key,
                input_tokens: format_tokens(r.input_tokens),
                output_tokens: format_tokens(r.output_tokens),
                total_tokens: format_tokens(r.total_tokens),
                calls: r.calls,
            })
            .collect()
    };

    UsageReportView {
        is_admin,
        input_tokens: format_tokens(raw.total.input_tokens),
        output_tokens: format_tokens(raw.total.output_tokens),
        total_tokens: format_tokens(raw.total.total_tokens()),
        total_calls: raw.total_calls,
        by_user: map_rows(raw.by_user),
        by_model: map_rows(raw.by_model),
        by_role: map_rows(raw.by_role),
        by_problem: map_rows(raw.by_problem),
        by_task: map_rows(raw.by_task),
    }
}
