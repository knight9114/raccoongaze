use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::Rng;
use reqwest::header::{HeaderMap, RETRY_AFTER};
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::oneshot;

use swarm_core::config::effective::{ApiKeySource, EffectiveAuditorConfig, ResolvedUpstream};
use swarm_core::config::host::HostSecrets;
use swarm_core::config::jobs::{ProblemSpec, TaskSpec};
use swarm_core::config::primitives::{ModelId, SecretString};
use swarm_core::protocol::{AuditDecision, ProblemId, TaskId};
use swarm_harnesses::{FinalHarnessResult, NormalizedToolCall, ToolClassification};
use swarm_sandbox::ensure_rustls_provider;
use swarm_sandbox::tls::build_upstream_client_tls;
use swarm_store::{AuditPhase, NewAuditEvent};

use crate::client::ControlPlaneClient;
use crate::errors::AgentError;
use crate::prompts::{
    audit_decision_schema, auditor_system_prompt, parse_structured_output, pre_task_audit_prompt,
    runtime_tool_audit_prompt,
};

/// Upper bound on total wall-clock time for a single audit call (including retries).
/// Kept safely below typical 300s HTTP client header timeouts so transient errors
/// fail closed cleanly with a recorded audit error rather than hanging.
const AUDITOR_TIMEOUT_SECS: u64 = 270;

const MAX_RETRIES: usize = 4;
const BASE_BACKOFF_MS: u64 = 500;
const MAX_BACKOFF_MS: u64 = 15_000;
const CONNECT_TIMEOUT_SECS: u64 = 15;

pub struct AuditOutcome {
    pub decision: AuditDecision,
    pub trace: Value,
}

pub struct PreTaskAuditParams<'a> {
    pub client: &'a ControlPlaneClient,
    pub auditor_cfg: &'a EffectiveAuditorConfig,
    pub secrets: &'a HostSecrets,
    pub problem_id: &'a ProblemId,
    pub task_id: &'a TaskId,
    pub problem_spec: &'a ProblemSpec,
    pub task_spec: &'a TaskSpec,
}

/// Handles `SseEvent::AuditTaskProposal`: runs the Auditor over direct HTTP and submits
/// `AuditPhase::PreTask` atomically to `swarm-server`.
pub async fn handle_pre_task_audit(
    params: PreTaskAuditParams<'_>,
    kill_rx: Option<oneshot::Receiver<String>>,
) -> Result<(), AgentError> {
    let prompt = pre_task_audit_prompt(params.problem_spec, params.task_id, params.task_spec);

    let (decision, trace) =
        match invoke_auditor(params.auditor_cfg, params.secrets, &prompt, kill_rx).await {
            Ok(out) => (out.decision, out.trace),
            Err(AgentError::Cancelled(reason)) => {
                // Leave task in AuditingProposal so a restarted node can re-audit cleanly.
                tracing::info!(
                    problem = %params.problem_id.0,
                    task = %params.task_id.0,
                    %reason,
                    "pre-task audit cancelled before completion"
                );
                return Ok(());
            }
            Err(err) => {
                tracing::error!(
                    problem = %params.problem_id.0,
                    task = %params.task_id.0,
                    error = %err,
                    "pre-task auditor failed; failing closed with Denied"
                );
                (
                    fail_closed_denial(format!("auditor execution failed (fail-closed): {err}")),
                    json!({ "auditor_error": err.to_string() }),
                )
            }
        };

    let event = NewAuditEvent {
        problem_id: params.problem_id.clone(),
        task_id: params.task_id.clone(),
        phase: AuditPhase::PreTask,
        tool_category: None,
        policy_version: params.auditor_cfg.provenance().policy_version,
        host_profile_hash: params.auditor_cfg.provenance().host_profile_hash.clone(),
        decision,
        trace: Some(trace),
    };

    if let Err(err) = params.client.record_audit_event(&event).await {
        if matches!(
            &err,
            AgentError::ServerStatus { status, .. } if *status == reqwest::StatusCode::CONFLICT
        ) {
            tracing::info!(
                problem = %params.problem_id.0,
                task = %params.task_id.0,
                error = %err,
                "pre-task audit result superseded by state transition"
            );
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

pub struct RuntimeAuditParams<'a> {
    pub client: &'a ControlPlaneClient,
    pub auditor_cfg: &'a EffectiveAuditorConfig,
    pub secrets: &'a HostSecrets,
    pub problem_id: &'a ProblemId,
    pub task_id: &'a TaskId,
    pub problem_spec: &'a ProblemSpec,
    pub task_spec: &'a TaskSpec,
    pub tool_call: &'a NormalizedToolCall,
    pub fail_closed_on_error: bool,
}

/// Runs a synchronous pre-execution tool audit for a running Worker, persists
/// `AuditPhase::RuntimeTool` to `swarm-server`, and returns `AuditOutcome`.
pub async fn audit_runtime_tool_call(
    params: RuntimeAuditParams<'_>,
) -> Result<AuditOutcome, AgentError> {
    let prompt = runtime_tool_audit_prompt(params.problem_spec, params.task_spec, params.tool_call);
    let tool_category = match params.tool_call.classification {
        ToolClassification::Category(cat) => Some(cat),
        ToolClassification::UnknownFailClosed | ToolClassification::ReadOnlySafe => None,
    };

    let outcome = match invoke_auditor(params.auditor_cfg, params.secrets, &prompt, None).await {
        Ok(out) => out,
        Err(err) => {
            if params.fail_closed_on_error {
                let err_event = NewAuditEvent {
                    problem_id: params.problem_id.clone(),
                    task_id: params.task_id.clone(),
                    phase: AuditPhase::RuntimeTool,
                    tool_category,
                    policy_version: params.auditor_cfg.provenance().policy_version,
                    host_profile_hash: params.auditor_cfg.provenance().host_profile_hash.clone(),
                    decision: fail_closed_denial(format!("runtime auditor error: {err}")),
                    trace: Some(json!({
                        "tool": params.tool_call.raw_tool_name,
                        "classification": format!("{:?}", params.tool_call.classification),
                        "auditor_error": err.to_string(),
                    })),
                };
                if let Err(log_err) = params.client.record_audit_event(&err_event).await {
                    tracing::warn!(
                        problem = %params.problem_id.0,
                        task = %params.task_id.0,
                        error = %log_err,
                        "failed to persist runtime auditor error event"
                    );
                }
            }
            return Err(err);
        }
    };

    let event = NewAuditEvent {
        problem_id: params.problem_id.clone(),
        task_id: params.task_id.clone(),
        phase: AuditPhase::RuntimeTool,
        tool_category,
        policy_version: params.auditor_cfg.provenance().policy_version,
        host_profile_hash: params.auditor_cfg.provenance().host_profile_hash.clone(),
        decision: outcome.decision.clone(),
        trace: Some(outcome.trace.clone()),
    };

    // Best-effort log to server; never let a transient logging error allow a denied tool through.
    if let Err(err) = params.client.record_audit_event(&event).await {
        tracing::warn!(
            problem = %params.problem_id.0,
            task = %params.task_id.0,
            error = %err,
            "failed to persist runtime audit_event"
        );
    }

    Ok(outcome)
}

#[derive(Deserialize)]
struct ChatCompletionResponse {
    choices: Vec<ChatChoice>,
}

#[derive(Deserialize)]
struct ChatChoice {
    message: ChatMessage,
}

#[derive(Deserialize)]
struct ChatMessage {
    content: Option<Value>,
}

async fn invoke_auditor(
    cfg: &EffectiveAuditorConfig,
    secrets: &HostSecrets,
    prompt: &str,
    kill_rx: Option<oneshot::Receiver<String>>,
) -> Result<AuditOutcome, AgentError> {
    let budget_secs = cfg.timeout_secs().clamp(1, AUDITOR_TIMEOUT_SECS);
    let total_budget = Duration::from_secs(budget_secs);

    let fut = run_direct_http_audit(cfg.model(), cfg.upstream(), secrets, prompt);
    tokio::pin!(fut);

    let result = match kill_rx {
        Some(mut rx) => tokio::select! {
            reason = &mut rx => {
                return Err(AgentError::Cancelled(
                    reason.unwrap_or_else(|_| "audit cancelled".into()),
                ));
            }
            res = tokio::time::timeout(total_budget, &mut fut) => {
                res.map_err(|_| {
                    AgentError::InvalidHarnessOutput(format!(
                        "auditor timed out after {budget_secs}s"
                    ))
                })?
            }
        },
        None => tokio::time::timeout(total_budget, &mut fut)
            .await
            .map_err(|_| {
                AgentError::InvalidHarnessOutput(format!(
                    "auditor timed out after {budget_secs}s"
                ))
            })?,
    }?;

    Ok(result)
}

async fn run_direct_http_audit(
    model: &ModelId,
    upstream: &ResolvedUpstream,
    secrets: &HostSecrets,
    prompt: &str,
) -> Result<AuditOutcome, AgentError> {
    let endpoint = chat_completions_url(&upstream.base_url);
    let api_key = resolve_audit_api_key(model, &upstream.api_key_source, secrets)?;
    let client = build_auditor_http_client(upstream, secrets)?;

    let payload = json!({
        "model": model.0,
        "temperature": 0.0,
        "messages": [
            { "role": "system", "content": auditor_system_prompt() },
            { "role": "user", "content": prompt }
        ],
        "response_format": {
            "type": "json_schema",
            "json_schema": {
                "name": "audit_decision",
                "strict": true,
                "schema": audit_decision_schema()
            }
        }
    });

    let mut attempt: usize = 0;
    let mut retries_used: usize = 0;

    loop {
        let mut req = client.post(&endpoint).json(&payload);
        if let Some(ref key) = api_key {
            req = req.bearer_auth(key.expose());
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(err) => {
                if attempt < MAX_RETRIES && is_retryable_transport_error(&err) {
                    let delay = compute_backoff(attempt, None);
                    retries_used += 1;
                    tracing::warn!(
                        model = %model.0,
                        attempt = attempt + 1,
                        max_retries = MAX_RETRIES,
                        delay_ms = delay.as_millis() as u64,
                        error = %err,
                        "retrying direct HTTP auditor after transient transport error"
                    );
                    tokio::time::sleep(delay).await;
                    attempt += 1;
                    continue;
                }
                return Err(AgentError::Http(err));
            }
        };

        let status = resp.status();
        if is_retryable_status(status) && attempt < MAX_RETRIES {
            let retry_after = parse_retry_after(resp.headers());
            let body_snippet = resp.text().await.unwrap_or_default();
            let delay = compute_backoff(attempt, retry_after);
            retries_used += 1;
            tracing::warn!(
                model = %model.0,
                %status,
                attempt = attempt + 1,
                max_retries = MAX_RETRIES,
                delay_ms = delay.as_millis() as u64,
                retry_after_ms = retry_after.map(|d| d.as_millis() as u64),
                body_len = body_snippet.len(),
                "retrying direct HTTP auditor after retryable HTTP status"
            );
            tokio::time::sleep(delay).await;
            attempt += 1;
            continue;
        }

        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(AgentError::ServerStatus {
                endpoint,
                status,
                body,
            });
        }

        let raw_body = resp.text().await?;
        let completion: ChatCompletionResponse = serde_json::from_str(&raw_body).map_err(|e| {
            AgentError::InvalidHarnessOutput(format!(
                "invalid chat completions response JSON ({e}): {raw_body}"
            ))
        })?;

        let content_val = completion
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .ok_or_else(|| {
                AgentError::InvalidHarnessOutput(
                    "chat completions response contained no message content".into(),
                )
            })?;

        let (text, structured) = extract_assistant_content(content_val)?;
        let harness_result = FinalHarnessResult {
            text: text.clone(),
            structured,
            is_error: false,
        };
        let decision: AuditDecision = parse_structured_output(&harness_result)?;

        return Ok(AuditOutcome {
            decision,
            trace: json!({
                "transport": "direct_http_chat_completions",
                "endpoint": endpoint,
                "model": model.0,
                "retries": retries_used,
                "raw_text": text,
            }),
        });
    }
}

fn chat_completions_url(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.ends_with("/chat/completions") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/chat/completions")
    }
}

fn build_auditor_http_client(
    upstream: &ResolvedUpstream,
    secrets: &HostSecrets,
) -> Result<Client, AgentError> {
    ensure_rustls_provider();
    let tls_cfg = build_upstream_client_tls(
        upstream.require_mtls,
        upstream.identity.as_ref(),
        secrets,
    )
    .map_err(|e| AgentError::ConfigValidation(format!("auditor TLS setup failed: {e}")))?;

    let mut builder = Client::builder()
        .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::none());

    if let Some(cfg) = tls_cfg {
        builder = builder.tls_backend_preconfigured(cfg);
    }

    Ok(builder.build()?)
}

fn resolve_audit_api_key(
    model: &ModelId,
    source: &ApiKeySource,
    secrets: &HostSecrets,
) -> Result<Option<SecretString>, AgentError> {
    match source {
        ApiKeySource::None => Ok(None),
        ApiKeySource::HostLocal => secrets
            .model_api_keys
            .get(model)
            .cloned()
            .map(Some)
            .ok_or_else(|| {
                AgentError::ConfigValidation(format!(
                    "missing host-local API key for auditor model '{}'",
                    model.0
                ))
            }),
        ApiKeySource::AdminSecretRef { key_ref } => match std::env::var(&key_ref.0) {
            Ok(v) if !v.trim().is_empty() => Ok(Some(SecretString::new(v))),
            _ => Err(AgentError::ConfigValidation(format!(
                "auditor secret ref '{}' is not set or empty",
                key_ref.0
            ))),
        },
    }
}

fn extract_assistant_content(content: Value) -> Result<(String, Option<Value>), AgentError> {
    match content {
        Value::String(s) => {
            let structured = serde_json::from_str::<Value>(s.trim())
                .ok()
                .filter(Value::is_object);
            Ok((s, structured))
        }
        Value::Object(_) => {
            let text = serde_json::to_string(&content)?;
            Ok((text, Some(content)))
        }
        Value::Array(parts) => {
            let mut joined = String::new();
            for part in parts {
                if let Some(t) = part.get("text").and_then(Value::as_str) {
                    joined.push_str(t);
                }
            }
            if joined.trim().is_empty() {
                return Err(AgentError::InvalidHarnessOutput(
                    "chat completions content array had no text".into(),
                ));
            }
            let structured = serde_json::from_str::<Value>(joined.trim())
                .ok()
                .filter(Value::is_object);
            Ok((joined, structured))
        }
        _ => Err(AgentError::InvalidHarnessOutput(
            "unexpected chat completions message.content JSON type".into(),
        )),
    }
}

fn is_retryable_status(status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::INTERNAL_SERVER_ERROR
        || status == StatusCode::BAD_GATEWAY
        || status == StatusCode::SERVICE_UNAVAILABLE
        || status == StatusCode::GATEWAY_TIMEOUT
}

fn is_retryable_transport_error(err: &reqwest::Error) -> bool {
    err.is_timeout() || err.is_connect() || err.is_request()
}

/// Parses `Retry-After` as either integer seconds or an HTTP-date (RFC 7231).
fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    let raw = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(Duration::from_secs(secs.min(60)));
    }
    if let Ok(http_date) = httpdate::parse_http_date(raw) {
        let now = SystemTime::now();
        if let Ok(rem) = http_date.duration_since(now) {
            return Some(rem.min(Duration::from_secs(60)));
        }
    }
    None
}

/// Exponential backoff with full/equal jitter, capped at `MAX_BACKOFF_MS`.
fn compute_backoff(attempt: usize, retry_after: Option<Duration>) -> Duration {
    let shift = attempt.min(10) as u32;
    let exp_ms = BASE_BACKOFF_MS
        .saturating_mul(1u64 << shift)
        .min(MAX_BACKOFF_MS);

    let base_ms = match retry_after {
        Some(ra) => (ra.as_millis() as u64).min(MAX_BACKOFF_MS).max(exp_ms),
        None => exp_ms,
    };

    // Half-base + up to 50% random jitter so retries don't stampede in lockstep.
    let half = base_ms / 2;
    let jitter = if half > 0 {
        rand::rng().random_range(0..=half)
    } else {
        0
    };
    let _ = UNIX_EPOCH;
    Duration::from_millis(half.saturating_add(jitter).min(MAX_BACKOFF_MS))
}

pub(crate) fn fail_closed_denial(reason: String) -> AuditDecision {
    AuditDecision::Denied {
        reason,
        violated_rules: Vec::new(),
    }
}
