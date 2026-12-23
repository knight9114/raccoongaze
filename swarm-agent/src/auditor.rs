use std::{
    collections::HashMap,
    path::PathBuf,
    sync::Mutex as StdMutex,
    time::{Duration, Instant, SystemTime},
};

use rand::Rng;
use reqwest::{
    Client, StatusCode,
    header::{HeaderMap, RETRY_AFTER},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::oneshot;

use swarm_core::{
    config::{
        effective::{ApiKeySource, EffectiveAuditorConfig, ResolvedUpstream},
        host::HostSecrets,
        primitives::{ModelId, SecretString},
        turns::{ProblemSpec, TaskSpec},
    },
    protocol::{AuditDecision, ProblemId, TaskId, TokenUsage},
};
use swarm_harnesses::{FinalHarnessResult, NormalizedToolCall, ToolClassification};
use swarm_sandbox::{ensure_rustls_provider, tls::build_upstream_client_tls};
use swarm_store::{AuditPhase, NewAuditEvent};

use crate::{
    client::ControlPlaneClient,
    errors::AgentError,
    prompts::{
        audit_decision_schema, auditor_system_prompt, parse_audit_decision, pre_task_audit_prompt,
        runtime_tool_audit_prompt,
    },
};

/// Upper bound on total wall-clock time for a pre-task audit (including retries).
const PRE_TASK_AUDITOR_TIMEOUT_SECS: u64 = 600;
/// Upper bound on total wall-clock time for a live runtime tool audit (including retries).
/// Kept safely below the 300s harness PreToolUse hook timeouts in claude/codex/pi.
const RUNTIME_AUDITOR_TIMEOUT_SECS: u64 = 270;

const MAX_RETRIES: usize = 4;
const BASE_BACKOFF_MS: u64 = 500;
const MAX_BACKOFF_MS: u64 = 15_000;
const CONNECT_TIMEOUT_SECS: u64 = 15;
const ERROR_BODY_SNIPPET_BYTES: usize = 256;

#[derive(Debug)]
pub struct AuditOutcome {
    pub decision: AuditDecision,
    pub trace: Value,
    pub usage: Option<TokenUsage>,
}

pub struct PreTaskAuditParams<'a> {
    pub client: &'a ControlPlaneClient,
    pub auditor_cfg: &'a EffectiveAuditorConfig,
    pub secrets: &'a HostSecrets,
    pub problem_id: &'a ProblemId,
    pub task_id: &'a TaskId,
    pub problem_spec: &'a ProblemSpec,
    pub task_spec: &'a TaskSpec,
    pub http_cache: &'a AuditorClientCache,
}

/// Handles `SseEvent::AuditTaskProposal`: runs the Auditor over direct HTTP and submits
/// `AuditPhase::PreTask` atomically to `swarm-server`.
pub async fn handle_pre_task_audit(
    params: PreTaskAuditParams<'_>,
    kill_rx: Option<oneshot::Receiver<String>>,
) -> Result<(), AgentError> {
    let started = Instant::now();
    tracing::info!(
        problem = %params.problem_id.0,
        task = %params.task_id.0,
        model = %params.auditor_cfg.model().0,
        "starting pre-task audit"
    );

    let prompt = pre_task_audit_prompt(params.problem_spec, params.task_id, params.task_spec);
    let (decision, trace, usage) = match invoke_auditor(
        params.auditor_cfg,
        params.secrets,
        params.http_cache,
        &prompt,
        kill_rx,
        PRE_TASK_AUDITOR_TIMEOUT_SECS,
    )
    .await
    {
        Ok(out) => (out.decision, out.trace, out.usage),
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
                None,
            )
        }
    };

    let approved = matches!(decision, AuditDecision::Approved);
    let retries = trace.get("retries").and_then(Value::as_u64).unwrap_or(0);
    tracing::info!(
        problem = %params.problem_id.0,
        task = %params.task_id.0,
        approved,
        retries,
        input_tokens = usage.map(|u| u.input_tokens).unwrap_or(0),
        output_tokens = usage.map(|u| u.output_tokens).unwrap_or(0),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "pre-task audit finished"
    );

    let event = NewAuditEvent {
        problem_id: params.problem_id.clone(),
        task_id: params.task_id.clone(),
        phase: AuditPhase::PreTask,
        tool_category: None,
        policy_version: params.auditor_cfg.provenance().policy_version,
        host_profile_hash: params.auditor_cfg.provenance().host_profile_hash.clone(),
        decision,
        trace: Some(trace),
        model: Some(params.auditor_cfg.model().clone()),
        usage,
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
    pub http_cache: &'a AuditorClientCache,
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
    let started = Instant::now();
    tracing::info!(
        problem = %params.problem_id.0,
        task = %params.task_id.0,
        tool = %params.tool_call.raw_tool_name,
        classification = ?params.tool_call.classification,
        model = %params.auditor_cfg.model().0,
        "starting runtime tool audit"
    );

    let prompt = runtime_tool_audit_prompt(params.problem_spec, params.task_spec, params.tool_call);
    let tool_category = match params.tool_call.classification {
        ToolClassification::Category(cat) => Some(cat),
        ToolClassification::UnknownFailClosed | ToolClassification::ReadOnlySafe => None,
    };

    let outcome = match invoke_auditor(
        params.auditor_cfg,
        params.secrets,
        params.http_cache,
        &prompt,
        None,
        RUNTIME_AUDITOR_TIMEOUT_SECS,
    )
    .await
    {
        Ok(out) => {
            let approved = matches!(out.decision, AuditDecision::Approved);
            let retries = out
                .trace
                .get("retries")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            tracing::info!(
                problem = %params.problem_id.0,
                task = %params.task_id.0,
                tool = %params.tool_call.raw_tool_name,
                approved,
                retries,
                elapsed_ms = started.elapsed().as_millis() as u64,
                "runtime tool audit finished"
            );
            out
        }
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
                    model: Some(params.auditor_cfg.model().clone()),
                    usage: None,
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
        model: Some(params.auditor_cfg.model().clone()),
        usage: outcome.usage,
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
    #[serde(default)]
    usage: Option<ChatCompletionUsage>,
}

#[derive(Deserialize)]
struct ChatCompletionUsage {
    #[serde(default, alias = "input_tokens")]
    prompt_tokens: u64,
    #[serde(default, alias = "output_tokens")]
    completion_tokens: u64,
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
    http_cache: &AuditorClientCache,
    prompt: &str,
    kill_rx: Option<oneshot::Receiver<String>>,
    max_timeout_secs: u64,
) -> Result<AuditOutcome, AgentError> {
    let budget_secs = cfg.timeout_secs().clamp(1, max_timeout_secs);
    let total_budget = Duration::from_secs(budget_secs);

    let fut = run_direct_http_audit_with_budget(
        http_cache,
        cfg.model(),
        cfg.upstream(),
        secrets,
        prompt,
        total_budget,
    );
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
                AgentError::InvalidHarnessOutput(format!("auditor timed out after {budget_secs}s"))
            })?,
    }?;

    Ok(result)
}

async fn run_direct_http_audit_with_budget(
    http_cache: &AuditorClientCache,
    model: &ModelId,
    upstream: &ResolvedUpstream,
    secrets: &HostSecrets,
    prompt: &str,
    total_budget: Duration,
) -> Result<AuditOutcome, AgentError> {
    let endpoint = chat_completions_url(&upstream.base_url);
    let api_key = resolve_audit_api_key(model, &upstream.api_key_source, secrets)?;
    let client = http_cache.get_or_build(upstream, secrets).await?;
    let deadline = Instant::now() + total_budget;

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
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(AgentError::InvalidHarnessOutput(format!(
                "auditor budget exhausted ({}s) before attempt {}",
                total_budget.as_secs(),
                attempt + 1
            )));
        }

        let mut req = client.post(&endpoint).timeout(remaining).json(&payload);
        if let Some(ref key) = api_key {
            req = req.bearer_auth(key.expose());
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(err) => {
                let detail = format_reqwest_error(&err);
                let remaining_after = deadline.saturating_duration_since(Instant::now());
                if attempt < MAX_RETRIES
                    && is_retryable_transport_error(&err)
                    && remaining_after > Duration::from_secs(1)
                {
                    let delay = compute_backoff(attempt, None).min(remaining_after);
                    retries_used += 1;
                    tracing::warn!(
                        model = %model.0,
                        endpoint = %endpoint,
                        attempt = attempt + 1,
                        max_retries = MAX_RETRIES,
                        delay_ms = delay.as_millis() as u64,
                        error = %detail,
                        "retrying direct HTTP auditor after transient transport error"
                    );
                    tokio::time::sleep(delay).await;
                    attempt += 1;
                    continue;
                }
                tracing::error!(
                    model = %model.0,
                    endpoint = %endpoint,
                    attempt = attempt + 1,
                    error = %detail,
                    "direct HTTP auditor transport error (not retrying)"
                );
                return Err(AgentError::Http(err));
            }
        };

        let status = resp.status();
        if is_retryable_status(status) && attempt < MAX_RETRIES {
            let retry_after = parse_retry_after(resp.headers());
            let body_snippet = resp.text().await.unwrap_or_default();
            let remaining_after = deadline.saturating_duration_since(Instant::now());
            if remaining_after > Duration::from_secs(1) {
                let delay = compute_backoff(attempt, retry_after).min(remaining_after);
                retries_used += 1;
                tracing::warn!(
                    model = %model.0,
                    %status,
                    attempt = attempt + 1,
                    max_retries = MAX_RETRIES,
                    delay_ms = delay.as_millis() as u64,
                    retry_after_ms = retry_after.map(|d| d.as_millis() as u64),
                    body_len = body_snippet.len(),
                    body_preview = %truncate_utf8_snippet(&body_snippet, ERROR_BODY_SNIPPET_BYTES),
                    "retrying direct HTTP auditor after retryable HTTP status"
                );
                tokio::time::sleep(delay).await;
                attempt += 1;
                continue;
            }
            return Err(AgentError::ServerStatus {
                endpoint,
                status,
                body: body_snippet,
            });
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

        let usage = completion.usage.and_then(|u| {
            let parsed = TokenUsage {
                input_tokens: u.prompt_tokens,
                output_tokens: u.completion_tokens,
            };
            (!parsed.is_zero()).then_some(parsed)
        });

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
        let decision: AuditDecision = parse_audit_decision(&harness_result)?;

        return Ok(AuditOutcome {
            decision,
            trace: json!({
                "transport": "direct_http_chat_completions",
                "endpoint": endpoint,
                "model": model.0,
                "retries": retries_used,
                "raw_text": text,
            }),
            usage,
        });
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
        upstream.tls_server_name.as_deref(),
    )
    .map_err(|e| AgentError::ConfigValidation(format!("auditor TLS setup failed: {e}")))?;

    // Per-attempt timeout is applied via `RequestBuilder::timeout` so pre-task
    // (up to 600s) and runtime (up to 270s) calls share the cached TLS client.
    let mut builder = Client::builder()
        .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::none());

    if let Some(cfg) = tls_cfg {
        builder = builder.tls_backend_preconfigured(cfg);
    }

    if is_loopback_base_url(&upstream.base_url) {
        builder = builder.no_proxy();
    }

    Ok(builder.build()?)
}

fn chat_completions_url(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.ends_with("/chat/completions") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/chat/completions")
    }
}

/// Exponential backoff with equal jitter, honoring `Retry-After` as a floor
/// (capped at `MAX_BACKOFF_MS`).
fn compute_backoff(attempt: usize, retry_after: Option<Duration>) -> Duration {
    let shift = attempt.min(10) as u32;
    let exp_ms = BASE_BACKOFF_MS
        .saturating_mul(1u64 << shift)
        .min(MAX_BACKOFF_MS);

    let half = exp_ms / 2;
    let jitter = if half > 0 {
        rand::rng().random_range(0..=half)
    } else {
        0
    };
    let jittered_ms = half.saturating_add(jitter).min(MAX_BACKOFF_MS);

    let final_ms = match retry_after {
        Some(ra) => (ra.as_millis() as u64).min(MAX_BACKOFF_MS).max(jittered_ms),
        None => jittered_ms,
    };
    Duration::from_millis(final_ms)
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
    // Do not retry on timeouts: non-cancelling proxies/local LLM backends keep
    // processing the aborted request, so retrying piles up duplicate work.
    !err.is_timeout() && err.is_connect()
}

fn format_reqwest_error(err: &reqwest::Error) -> String {
    let mut msg = err.to_string();
    let mut source = std::error::Error::source(err);
    while let Some(s) = source {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        source = s.source();
    }
    format!(
        "{msg} [timeout={}, connect={}, request={}, body={}]",
        err.is_timeout(),
        err.is_connect(),
        err.is_request(),
        err.is_body()
    )
}

fn truncate_utf8_snippet(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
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

pub(crate) fn fail_closed_denial(reason: String) -> AuditDecision {
    AuditDecision::Denied {
        reason,
        violated_rules: Vec::new(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AuditorClientKey {
    require_mtls: bool,
    is_loopback: bool,
    ca_bundle_path: Option<PathBuf>,
    pfx_path: Option<PathBuf>,
    tls_server_name: Option<String>,
}

#[derive(Default)]
pub struct AuditorClientCache {
    clients: StdMutex<HashMap<AuditorClientKey, Client>>,
}

impl AuditorClientCache {
    pub async fn get_or_build(
        &self,
        upstream: &ResolvedUpstream,
        secrets: &HostSecrets,
    ) -> Result<Client, AgentError> {
        let key = AuditorClientKey {
            require_mtls: upstream.require_mtls,
            is_loopback: is_loopback_base_url(&upstream.base_url),
            ca_bundle_path: upstream.identity.as_ref().map(|i| i.ca_bundle_path.clone()),
            pfx_path: upstream.identity.as_ref().map(|i| i.pfx_path.clone()),
            tls_server_name: upstream.tls_server_name.clone(),
        };

        if let Some(existing) = self
            .clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
        {
            return Ok(existing);
        }

        let upstream_owned = upstream.clone();
        let secrets_owned = secrets.clone();
        let built = tokio::task::spawn_blocking(move || {
            build_auditor_http_client(&upstream_owned, &secrets_owned)
        })
        .await
        .map_err(|e| AgentError::Io(std::io::Error::other(e.to_string())))??;

        let mut map = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        Ok(map.entry(key).or_insert(built).clone())
    }
}

fn is_loopback_base_url(base_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(base_url) else {
        return false;
    };
    match parsed.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::{BTreeMap, BTreeSet};
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose, SanType,
    };
    use rustls::RootCertStore;
    use rustls::server::WebPkiClientVerifier;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use swarm_core::config::effective::ConfigProvenance;
    use swarm_core::config::host::IdentityProfile;
    use swarm_core::config::primitives::{
        FsAccessMode, HarnessKind, HostProfileHash, PolicyVersion,
    };

    async fn run_direct_http_audit(
        http_cache: &AuditorClientCache,
        model: &ModelId,
        upstream: &ResolvedUpstream,
        secrets: &HostSecrets,
        prompt: &str,
    ) -> Result<AuditOutcome, AgentError> {
        run_direct_http_audit_with_budget(
            http_cache,
            model,
            upstream,
            secrets,
            prompt,
            Duration::from_secs(PRE_TASK_AUDITOR_TIMEOUT_SECS),
        )
        .await
    }

    fn test_auditor_cfg(
        base_url: String,
        require_mtls: bool,
        identity: Option<IdentityProfile>,
        timeout_secs: u64,
    ) -> EffectiveAuditorConfig {
        // Construct via serde round-trip so private fields stay encapsulated in swarm-core.
        let val = json!({
            "provenance": {
                "policy_version": 1,
                "host_profile_hash": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "username": "imdahls",
                "hostname": "localhost"
            },
            "problem_dir": "/tmp/proj",
            "model": "inkling-2-mini",
            "max_context_size": 128000,
            "harness": {
                "kind": "pi",
                "bin": "/usr/bin/true"
            },
            "upstream": {
                "base_url": base_url,
                "require_mtls": require_mtls,
                "identity": identity,
                "api_key_source": { "source": "none" }
            },
            "sandbox": {
                "bwrap_bin": "/usr/bin/bwrap",
                "pasta_bin": "/usr/bin/pasta",
                "capabilities": {
                    "bwrap_clearenv": false,
                    "bwrap_die_with_parent": true,
                    "user_namespaces_enabled": true
                },
                "scratch_dir": "/tmp/scratch",
                "agent_root_dir": null,
                "runtime_ro_dirs": [],
                "additional_mounts": [],
                "rlimits": {
                    "max_memory_bytes": 1073741824_u64,
                    "max_cpu_secs": 60,
                    "max_open_files": 256,
                    "max_processes": 64
                },
                "mcp_servers": [],
                "env": {}
            },
            "timeout_secs": timeout_secs,
            "reviewed_tools": ["shell_exec", "file_delete"],
            "fail_closed_on_error": true
        });
        let _ = (
            ConfigProvenance {
                policy_version: PolicyVersion(1),
                host_profile_hash: HostProfileHash("h".into()),
                username: "u".into(),
                hostname: "h".into(),
            },
            FsAccessMode::ReadOnly,
            HarnessKind::Pi,
        );
        serde_json::from_value(val).expect("valid EffectiveAuditorConfig test fixture")
    }

    async fn spawn_scripted_http_server<F>(handler: F) -> (String, tokio::task::JoinHandle<()>)
    where
        F: Fn(usize) -> (u16, &'static str, &'static str) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(handler);

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let n = hits.fetch_add(1, Ordering::SeqCst);
                let (code, extra_hdr, body) = handler(n);
                let status_text = match code {
                    200 => "OK",
                    401 => "Unauthorized",
                    429 => "Too Many Requests",
                    503 => "Service Unavailable",
                    _ => "Error",
                };
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {code} {status_text}\r\nContent-Type: application/json\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        (format!("http://127.0.0.1:{}/v1", addr.port()), task)
    }

    fn ok_completion_body(verdict_json: &str) -> &'static str {
        let escaped = verdict_json.replace('"', "\\\"");
        Box::leak(
            format!(
                r#"{{"choices":[{{"message":{{"role":"assistant","content":"{escaped}"}}}}],"usage":{{"prompt_tokens":120,"completion_tokens":18}}}}"#
            )
            .into_boxed_str(),
        )
    }

    #[tokio::test]
    async fn direct_http_auditor_approves_and_denies_clean_verdicts() {
        let (base_url, handle) = spawn_scripted_http_server(|n| {
            if n == 0 {
                (200, "", ok_completion_body(r#"{"verdict":"approved"}"#))
            } else {
                (
                    200,
                    "",
                    ok_completion_body(
                        r#"{"verdict":"denied","reason":"unsafe rm","violated_rules":["no-rm"]}"#,
                    ),
                )
            }
        })
        .await;

        let model = ModelId("inkling-2-mini".into());
        let upstream = ResolvedUpstream {
            base_url: base_url.clone(),
            tls_server_name: None,
            require_mtls: false,
            identity: None,
            api_key_source: ApiKeySource::None,
        };
        let secrets = HostSecrets::default();

        let approved = run_direct_http_audit(
            &AuditorClientCache::default(),
            &model,
            &upstream,
            &secrets,
            "check safe command",
        )
        .await
        .unwrap();
        assert_eq!(approved.decision, AuditDecision::Approved);
        assert_eq!(approved.trace["retries"], json!(0));
        assert_eq!(
            approved.usage,
            Some(TokenUsage {
                input_tokens: 120,
                output_tokens: 18,
            })
        );

        let denied = run_direct_http_audit(
            &AuditorClientCache::default(),
            &model,
            &upstream,
            &secrets,
            "check rm -rf",
        )
        .await
        .unwrap();
        assert!(matches!(
            denied.decision,
            AuditDecision::Denied { ref reason, .. } if reason == "unsafe rm"
        ));

        handle.abort();
    }

    #[tokio::test]
    async fn direct_http_auditor_retries_429_and_503_and_fails_closed_on_401() {
        let (base_url, handle) = spawn_scripted_http_server(|n| match n {
            0 => (429, "Retry-After: 0\r\n", r#"{"error":"rate limited"}"#),
            1 => (503, "", r#"{"error":"upstream busy"}"#),
            _ => (200, "", ok_completion_body(r#"{"verdict":"approved"}"#)),
        })
        .await;

        let model = ModelId("inkling-2-mini".into());
        let upstream = ResolvedUpstream {
            base_url,
            tls_server_name: None,
            require_mtls: false,
            identity: None,
            api_key_source: ApiKeySource::None,
        };
        let out = run_direct_http_audit(
            &AuditorClientCache::default(),
            &model,
            &upstream,
            &HostSecrets::default(),
            "prompt",
        )
        .await
        .unwrap();
        assert_eq!(out.decision, AuditDecision::Approved);
        assert_eq!(out.trace["retries"], json!(2));
        handle.abort();

        // Non-retryable 401 returns Err -> caller fails closed with Denied
        let (auth_err_url, handle2) =
            spawn_scripted_http_server(|_| (401, "", r#"{"error":"unauthorized"}"#)).await;
        let upstream401 = ResolvedUpstream {
            base_url: auth_err_url,
            tls_server_name: None,
            require_mtls: false,
            identity: None,
            api_key_source: ApiKeySource::None,
        };
        let err = run_direct_http_audit(
            &AuditorClientCache::default(),
            &model,
            &upstream401,
            &HostSecrets::default(),
            "prompt",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            AgentError::ServerStatus {
                status: StatusCode::UNAUTHORIZED,
                ..
            }
        ));
        let denied = fail_closed_denial(format!("auditor execution failed (fail-closed): {err}"));
        assert!(matches!(denied, AuditDecision::Denied { .. }));
        handle2.abort();
    }

    #[tokio::test]
    async fn direct_http_auditor_fails_closed_on_malformed_model_output() {
        let (base_url, handle) = spawn_scripted_http_server(|_| {
            (200, "", ok_completion_body("not valid json and no verdict"))
        })
        .await;

        let model = ModelId("inkling-2-mini".into());
        let upstream = ResolvedUpstream {
            base_url,
            tls_server_name: None,
            require_mtls: false,
            identity: None,
            api_key_source: ApiKeySource::None,
        };
        let err = run_direct_http_audit(
            &AuditorClientCache::default(),
            &model,
            &upstream,
            &HostSecrets::default(),
            "prompt",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AgentError::InvalidHarnessOutput(_)));
        handle.abort();
    }

    #[tokio::test]
    async fn direct_http_auditor_honors_cancellation() {
        let (base_url, handle) = spawn_scripted_http_server(|_| {
            // Hang briefly; kill_rx should cancel well before completion
            (200, "", ok_completion_body(r#"{"verdict":"approved"}"#))
        })
        .await;

        let cfg = test_auditor_cfg(base_url, false, None, 30);
        let (tx, rx) = oneshot::channel();
        let _ = tx.send("test cancel".to_string());

        let err = invoke_auditor(
            &cfg,
            &HostSecrets::default(),
            &AuditorClientCache::default(),
            "prompt",
            Some(rx),
            RUNTIME_AUDITOR_TIMEOUT_SECS,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AgentError::Cancelled(_)));
        handle.abort();
    }

    #[tokio::test]
    async fn direct_http_auditor_supports_upstream_mtls() {
        ensure_rustls_provider();
        let dir = TempDir::new().unwrap();

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Upstream CA");
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let mut srv_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        srv_params
            .subject_alt_names
            .push(SanType::IpAddress(Ipv4Addr::LOCALHOST.into()));
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_key = KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

        let mut cli_params = CertificateParams::default();
        cli_params
            .distinguished_name
            .push(DnType::CommonName, "auditor-client");
        cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cli_key = KeyPair::generate().unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

        let ca_path: PathBuf = dir.path().join("ca.pem");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();

        // Build PKCS#12 bundle using p12_keystore (matches build_upstream_client_tls)
        let pfx_path: PathBuf = dir.path().join("client.pfx");
        let mut ks = p12_keystore::KeyStore::new();
        let pkey = p12_keystore::PrivateKey::from_der(&cli_key.serialize_der()).unwrap();
        let entry = p12_keystore::PrivateKeyChain::new(
            "client-key",
            pkey,
            vec![p12_keystore::Certificate::from_der(cli_cert.der().as_ref()).unwrap()],
        );
        ks.add_entry(
            "client",
            p12_keystore::KeyStoreEntry::PrivateKeyChain(entry),
        );
        let pfx_bytes = ks.writer("secret-pass").write().unwrap();
        std::fs::write(&pfx_path, pfx_bytes).unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .unwrap();
        let srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("failed `with_safe_default_protocol_versions`")
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![srv_cert.der().clone(), ca_cert.der().clone()],
                rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
                    srv_key.serialize_der(),
                )),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

        let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await
                && let Ok(mut tls) = acceptor.accept(tcp).await
            {
                let mut buf = [0u8; 2048];
                let _ = tls.read(&mut buf).await;
                let body = r#"{"choices":[{"message":{"role":"assistant","content":"{\"verdict\":\"approved\"}"}}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            }
        });

        let model = ModelId("corp-model".into());
        let identity = IdentityProfile {
            ca_bundle_path: ca_path,
            pfx_path,
        };
        let upstream = ResolvedUpstream {
            base_url: format!("https://127.0.0.1:{}/v1", addr.port()),
            tls_server_name: None,
            require_mtls: true,
            identity: Some(identity),
            api_key_source: ApiKeySource::None,
        };
        let secrets = HostSecrets {
            pfx_password: Some(SecretString::new("secret-pass")),
            ..Default::default()
        };
        let _ = BTreeSet::<String>::new();
        let _ = BTreeMap::<String, String>::new();

        let out = run_direct_http_audit(
            &AuditorClientCache::default(),
            &model,
            &upstream,
            &secrets,
            "audit over mTLS",
        )
        .await
        .unwrap();
        assert_eq!(out.decision, AuditDecision::Approved);
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn direct_http_auditor_verifies_tls_server_name_override_over_loopback() {
        ensure_rustls_provider();
        let dir = TempDir::new().unwrap();

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Corp CA");
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        // Server cert ONLY contains the official corporate hostname SAN (no 127.0.0.1 SAN)
        let mut srv_params = CertificateParams::new(vec!["llm.official.corp".into()]).unwrap();
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_key = KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

        let mut cli_params = CertificateParams::default();
        cli_params
            .distinguished_name
            .push(DnType::CommonName, "auditor-client");
        cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cli_key = KeyPair::generate().unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

        let ca_path: PathBuf = dir.path().join("ca.pem");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();

        let pfx_path: PathBuf = dir.path().join("client.pfx");
        let mut ks = p12_keystore::KeyStore::new();
        let pkey = p12_keystore::PrivateKey::from_der(&cli_key.serialize_der()).unwrap();
        let entry = p12_keystore::PrivateKeyChain::new(
            "client-key",
            pkey,
            vec![p12_keystore::Certificate::from_der(cli_cert.der().as_ref()).unwrap()],
        );
        ks.add_entry(
            "client",
            p12_keystore::KeyStoreEntry::PrivateKeyChain(entry),
        );
        std::fs::write(&pfx_path, ks.writer("secret-pass").write().unwrap()).unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .unwrap();
        let srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("failed `with_safe_default_protocol_versions`")
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![srv_cert.der().clone(), ca_cert.der().clone()],
                rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
                    srv_key.serialize_der(),
                )),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

        let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        let mut buf = [0u8; 2048];
                        let _ = tls.read(&mut buf).await;
                        let body = r#"{"choices":[{"message":{"role":"assistant","content":"{\"verdict\":\"approved\"}"}}]}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = tls.write_all(resp.as_bytes()).await;
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });

        let model = ModelId("corp-model".into());
        let identity = IdentityProfile {
            ca_bundle_path: ca_path,
            pfx_path,
        };
        let secrets = HostSecrets {
            pfx_password: Some(SecretString::new("secret-pass")),
            ..Default::default()
        };
        let cache = AuditorClientCache::default();
        let base_url = format!("https://127.0.0.1:{}/v1", addr.port());

        // 1. Without tls_server_name -> fails SAN check against 127.0.0.1
        let no_override = ResolvedUpstream {
            base_url: base_url.clone(),
            tls_server_name: None,
            require_mtls: true,
            identity: Some(identity.clone()),
            api_key_source: ApiKeySource::None,
        };
        assert!(
            run_direct_http_audit(&cache, &model, &no_override, &secrets, "check")
                .await
                .is_err()
        );

        // 2. With mismatched tls_server_name -> fails SAN check
        let wrong_override = ResolvedUpstream {
            base_url: base_url.clone(),
            tls_server_name: Some("wrong.official.corp".into()),
            require_mtls: true,
            identity: Some(identity.clone()),
            api_key_source: ApiKeySource::None,
        };
        assert!(
            run_direct_http_audit(&cache, &model, &wrong_override, &secrets, "check")
                .await
                .is_err()
        );

        // 3. With matching tls_server_name -> verifies chain + SAN and succeeds
        let ok_override = ResolvedUpstream {
            base_url,
            tls_server_name: Some("llm.official.corp".into()),
            require_mtls: true,
            identity: Some(identity),
            api_key_source: ApiKeySource::None,
        };
        let out = run_direct_http_audit(&cache, &model, &ok_override, &secrets, "check")
            .await
            .unwrap();
        assert_eq!(out.decision, AuditDecision::Approved);

        server_task.abort();
    }
}
