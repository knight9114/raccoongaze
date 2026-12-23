use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    fmt::Write,
    future::Future,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    pin::Pin,
    sync::Arc,
};

use bytes::Bytes;
use futures_util::TryStreamExt;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Body as _, Frame, Incoming},
    header::{
        AUTHORIZATION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderName,
        HeaderValue,
    },
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use rand::RngCore;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;
use url::{Host, Url};

use swarm_core::config::{
    effective::{ApiKeySource, ResolvedMcpServer, ResolvedMcpTransport, ResolvedUpstream},
    host::HostSecrets,
    primitives::{McpAuthScheme, McpServerId, ModelId, SecretString},
};

use crate::{
    errors::SandboxError,
    tls::{build_upstream_client_tls, generate_ephemeral_loopback_tls},
};

type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;

/// Maximum buffered JSON-RPC request size when enforcing `allowed_tools` on MCP `POST`s.
const MAX_MCP_RPC_BODY_BYTES: usize = 4 * 1024 * 1024;

const MAX_CONCURRENT_PROXY_CONNS: usize = 64;

#[derive(Debug, Clone)]
pub struct AuditHookRequest {
    /// Request path distinguishing harness wire formats: `/hook/claude`, `/hook/codex`, `/hook/pi`.
    pub path: String,
    pub tool_name: String,
    pub tool_input: Value,
    pub tool_use_id: Option<String>,
}

#[derive(Debug, Clone)]
pub enum AuditHookDecision {
    Allow,
    /// Denies only this single tool call so the harness can self-correct
    /// without aborting the turn (omits `"continue": false` for Claude/Codex).
    DenyTool {
        reason: String,
    },
    /// Denies the tool call and halts the entire turn (`"continue": false`).
    Deny {
        reason: String,
    },
}

pub type AuditHookHandler = Arc<
    dyn Fn(AuditHookRequest) -> Pin<Box<dyn Future<Output = AuditHookDecision> + Send>>
        + Send
        + Sync,
>;

/// Minimal binding handed to `cmd.rs` and `swarm-harnesses`.
/// Holds NO leaf private key and NO upstream credentials.
#[derive(Debug)]
pub struct SandboxProxyBinding {
    pub loopback_addr: SocketAddrV4,
    pub llm_token: SecretString,
    pub mcp_endpoints: BTreeMap<McpServerId, SocketAddrV4>,
    pub mcp_tokens: BTreeMap<McpServerId, SecretString>,
    /// Optional loopback listener for synchronous pre-tool-use audit hooks.
    pub audit_endpoint: Option<SocketAddrV4>,
    pub audit_token: Option<SecretString>,
    pub ca_cert_pem: String,
}

impl SandboxProxyBinding {
    pub fn base_url(&self) -> String {
        format!("https://127.0.0.1:{}", self.loopback_addr.port())
    }

    pub fn mcp_url(&self, id: &McpServerId) -> Option<String> {
        self.mcp_endpoints
            .get(id)
            .map(|addr| format!("https://127.0.0.1:{}", addr.port()))
    }

    pub fn mcp_token(&self, id: &McpServerId) -> Option<&SecretString> {
        self.mcp_tokens.get(id)
    }

    pub fn audit_url(&self) -> Option<String> {
        self.audit_endpoint
            .map(|addr| format!("https://127.0.0.1:{}", addr.port()))
    }

    pub fn audit_token(&self) -> Option<&SecretString> {
        self.audit_token.as_ref()
    }

    /// All IPv4 loopback ports that `pasta -4` must splice into the sandbox.
    pub fn all_ports(&self) -> Vec<u16> {
        let mut ports = Vec::with_capacity(
            1 + self.mcp_endpoints.len() + usize::from(self.audit_endpoint.is_some()),
        );
        ports.push(self.loopback_addr.port());
        ports.extend(self.mcp_endpoints.values().map(SocketAddrV4::port));
        if let Some(addr) = self.audit_endpoint {
            ports.push(addr.port());
        }
        ports
    }
}

/// Owns all background loopback proxy listener tasks; aborts cleanly on `Drop`.
pub struct ProxyHandle {
    shutdown: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        for task in &self.tasks {
            task.abort();
        }
    }
}

enum ForwardTarget {
    Llm,
    Mcp {
        server_id: McpServerId,
        auth_scheme: McpAuthScheme,
        allowed_tools: Option<BTreeSet<String>>,
    },
}

struct ProxyState {
    ephemeral_token: SecretString,
    upstream_base: Url,
    upstream_api_key: Option<SecretString>,
    client: reqwest::Client,
    target: ForwardTarget,
}

/// Starts a per-task IPv4 loopback TLS proxy for the LLM endpoint plus one additional
/// loopback TLS listener for each `ResolvedMcpTransport::Http` server, all sharing a
/// single ephemeral CA and bearer token.
pub async fn start_sandbox_proxy(
    model: &ModelId,
    upstream: &ResolvedUpstream,
    mcp_servers: &[ResolvedMcpServer],
    secrets: &HostSecrets,
    audit_handler: Option<AuditHookHandler>,
) -> Result<(SandboxProxyBinding, ProxyHandle), SandboxError> {
    let ephemeral_tls = tokio::task::spawn_blocking(generate_ephemeral_loopback_tls)
        .await
        .map_err(|e| SandboxError::CertGen(e.to_string()))??;
    let acceptor = TlsAcceptor::from(ephemeral_tls.server_config);
    let llm_token = generate_random_token();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut handle = ProxyHandle {
        shutdown: shutdown_tx,
        tasks: Vec::with_capacity(1 + mcp_servers.len()),
    };

    // 1. Primary LLM forwarder
    let llm_url = Url::parse(&upstream.base_url)
        .map_err(|_| SandboxError::InvalidBaseUrl(upstream.base_url.clone()))?;
    let llm_key = resolve_model_api_key(model, &upstream.api_key_source, secrets)?;
    let llm_client = build_reqwest_client(
        &llm_url,
        upstream.require_mtls,
        upstream.identity.as_ref(),
        secrets,
        upstream.tls_server_name.as_deref(),
    )
    .await?;

    let (loopback_addr, llm_task) = spawn_forwarder(
        acceptor.clone(),
        Arc::new(ProxyState {
            ephemeral_token: llm_token.clone(),
            upstream_base: llm_url,
            upstream_api_key: llm_key,
            client: llm_client,
            target: ForwardTarget::Llm,
        }),
        shutdown_rx.clone(),
    )
    .await?;
    handle.tasks.push(llm_task);

    // 2. One dedicated loopback listener per external HTTP/SSE MCP server
    let mut mcp_endpoints = BTreeMap::new();
    let mut mcp_tokens = BTreeMap::new();
    for server in mcp_servers {
        let ResolvedMcpTransport::Http {
            url,
            require_mtls,
            identity,
            auth_scheme,
            api_key_source,
        } = &server.transport
        else {
            continue; // Stdio MCP runs inside bwrap with zero network access
        };

        let mcp_url = Url::parse(url).map_err(|_| SandboxError::InvalidBaseUrl(url.clone()))?;
        let mcp_token = resolve_mcp_token(&server.id, api_key_source, secrets)?;
        let mcp_client =
            build_reqwest_client(&mcp_url, *require_mtls, identity.as_ref(), secrets, None).await?;
        let mcp_listener_token = generate_random_token();

        let (mcp_addr, mcp_task) = spawn_forwarder(
            acceptor.clone(),
            Arc::new(ProxyState {
                ephemeral_token: mcp_listener_token.clone(),
                upstream_base: mcp_url,
                upstream_api_key: mcp_token,
                client: mcp_client,
                target: ForwardTarget::Mcp {
                    server_id: server.id.clone(),
                    auth_scheme: auth_scheme.clone(),
                    allowed_tools: server.allowed_tools.clone(),
                },
            }),
            shutdown_rx.clone(),
        )
        .await?;

        mcp_endpoints.insert(server.id.clone(), mcp_addr);
        mcp_tokens.insert(server.id.clone(), mcp_listener_token);
        handle.tasks.push(mcp_task);
    }

    // 3. Audit hook listener
    let (audit_endpoint, audit_token) = if let Some(handler) = audit_handler {
        let tok = generate_random_token();
        let (audit_addr, audit_task) =
            spawn_audit_listener(acceptor.clone(), tok.clone(), handler, shutdown_rx.clone())
                .await?;
        handle.tasks.push(audit_task);
        (Some(audit_addr), Some(tok))
    } else {
        (None, None)
    };

    let binding = SandboxProxyBinding {
        loopback_addr,
        llm_token,
        mcp_endpoints,
        mcp_tokens,
        audit_endpoint,
        audit_token,
        ca_cert_pem: ephemeral_tls.ca_cert_pem,
    };

    Ok((binding, handle))
}

async fn spawn_forwarder(
    acceptor: TlsAcceptor,
    state: Arc<ProxyState>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(SocketAddrV4, JoinHandle<()>), SandboxError> {
    let listener =
        TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).await?;
    let addr = match listener.local_addr()? {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => unreachable!("bound explicitly to IPv4 localhost"),
    };

    let handle = tokio::spawn(async move {
        let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_PROXY_CONNS));
        loop {
            let accept_res = tokio::select! {
                _ = shutdown.changed() => break,
                res = listener.accept() => res,
            };
            let (tcp, _peer) = match accept_res {
                Ok(conn) => conn,
                Err(err) => {
                    tracing::warn!(error = %err, "loopback proxy accept error");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
            };

            let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                tracing::warn!("sandbox proxy connection limit reached; rejecting connection");
                drop(tcp);
                continue;
            };

            let acceptor = acceptor.clone();
            let state = state.clone();
            let mut conn_shutdown = shutdown.clone();

            tokio::spawn(async move {
                let _permit = permit;
                if *conn_shutdown.borrow() {
                    return;
                }
                let tls_stream = match tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    acceptor.accept(tcp),
                )
                .await
                {
                    Ok(Ok(s)) => s,
                    _ => return,
                };
                let io = TokioIo::new(tls_stream);
                let svc = service_fn(move |req| {
                    let state = state.clone();
                    async move { Ok::<_, Infallible>(handle_request(req, state).await) }
                });
                let conn = http1::Builder::new().serve_connection(io, svc);
                tokio::select! {
                    _ = conn_shutdown.changed() => {}
                    _ = conn => {}
                }
            });
        }
    });

    Ok((addr, handle))
}

async fn spawn_audit_listener(
    acceptor: TlsAcceptor,
    ephemeral_token: SecretString,
    handler: AuditHookHandler,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(SocketAddrV4, JoinHandle<()>), SandboxError> {
    let listener =
        TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).await?;
    let addr = match listener.local_addr()? {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => unreachable!("bound explicitly to IPv4 localhost"),
    };

    let handle = tokio::spawn(async move {
        let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_PROXY_CONNS));
        loop {
            let accept_res = tokio::select! {
                _ = shutdown.changed() => break,
                res = listener.accept() => res,
            };
            let (tcp, _peer) = match accept_res {
                Ok(conn) => conn,
                Err(err) => {
                    tracing::warn!(error = %err, "audit hook listener accept error");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
            };

            let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                tracing::warn!("sandbox proxy connection limit reached; rejecting connection");
                drop(tcp);
                continue;
            };

            let acceptor = acceptor.clone();
            let token = ephemeral_token.clone();
            let handler = handler.clone();
            let mut conn_shutdown = shutdown.clone();

            tokio::spawn(async move {
                let _permit = permit;
                if *conn_shutdown.borrow() {
                    return;
                }
                let tls_stream = match tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    acceptor.accept(tcp),
                )
                .await
                {
                    Ok(Ok(s)) => s,
                    _ => return,
                };
                let io = TokioIo::new(tls_stream);
                let svc = service_fn(move |req| {
                    let token = token.clone();
                    let handler = handler.clone();
                    async move { Ok::<_, Infallible>(handle_audit_request(req, &token, handler).await) }
                });
                let conn = http1::Builder::new().serve_connection(io, svc);
                tokio::select! {
                    _ = conn_shutdown.changed() => {}
                    _ = conn => {}
                }
            });
        }
    });

    Ok((addr, handle))
}

async fn handle_audit_request(
    req: Request<Incoming>,
    expected_token: &SecretString,
    handler: AuditHookHandler,
) -> Response<BoxBody> {
    if verify_ephemeral_auth(&req, expected_token).is_none() {
        return text_response(StatusCode::UNAUTHORIZED, "invalid sandbox token");
    }
    if req.method() != Method::POST {
        return text_response(StatusCode::METHOD_NOT_ALLOWED, "POST required");
    }

    let path = req.uri().path().to_string();
    let collected = match Limited::new(req.into_body(), MAX_MCP_RPC_BODY_BYTES)
        .collect()
        .await
    {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            return format_audit_hook_response(
                &path,
                AuditHookDecision::Deny {
                    reason: "audit hook payload exceeded size limit (fail-closed)".into(),
                },
            );
        }
    };

    let parsed: Value = match serde_json::from_slice(&collected) {
        Ok(v) => v,
        Err(_) => {
            return format_audit_hook_response(
                &path,
                AuditHookDecision::Deny {
                    reason: "malformed audit hook JSON payload (fail-closed)".into(),
                },
            );
        }
    };

    let tool_name = parsed
        .get("tool_name")
        .or_else(|| parsed.get("toolName"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let tool_input = parsed
        .get("tool_input")
        .or_else(|| parsed.get("input"))
        .or_else(|| parsed.get("args"))
        .cloned()
        .unwrap_or(Value::Null);
    let tool_use_id = parsed
        .get("tool_use_id")
        .or_else(|| parsed.get("toolCallId"))
        .and_then(Value::as_str)
        .map(String::from);

    let decision = handler(AuditHookRequest {
        path: path.clone(),
        tool_name,
        tool_input,
        tool_use_id,
    })
    .await;

    // Always return HTTP 200 with structured decision JSON so harnesses reliably block on deny.
    format_audit_hook_response(&path, decision)
}

fn format_audit_hook_response(path: &str, decision: AuditHookDecision) -> Response<BoxBody> {
    let payload = if path.ends_with("/pi") {
        match decision {
            AuditHookDecision::Allow => json!({ "allow": true }),
            AuditHookDecision::DenyTool { reason } | AuditHookDecision::Deny { reason } => {
                json!({ "allow": false, "reason": reason })
            }
        }
    } else {
        // Claude Code & Codex PreToolUse wire format
        match decision {
            AuditHookDecision::Allow => json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow"
                }
            }),
            AuditHookDecision::DenyTool { reason } => json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason
                }
            }),
            AuditHookDecision::Deny { reason } => json!({
                "continue": false,
                "stopReason": format!("Blocked by Swarm Auditor: {reason}"),
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason
                }
            }),
        }
    };

    let body = Full::new(Bytes::from(payload.to_string()))
        .map_err(|never: Infallible| match never {})
        .boxed();
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(body)
        .expect("static audit hook response")
}

async fn build_reqwest_client(
    upstream_url: &Url,
    require_mtls: bool,
    identity: Option<&swarm_core::config::host::IdentityProfile>,
    secrets: &HostSecrets,
    tls_server_name: Option<&str>,
) -> Result<reqwest::Client, SandboxError> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(15))
        // Fail closed on redirects so traffic can never leave policy-validated upstreams.
        .redirect(reqwest::redirect::Policy::none());
    // Intentionally omit a global `.timeout(...)` because LLM/MCP SSE streams are long-lived.
    if is_loopback_url(upstream_url) {
        builder = builder.no_proxy();
    }
    let identity_owned = identity.cloned();
    let secrets_owned = secrets.clone();
    let server_name_owned = tls_server_name.map(str::to_string);
    let tls_cfg = tokio::task::spawn_blocking(move || {
        build_upstream_client_tls(
            require_mtls,
            identity_owned.as_ref(),
            &secrets_owned,
            server_name_owned.as_deref(),
        )
    })
    .await
    .map_err(|e| SandboxError::Tls(e.to_string()))??;

    if let Some(tls_cfg) = tls_cfg {
        builder = builder.tls_backend_preconfigured(tls_cfg);
    }
    Ok(builder.build()?)
}

async fn handle_request(req: Request<Incoming>, state: Arc<ProxyState>) -> Response<BoxBody> {
    let auth_style = match verify_ephemeral_auth(&req, &state.ephemeral_token) {
        Some(style) => style,
        None => return text_response(StatusCode::UNAUTHORIZED, "invalid sandbox token"),
    };

    if matches!(state.target, ForwardTarget::Llm) {
        if is_optional_probe_request(req.method(), req.uri().path()) {
            return empty_response(StatusCode::NO_CONTENT);
        }
        if !is_allowed_llm_request(req.method(), req.uri().path()) {
            return text_response(StatusCode::FORBIDDEN, "disallowed LLM proxy endpoint");
        }
    }

    let target_url = match join_upstream_url(&state.upstream_base, req.uri()) {
        Ok(u) => u,
        Err(msg) => return text_response(StatusCode::BAD_REQUEST, &msg),
    };

    let (parts, incoming_body) = req.into_parts();

    // Fail-closed JSON-RPC `tools/call` inspection when MCP `allowed_tools` is configured.
    let forward_body: Option<reqwest::Body> = if let ForwardTarget::Mcp {
        server_id,
        allowed_tools: Some(allowed_set),
        ..
    } = &state.target
    {
        if parts.method == Method::POST {
            if parts.headers.contains_key(CONTENT_ENCODING) {
                return json_rpc_error_response(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    Value::Null,
                    -32600,
                    "compressed MCP POST bodies are disallowed when tool filtering is active",
                );
            }

            let collected = match Limited::new(incoming_body, MAX_MCP_RPC_BODY_BYTES)
                .collect()
                .await
            {
                Ok(c) => c.to_bytes(),
                Err(_) => {
                    return json_rpc_error_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        Value::Null,
                        -32600,
                        "MCP JSON-RPC payload exceeds proxy inspection limit",
                    );
                }
            };

            let check = match check_mcp_rpc_allowed_tools(server_id, &collected, allowed_set) {
                Ok(canonical) => canonical,
                Err(rejection) => return rejection,
            };

            Some(reqwest::Body::from(check))
        } else if incoming_body.is_end_stream() {
            None
        } else {
            let req_stream = incoming_body
                .into_data_stream()
                .map_err(|e| std::io::Error::other(e.to_string()));
            Some(reqwest::Body::wrap_stream(req_stream))
        }
    } else if incoming_body.is_end_stream() {
        None
    } else {
        let req_stream = incoming_body
            .into_data_stream()
            .map_err(|e| std::io::Error::other(e.to_string()));
        Some(reqwest::Body::wrap_stream(req_stream))
    };

    let method = match reqwest::Method::from_bytes(parts.method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => return text_response(StatusCode::BAD_REQUEST, "invalid HTTP method"),
    };

    let raw_mcp_header_name = match &state.target {
        ForwardTarget::Mcp {
            auth_scheme: McpAuthScheme::RawHeader { name },
            ..
        } => Some(name.as_str()),
        _ => None,
    };

    let mut out_req = state.client.request(method, target_url);

    let req_conn_headers: Vec<String> = parts
        .headers
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    // Strip Host, hop-by-hop, Content-Length (recomputed by reqwest), and auth headers.
    for (name, value) in &parts.headers {
        let lower = name.as_str().to_ascii_lowercase();
        if *name == HOST
            || *name == AUTHORIZATION
            || *name == CONTENT_LENGTH
            || lower == "x-api-key"
            || is_hop_by_hop_header(&lower)
            || req_conn_headers.iter().any(|h| h == &lower)
            || raw_mcp_header_name.is_some_and(|h| lower.eq_ignore_ascii_case(h))
        {
            continue;
        }
        out_req = out_req.header(name.as_str(), value.as_bytes());
    }

    // Inject real upstream credentials strictly outside the sandbox.
    if let Some(real_key) = &state.upstream_api_key {
        match &state.target {
            ForwardTarget::Llm => match auth_style {
                AuthStyle::XApiKey => {
                    out_req = out_req.header("x-api-key", real_key.expose());
                }
                AuthStyle::Bearer => {
                    out_req =
                        out_req.header("authorization", format!("Bearer {}", real_key.expose()));
                }
            },
            ForwardTarget::Mcp { auth_scheme, .. } => match auth_scheme {
                McpAuthScheme::Bearer => {
                    out_req =
                        out_req.header("authorization", format!("Bearer {}", real_key.expose()));
                }
                McpAuthScheme::RawHeader { name } => {
                    out_req = out_req.header(name.as_str(), real_key.expose());
                }
            },
        }
    }

    if let Some(body) = forward_body {
        out_req = out_req.body(body);
    }

    let upstream_resp = match out_req.send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "upstream proxy request failed");
            return text_response(StatusCode::BAD_GATEWAY, "upstream request failed");
        }
    };

    let status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut builder = Response::builder().status(status);
    let resp_conn_headers: Vec<String> = upstream_resp
        .headers()
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    for (name, value) in upstream_resp.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if is_hop_by_hop_header(&lower) || resp_conn_headers.iter().any(|h| h == &lower) {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            builder = builder.header(hn, hv);
        }
    }

    let resp_stream = upstream_resp
        .bytes_stream()
        .map_ok(Frame::data)
        .map_err(|e| std::io::Error::other(e.to_string()));
    let body = BodyExt::boxed(StreamBody::new(resp_stream));

    builder.body(body).unwrap_or_else(|_| {
        text_response(StatusCode::INTERNAL_SERVER_ERROR, "response build error")
    })
}

/// Inspects a JSON-RPC 2.0 MCP payload (single object or batch array) and blocks any
/// `tools/call` whose `params.name` is missing or absent from `allowed_tools`.
fn check_mcp_rpc_allowed_tools(
    server_id: &McpServerId,
    body: &[u8],
    allowed_tools: &BTreeSet<String>,
) -> Result<Vec<u8>, Response<BoxBody>> {
    let parsed: Value = serde_json::from_slice(body).map_err(|_| {
        json_rpc_error_response(
            StatusCode::BAD_REQUEST,
            Value::Null,
            -32700,
            "invalid JSON-RPC payload",
        )
    })?;

    match &parsed {
        Value::Object(_) => check_single_rpc_object(server_id, &parsed, allowed_tools)?,
        Value::Array(items) => {
            for item in items {
                check_single_rpc_object(server_id, item, allowed_tools)?;
            }
        }
        _ => {
            return Err(json_rpc_error_response(
                StatusCode::BAD_REQUEST,
                Value::Null,
                -32600,
                "JSON-RPC payload must be an object or batch array",
            ));
        }
    }

    serde_json::to_vec(&parsed).map_err(|_| {
        json_rpc_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            Value::Null,
            -32603,
            "failed to serialize validated JSON-RPC payload",
        )
    })
}

fn check_single_rpc_object(
    server_id: &McpServerId,
    obj: &Value,
    allowed_tools: &BTreeSet<String>,
) -> Result<(), Response<BoxBody>> {
    let Some(map) = obj.as_object() else {
        return Err(json_rpc_error_response(
            StatusCode::BAD_REQUEST,
            Value::Null,
            -32600,
            "JSON-RPC batch item must be an object",
        ));
    };

    if map.get("method").and_then(Value::as_str) != Some("tools/call") {
        return Ok(());
    }

    let rpc_id = map.get("id").cloned().unwrap_or(Value::Null);
    let tool_name = map
        .get("params")
        .and_then(Value::as_object)
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str);

    match tool_name {
        Some(name) if allowed_tools.contains(name) => Ok(()),
        Some(name) => Err(json_rpc_error_response(
            StatusCode::FORBIDDEN,
            rpc_id,
            -32001,
            &format!("MCP tool '{name}' on server '{server_id}' is not permitted by swarm policy"),
        )),
        None => Err(json_rpc_error_response(
            StatusCode::BAD_REQUEST,
            rpc_id,
            -32602,
            "tools/call request is missing params.name",
        )),
    }
}

enum AuthStyle {
    Bearer,
    XApiKey,
}

fn verify_ephemeral_auth(req: &Request<Incoming>, expected: &SecretString) -> Option<AuthStyle> {
    let expected_bytes = expected.expose().as_bytes();

    if let Some(val) = req.headers().get("x-api-key").and_then(|v| v.to_str().ok())
        && bool::from(val.as_bytes().ct_eq(expected_bytes))
    {
        return Some(AuthStyle::XApiKey);
    }

    if let Some(val) = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && let Some(token) = val.strip_prefix("Bearer ")
        && bool::from(token.as_bytes().ct_eq(expected_bytes))
    {
        return Some(AuthStyle::Bearer);
    }

    None
}

fn join_upstream_url(base: &Url, uri: &hyper::Uri) -> Result<Url, String> {
    let req_path = uri.path();
    let lower = req_path.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
        || req_path.contains('\\')
        || req_path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("disallowed encoded or control path characters".into());
    }
    if req_path.split('/').any(|seg| seg == "..") {
        return Err("path traversal segments are disallowed".into());
    }

    let mut target = base.clone();
    let combined = if req_path == "/" {
        base.path().to_string()
    } else {
        let base_path = base.path().trim_end_matches('/');
        let mut merged = if req_path.starts_with('/') {
            format!("{base_path}{req_path}")
        } else {
            format!("{base_path}/{req_path}")
        };

        if base_path.ends_with("/v1") && req_path.starts_with("/v1/") {
            merged = merged.replace("/v1/v1", "/v1")
        }

        merged
    };
    target.set_path(&combined);
    target.set_query(uri.query());
    Ok(target)
}

fn resolve_model_api_key(
    model: &ModelId,
    source: &ApiKeySource,
    secrets: &HostSecrets,
) -> Result<Option<SecretString>, SandboxError> {
    match source {
        ApiKeySource::None => Ok(None),
        ApiKeySource::HostLocal => secrets
            .model_api_keys
            .get(model)
            .cloned()
            .map(Some)
            .ok_or_else(|| SandboxError::MissingHostApiKey(model.0.clone())),
        ApiKeySource::AdminSecretRef { key_ref } => match std::env::var(&key_ref.0) {
            Ok(v) if !v.trim().is_empty() => Ok(Some(SecretString::new(v))),
            _ => Err(SandboxError::MissingAdminSecret(key_ref.0.clone())),
        },
    }
}

fn resolve_mcp_token(
    server_id: &McpServerId,
    source: &ApiKeySource,
    secrets: &HostSecrets,
) -> Result<Option<SecretString>, SandboxError> {
    match source {
        ApiKeySource::None => Ok(None),
        ApiKeySource::HostLocal => secrets
            .mcp_auth_tokens
            .get(server_id)
            .cloned()
            .map(Some)
            .ok_or_else(|| SandboxError::MissingHostMcpToken(server_id.0.clone())),
        ApiKeySource::AdminSecretRef { key_ref } => match std::env::var(&key_ref.0) {
            Ok(v) if !v.trim().is_empty() => Ok(Some(SecretString::new(v))),
            _ => Err(SandboxError::MissingAdminSecret(key_ref.0.clone())),
        },
    }
}

fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        _ => false,
    }
}

fn generate_random_token() -> SecretString {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(64);
    for b in bytes {
        let _ = write!(&mut hex, "{b:02x}");
    }
    SecretString::new(hex)
}

fn text_response(status: StatusCode, msg: &str) -> Response<BoxBody> {
    let body = Full::new(Bytes::from(msg.to_string()))
        .map_err(|never: Infallible| match never {})
        .boxed();
    Response::builder()
        .status(status)
        .body(body)
        .expect("static error response")
}

fn empty_response(status: StatusCode) -> Response<BoxBody> {
    let body = Full::new(Bytes::new())
        .map_err(|never: Infallible| match never {})
        .boxed();
    Response::builder()
        .status(status)
        .body(body)
        .expect("static empty response")
}

fn json_rpc_error_response(
    status: StatusCode,
    id: Value,
    code: i64,
    message: &str,
) -> Response<BoxBody> {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
    .to_string();
    let body = Full::new(Bytes::from(payload))
        .map_err(|never: Infallible| match never {})
        .boxed();
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(body)
        .expect("static json-rpc error response")
}

fn is_hop_by_hop_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn is_optional_probe_request(method: &Method, path: &str) -> bool {
    matches!(*method, Method::HEAD | Method::GET)
        && matches!(path.trim_end_matches('/'), "/api/hello" | "/v1/api/hello")
}

fn is_allowed_llm_request(method: &Method, path: &str) -> bool {
    let trimmed = path.trim_end_matches('/');
    match *method {
        Method::POST => matches!(
            trimmed,
            "/messages"
                | "/v1/messages"
                | "/messages/count_tokens"
                | "/v1/messages/count_tokens"
                | "/chat/completions"
                | "/v1/chat/completions"
                | "/responses"
                | "/v1/responses"
        ),
        Method::GET => matches!(trimmed, "/models" | "/v1/models"),
        _ => false,
    }
}
