use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use bytes::Bytes;
use futures_util::stream;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::{
    Request, Response, StatusCode,
    body::{Frame, Incoming},
    header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::{net::TcpListener, task::JoinHandle};

use swarm_core::config::{
    effective::{
        ApiKeySource, ResolvedMcpServer, ResolvedMcpTransport, ResolvedRLimits, ResolvedSandbox,
        ResolvedUpstream,
    },
    host::{HostSecrets, SandboxCapabilities},
    primitives::{
        ExtraMount, FsAccessMode, McpAccessMode, McpAuthScheme, McpServerId, ModelId, SecretString,
    },
};
use swarm_sandbox::{
    RunScratchPaths, SANDBOX_CA_PATH, SANDBOX_HOME_PATH, SandboxLaunchSpec, SandboxProxyBinding,
    build_sandbox_command, ensure_rustls_provider, start_sandbox_proxy,
};

struct MockServer {
    addr: SocketAddrV4,
    hits: Arc<AtomicUsize>,
    handle: JoinHandle<()>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Spins up a mock upstream HTTP server on 127.0.0.1:0 that echoes received headers/path/body
/// or streams an SSE response for `/v1/stream`.
async fn start_mock_upstream() -> MockServer {
    let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = match listener.local_addr().unwrap() {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => unreachable!(),
    };
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = hits.clone();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let hits = hits_clone.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(tcp);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let path = req.uri().path().to_string();

                        let is_stream = path.ends_with("/stream")
                            || req.headers().get("x-test-stream").is_some();
                        if is_stream {
                            let chunks = vec![
                                Ok::<_, std::io::Error>(Frame::data(Bytes::from("data: one\n\n"))),
                                Ok(Frame::data(Bytes::from("data: two\n\n"))),
                            ];
                            let body = BodyExt::boxed(StreamBody::new(stream::iter(chunks)));
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "text/event-stream")
                                    .body(body)
                                    .unwrap(),
                            );
                        }

                        let mut headers = BTreeMap::new();
                        for (k, v) in req.headers() {
                            if let Ok(s) = v.to_str() {
                                headers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
                            }
                        }
                        let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
                        let echo = json!({
                            "path": path,
                            "headers": headers,
                            "body": String::from_utf8_lossy(&body_bytes),
                        })
                        .to_string();

                        let body = Full::new(Bytes::from(echo))
                            .map_err(|never: Infallible| match never {})
                            .boxed();
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/json")
                                .body(body)
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    MockServer { addr, hits, handle }
}

/// Builds a reqwest client that trusts ONLY the ephemeral sandbox CA PEM.
fn sandbox_tls_client(ca_cert_pem: &str) -> reqwest::Client {
    ensure_rustls_provider();
    let mut reader = std::io::Cursor::new(ca_cert_pem.as_bytes());
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut reader) {
        roots.add(cert.unwrap()).unwrap();
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("failed `with_safe_default_protocol_versions`")
        .with_root_certificates(roots)
        .with_no_client_auth();

    reqwest::Client::builder()
        .no_proxy()
        .tls_backend_preconfigured(tls_cfg)
        .build()
        .unwrap()
}

#[tokio::test]
async fn proxy_enforces_ephemeral_auth_swaps_llm_keys_and_streams_sse() {
    let mock_llm = start_mock_upstream().await;
    let model = ModelId("claude-opus".into());

    let upstream = ResolvedUpstream {
        base_url: format!("http://127.0.0.1:{}/v1", mock_llm.addr.port()),
        tls_server_name: None,
        require_mtls: false,
        identity: None,
        api_key_source: ApiKeySource::HostLocal,
    };

    let mut secrets = HostSecrets::default();
    secrets
        .model_api_keys
        .insert(model.clone(), SecretString::new("real-corp-llm-secret"));

    let (binding, _proxy) = start_sandbox_proxy(&model, &upstream, &[], &secrets, None)
        .await
        .unwrap();
    let client = sandbox_tls_client(&binding.ca_cert_pem);

    // 1. Missing or wrong ephemeral token -> 401 (never reaches upstream)
    let unauth = client
        .post(format!("{}/messages", binding.base_url()))
        .header("x-api-key", "wrong-token")
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(mock_llm.hits.load(Ordering::SeqCst), 0);

    // 2. Valid ephemeral x-api-key -> swapped to real host secret upstream
    let resp = client
        .post(format!("{}/messages", binding.base_url()))
        .header("x-api-key", binding.llm_token.expose())
        .body("hello-llm")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let echo: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
    assert_eq!(echo["path"], "/v1/messages");
    assert_eq!(echo["headers"]["x-api-key"], "real-corp-llm-secret");
    assert_eq!(echo["body"], "hello-llm");

    // 3. Valid ephemeral Authorization: Bearer -> swapped to Bearer <real_secret>
    let resp = client
        .post(format!("{}/chat/completions", binding.base_url()))
        .header(
            AUTHORIZATION,
            format!("Bearer {}", binding.llm_token.expose()),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let echo: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
    assert_eq!(
        echo["headers"]["authorization"],
        "Bearer real-corp-llm-secret"
    );

    // 3b. Optional Claude Code connection-warming probe returns 204 locally without hitting upstream
    let hits_before_probe = mock_llm.hits.load(Ordering::SeqCst);
    let probe = client
        .head(format!("{}/api/hello", binding.base_url()))
        .header("x-api-key", binding.llm_token.expose())
        .send()
        .await
        .unwrap();
    assert_eq!(probe.status(), StatusCode::NO_CONTENT);
    assert_eq!(mock_llm.hits.load(Ordering::SeqCst), hits_before_probe);

    // 4. Streaming SSE passes through intact
    let sse = client
        .post(format!("{}/messages", binding.base_url()))
        .header("x-api-key", binding.llm_token.expose())
        .header("x-test-stream", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(sse.status(), StatusCode::OK);
    assert_eq!(sse.text().await.unwrap(), "data: one\n\ndata: two\n\n");
}

#[tokio::test]
async fn proxy_routes_mcp_injects_raw_header_and_blocks_disallowed_tools() {
    let mock_llm = start_mock_upstream().await;
    let mock_mcp = start_mock_upstream().await;
    let model = ModelId("claude-opus".into());
    let jira_id = McpServerId("jira-ro".into());

    let upstream = ResolvedUpstream {
        base_url: format!("http://127.0.0.1:{}/v1", mock_llm.addr.port()),
        tls_server_name: None,
        require_mtls: false,
        identity: None,
        api_key_source: ApiKeySource::None,
    };

    let mcp_servers = vec![ResolvedMcpServer {
        id: jira_id.clone(),
        access_tier: McpAccessMode::ReadOnly,
        allowed_tools: Some(BTreeSet::from(["get_issue".into()])),
        transport: ResolvedMcpTransport::Http {
            url: format!("http://127.0.0.1:{}/mcp", mock_mcp.addr.port()),
            require_mtls: false,
            identity: None,
            auth_scheme: McpAuthScheme::RawHeader {
                name: "X-Jira-Token".into(),
            },
            api_key_source: ApiKeySource::HostLocal,
        },
    }];

    let mut secrets = HostSecrets::default();
    secrets
        .mcp_auth_tokens
        .insert(jira_id.clone(), SecretString::new("real-jira-secret"));

    let (binding, _proxy) = start_sandbox_proxy(&model, &upstream, &mcp_servers, &secrets, None)
        .await
        .unwrap();
    let mcp_url = binding.mcp_url(&jira_id).expect("jira endpoint bound");
    let client = sandbox_tls_client(&binding.ca_cert_pem);
    let auth_header = format!(
        "Bearer {}",
        binding
            .mcp_token(&jira_id)
            .expect("jira token bound")
            .expose()
    );

    // 1. Non-tools/call RPC (tools/list) passes through, strips smuggled X-Jira-Token,
    //    and injects the real host token.
    let list_resp = client
        .post(&mcp_url)
        .header(AUTHORIZATION, &auth_header)
        .header("X-Jira-Token", "smuggled-by-sandbox")
        .body(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let echo: Value = serde_json::from_slice(&list_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(echo["headers"]["x-jira-token"], "real-jira-secret");
    assert!(echo["headers"].get("authorization").is_none());
    assert_eq!(mock_mcp.hits.load(Ordering::SeqCst), 1);

    // 2. Allowed tools/call (`get_issue`) reaches upstream
    let allowed_resp = client
        .post(&mcp_url)
        .header(AUTHORIZATION, &auth_header)
        .body(
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "get_issue", "arguments": { "key": "SWARM-1" } }
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(allowed_resp.status(), StatusCode::OK);
    assert_eq!(mock_mcp.hits.load(Ordering::SeqCst), 2);

    // 3. Disallowed tools/call (`delete_issue`) is blocked with 403 JSON-RPC error (zero upstream hit)
    let blocked_resp = client
        .post(&mcp_url)
        .header(AUTHORIZATION, &auth_header)
        .body(
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "delete_issue", "arguments": { "key": "SWARM-1" } }
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_resp.status(), StatusCode::FORBIDDEN);
    let err_json: Value = serde_json::from_slice(&blocked_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(err_json["id"], 3);
    assert_eq!(err_json["error"]["code"], -32001);
    assert_eq!(mock_mcp.hits.load(Ordering::SeqCst), 2);

    // 4. JSON-RPC batch smuggling attempt is also caught and never hits upstream
    let batch_resp = client
        .post(&mcp_url)
        .header(AUTHORIZATION, &auth_header)
        .body(
            json!([
                { "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": { "name": "get_issue" } },
                { "jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": { "name": "delete_issue" } }
            ])
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(batch_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(mock_mcp.hits.load(Ordering::SeqCst), 2);

    // 5. Compressed POST body is rejected fail-closed so inspection cannot be bypassed
    let gzip_resp = client
        .post(&mcp_url)
        .header(AUTHORIZATION, &auth_header)
        .header(CONTENT_ENCODING, "gzip")
        .body("not-even-gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(gzip_resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(mock_mcp.hits.load(Ordering::SeqCst), 2);
}

#[test]
fn cmd_builder_emits_multi_port_pasta_uid_bwrap_mounts_and_clean_env() {
    let sandbox = ResolvedSandbox {
        bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
        pasta_bin: PathBuf::from("/usr/bin/pasta"),
        capabilities: SandboxCapabilities {
            bwrap_clearenv: false,
            bwrap_die_with_parent: true,
            user_namespaces_enabled: true,
        },
        scratch_dir: PathBuf::from("/var/tmp/swarm"),
        agent_root_dir: None,
        runtime_ro_dirs: vec![PathBuf::from("/opt/nvm/node22")],
        additional_mounts: vec![ExtraMount {
            path: PathBuf::from("/mnt/nfs/docs"),
            access: FsAccessMode::ReadOnly,
        }],
        mcp_servers: vec![ResolvedMcpServer {
            id: McpServerId("local-sqlite".into()),
            access_tier: McpAccessMode::ReadOnly,
            allowed_tools: None,
            transport: ResolvedMcpTransport::Stdio {
                bin: PathBuf::from("/opt/mcp/sqlite-mcp"),
                args: vec!["--readonly".into()],
            },
        }],
        rlimits: ResolvedRLimits {
            max_memory_bytes: 4 * 1024 * 1024 * 1024,
            max_cpu_secs: 300,
            max_open_files: 1024,
            max_processes: 2048,
        },
        env: BTreeMap::from([("RUST_LOG".into(), "info".into())]),
    };

    let proxy = SandboxProxyBinding {
        loopback_addr: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 18443),
        mcp_endpoints: BTreeMap::from([(
            McpServerId("jira-ro".into()),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 18444),
        )]),
        mcp_tokens: BTreeMap::from([(
            McpServerId("jira-ro".into()),
            SecretString::new("mcp-tmp-tok"),
        )]),
        llm_token: SecretString::new("ephemeral-tok"),
        ca_cert_pem: "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n".into(),
        audit_endpoint: None,
        audit_token: None,
    };

    let scratch = RunScratchPaths {
        tmp_dir: PathBuf::from("/var/tmp/swarm/run-1/tmp"),
        home_dir: PathBuf::from("/var/tmp/swarm/run-1/home"),
        ca_pem_file: PathBuf::from("/var/tmp/swarm/run-1/ca.pem"),
        staged_ro_mounts: vec![],
    };

    let harness_env = BTreeMap::from([
        ("ANTHROPIC_BASE_URL".into(), proxy.base_url()),
        ("ANTHROPIC_API_KEY".into(), "ephemeral-tok".into()),
    ]);

    let built = build_sandbox_command(&SandboxLaunchSpec {
        sandbox: &sandbox,
        project_dir: &PathBuf::from("/home/analyst/repos/app"),
        project_access: FsAccessMode::ReadOnly,
        proxy: &proxy,
        scratch: &scratch,
        host_uid: 1001,
        host_gid: 1001,
        harness_bin: &PathBuf::from("/opt/nvm/node22/bin/claude"),
        harness_args: &["--print".into()],
        harness_env: &harness_env,
    });

    assert_eq!(built.program, PathBuf::from("/usr/bin/pasta"));
    let args: Vec<String> = built
        .args
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();

    // Multi-port pasta -4 splice (both LLM 18443 and MCP 18444, no --config-net)
    assert!(!args.contains(&"--config-net".to_string()));
    assert!(
        args.windows(2).any(|w| w == ["-T", "18443,18444"]),
        "expected -T 18443,18444 in args: {args:?}"
    );

    // bwrap UID/GID mapping + RO project + RO extra mount + RO standalone stdio MCP binary
    assert!(args.windows(2).any(|w| w == ["--uid", "1001"]));
    assert!(args.windows(3).any(|w| w
        == [
            "--ro-bind",
            "/home/analyst/repos/app",
            "/home/analyst/repos/app"
        ]));
    assert!(
        args.windows(3)
            .any(|w| w == ["--ro-bind", "/mnt/nfs/docs", "/mnt/nfs/docs"])
    );
    assert!(
        args.windows(3)
            .any(|w| w == ["--ro-bind", "/opt/mcp/sqlite-mcp", "/opt/mcp/sqlite-mcp"])
    );
    assert!(
        args.windows(2)
            .any(|w| w == ["--remount-ro", "/"])
    );

    // Clean allowlisted env (no proxy leaks, ephemeral CA trust roots set)
    assert_eq!(
        built.env.get("HOME").map(String::as_str),
        Some(SANDBOX_HOME_PATH)
    );
    assert_eq!(
        built.env.get("SSL_CERT_FILE").map(String::as_str),
        Some(SANDBOX_CA_PATH)
    );
    assert_eq!(
        built.env.get("NODE_EXTRA_CA_CERTS").map(String::as_str),
        Some(SANDBOX_CA_PATH)
    );
    assert_eq!(
        built.env.get("ANTHROPIC_BASE_URL").map(String::as_str),
        Some("https://127.0.0.1:18443")
    );
    assert!(!built.env.contains_key("http_proxy"));
    assert!(!built.env.contains_key("https_proxy"));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn spawn_sandbox_rejects_symlink_escape_to_system_dir() {
    use swarm_sandbox::{HarnessPlan, SandboxError, SpawnSandboxParams, spawn_sandbox};

    let base = std::env::temp_dir().join(format!("swarm-symlink-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();

    let evil_project = base.join("proj-link");
    std::os::unix::fs::symlink("/etc", &evil_project).unwrap();

    let scratch = base.join("scratch");
    let sandbox = ResolvedSandbox {
        bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
        pasta_bin: PathBuf::from("/usr/bin/pasta"),
        capabilities: SandboxCapabilities::default(),
        scratch_dir: scratch,
        agent_root_dir: None,
        runtime_ro_dirs: vec![],
        additional_mounts: vec![],
        mcp_servers: vec![],
        rlimits: ResolvedRLimits {
            max_memory_bytes: 1024 * 1024 * 1024,
            max_cpu_secs: 60,
            max_open_files: 256,
            max_processes: 64,
        },
        env: BTreeMap::new(),
    };

    let model = ModelId("local-model".into());
    let upstream = ResolvedUpstream {
        base_url: "http://127.0.0.1:1".into(),
        tls_server_name: None,
        require_mtls: false,
        identity: None,
        api_key_source: ApiKeySource::None,
    };

    let err = spawn_sandbox(
        SpawnSandboxParams {
            run_id: "symlink-escape-test",
            username: "analyst",
            model: &model,
            upstream: &upstream,
            secrets: &HostSecrets::default(),
            sandbox: &sandbox,
            project_dir: &evil_project,
            project_access: FsAccessMode::ReadOnly,
            harness_bin: Path::new("/usr/bin/true"),
            audit_handler: None,
            preserved_home_rel: None,
        },
        |_binding, _canon| Ok(HarnessPlan::default()),
    )
    .await
    .err()
    .expect("expected symlink to /etc to be rejected");

    let _ = std::fs::remove_dir_all(&base);

    assert!(
        matches!(err, SandboxError::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied),
        "expected PermissionDenied for symlink to /etc, got {err:?}"
    );
}
