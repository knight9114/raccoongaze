use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::PathBuf,
    time::Duration,
};

use axum::{
    extract::Request,
    middleware::{self, Next},
};
use futures_util::StreamExt;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle, time::timeout};

use swarm_core::{
    config::{
        defaults::bootstrap_admin_policy,
        host::{
            HarnessHostConfig, HostProfile, IdentityProfile, MultiModelAgentConfig,
            SandboxCapabilities, SandboxProfile, SingleModelAgentConfig,
        },
        policy::ModelSpec,
        primitives::{
            AgentRole, FsAccessMode, HarnessKind, ModelId, PolicyScalar, PolicySet, RLimitOverride,
        },
        turns::{ProblemSpec, TaskSpec},
    },
    protocol::{NodeId, PlannerDecision, PlannerOutput, SseEvent},
    state::ProblemAggregate,
};
use swarm_server::{build_api_app, state::AppState, tls::AuthenticatedClient};
use swarm_store::{
    NodeSummary, ProblemDetailView, ProblemSummary, SqliteStore, SwarmStore,
    open_sqlite_in_memory_pool,
};

struct TestServer {
    base_url: String,
    shutdown_tx: watch::Sender<bool>,
    handle: JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.handle.abort();
    }
}

async fn start_test_server(broadcast_capacity: usize) -> TestServer {
    let pool = open_sqlite_in_memory_pool().await.unwrap();
    let store = SqliteStore::new(pool);

    // Seed an AdminPolicy that enables `claude-opus` on loopback so create_problem succeeds.
    let mut policy = bootstrap_admin_policy("http://127.0.0.1:8080");
    policy.access.admin_users = PolicySet::SupersetOf {
        default: BTreeSet::from(["admin@localhost".into()]),
        required: BTreeSet::new(),
    };
    policy.models.require_upstream_mtls = false;
    policy.models.models.insert(
        ModelId("claude-opus".into()),
        ModelSpec {
            enabled: true,
            allowed_roles: PolicySet::Locked {
                values: BTreeSet::from([AgentRole::Planner, AgentRole::Worker, AgentRole::Auditor]),
            },
            description: "Test model".into(),
            max_context_size: 128_000,
            fs_access_mode: PolicyScalar::Bounded {
                default: FsAccessMode::ReadOnly,
                min: Some(FsAccessMode::ReadOnly),
                max: Some(FsAccessMode::ReadWrite),
            },
            base_url: None,
            tls_server_name: None,
            api_key_ref: None,
        },
    );
    store
        .publish_policy(policy, "test-admin", None)
        .await
        .unwrap();

    let (state, shutdown_tx) = AppState::new(store, broadcast_capacity);
    let mut shutdown_rx = state.shutdown.clone();
    let app = build_api_app(state).layer(middleware::from_fn(
        |mut req: Request, next: Next| async move {
            req.extensions_mut().insert(AuthenticatedClient {
                email: "admin@localhost".to_string(),
            });
            next.run(req).await
        },
    ));

    let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.changed().await;
            })
            .await;
    });

    TestServer {
        base_url: format!("http://{addr}/api/v1"),
        shutdown_tx,
        handle,
    }
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().unwrap()
}

fn sample_host_profile(hostname: &str) -> HostProfile {
    let model = ModelId("claude-opus".into());
    HostProfile {
        username: "analyst".into(),
        hostname: hostname.into(),
        identity: IdentityProfile {
            ca_bundle_path: PathBuf::from("/etc/ssl/corp-ca.pem"),
            pfx_path: PathBuf::from("/home/analyst/.swarm/client.pfx"),
        },
        harnesses: BTreeMap::from([(
            HarnessKind::Claude,
            HarnessHostConfig {
                bin: PathBuf::from("/usr/local/bin/claude"),
                runtime_ro_dirs: vec![],
            },
        )]),
        mcps: BTreeMap::new(),
        planner: SingleModelAgentConfig {
            model: Some(model.clone()),
            harness: HarnessKind::Claude,
        },
        worker: MultiModelAgentConfig {
            models: BTreeSet::from([model.clone()]),
            harness: HarnessKind::Claude,
            inherit_policy_models: false,
        },
        auditor: SingleModelAgentConfig {
            model: Some(model),
            harness: HarnessKind::Claude,
        },
        sandbox: SandboxProfile {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            bwrap_version_raw: "bubblewrap 0.6.2".into(),
            pasta_bin: PathBuf::from("/usr/bin/pasta"),
            pasta_version_raw: "pasta 0^20251210".into(),
            capabilities: SandboxCapabilities {
                bwrap_clearenv: false,
                bwrap_die_with_parent: true,
                user_namespaces_enabled: true,
            },
            default_scratch_dir: PathBuf::from("/var/tmp/swarm"),
        },
        models: BTreeMap::new(),
        local_rlimits_cap: None,
    }
}

fn sample_problem_spec(statement: &str) -> ProblemSpec {
    ProblemSpec {
        statement: statement.into(),
        problem_dir: PathBuf::from("/home/analyst/repo"),
        scratch_directory: None,
        agent_root_directory: None,
        additional_mounts: vec![],
        mcp_servers: BTreeSet::new(),
        planner: Default::default(),
        worker: Default::default(),
        auditor: Default::default(),
        rlimits: RLimitOverride::default(),
        max_planner_turns: None,
        max_parallel_workers: None,
        task_timeout_secs: None,
        env: BTreeMap::new(),
    }
}

/// Minimal incremental SSE frame reader over a `reqwest::Response` byte stream.
struct SseReader {
    stream: std::pin::Pin<
        Box<dyn futures_util::Stream<Item = Result<axum::body::Bytes, reqwest::Error>> + Send>,
    >,
    buf: String,
}

#[derive(Debug)]
struct ReceivedSseFrame {
    id: i64,
    event_name: String,
    payload: SseEvent,
}

impl SseReader {
    async fn connect(client: &reqwest::Client, url: &str, last_event_id: Option<i64>) -> Self {
        let mut req = client.get(url);
        if let Some(id) = last_event_id {
            req = req.header("Last-Event-ID", id.to_string());
        }
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        Self {
            stream: Box::pin(resp.bytes_stream()),
            buf: String::new(),
        }
    }

    async fn next_event(&mut self) -> Option<ReceivedSseFrame> {
        loop {
            if let Some(frame) = self.take_buffered_frame() {
                return Some(frame);
            }
            let chunk = self.stream.next().await?;
            let bytes = chunk.unwrap();
            self.buf.push_str(&String::from_utf8_lossy(&bytes));
        }
    }

    fn take_buffered_frame(&mut self) -> Option<ReceivedSseFrame> {
        loop {
            let normalized = self.buf.replace("\r\n", "\n");
            let idx = normalized.find("\n\n")?;
            let raw_block = normalized[..idx].to_string();
            self.buf = normalized[idx + 2..].to_string();

            let mut id = None;
            let mut event_name = String::new();
            let mut data_lines = Vec::new();

            for line in raw_block.lines() {
                if line.starts_with(':') || line.is_empty() {
                    continue; // ignore keep-alive comments
                }
                if let Some(v) = line.strip_prefix("id:") {
                    id = v.trim().parse::<i64>().ok();
                } else if let Some(v) = line.strip_prefix("event:") {
                    event_name = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("data:") {
                    data_lines.push(v.trim_start());
                }
            }

            if let (Some(id), false) = (id, data_lines.is_empty()) {
                let data_str = data_lines.join("\n");
                let payload: SseEvent = serde_json::from_str(&data_str).unwrap();
                return Some(ReceivedSseFrame {
                    id,
                    event_name,
                    payload,
                });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Test 1: REST Read & Write Round-Trip + 404 Handling
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rest_read_and_write_endpoints_round_trip() {
    let server = start_test_server(64).await;
    let client = http_client();

    // 1. Register node and verify GET /nodes
    let put_resp = client
        .put(format!("{}/nodes/node-alpha", server.base_url))
        .json(&sample_host_profile("workstation-a"))
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);

    let nodes_resp = client
        .get(format!("{}/nodes", server.base_url))
        .send()
        .await
        .unwrap();
    let status = nodes_resp.status();
    let body = nodes_resp.text().await.unwrap();
    assert_eq!(status, StatusCode::OK, "GET /nodes failed: {body}");
    let nodes: Vec<NodeSummary> = serde_json::from_str(&body).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].node_id, NodeId("node-alpha".into()));
    assert_eq!(nodes[0].hostname, "workstation-a");

    // 2. Create problem and verify GET /problems + GET /problems/{id}
    let created: ProblemAggregate = client
        .post(format!("{}/problems", server.base_url))
        .json(&json!({
            "target_node_id": "node-alpha",
            "created_by": "ian",
            "spec": sample_problem_spec("Inspect workspace and add tests")
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let problem_id = created.id.clone();

    let list: Vec<ProblemSummary> = client
        .get(format!("{}/problems?limit=10", server.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].problem_id, problem_id);

    // 3. Claim & complete planner turn spawning a Worker task
    let claim_resp: Value = client
        .post(format!(
            "{}/problems/{}/planner/claim",
            server.base_url, problem_id.0
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let turn = claim_resp["turn_number"].as_u64().unwrap();

    let task_spec = TaskSpec {
        role: "engineer".into(),
        instructions: "Run cargo check".into(),
        model: ModelId("claude-opus".into()),
        requested_fs_access_mode: FsAccessMode::ReadOnly,
        timeout_secs: None,
        mcps: None,
    };
    let planner_out = PlannerOutput {
        status_messages: vec!["Dispatching check task.".into()],
        cancel_tasks: vec![],
        decision: PlannerDecision::Continue {
            // check exact variant name in protocol.rs
            new_tasks: vec![task_spec.clone()],
        },
    };
    let turn_res = client
        .post(format!(
            "{}/problems/{}/planner/turns/{turn}/complete",
            server.base_url, problem_id.0
        ))
        .json(&planner_out)
        .send()
        .await
        .unwrap();
    assert_eq!(turn_res.status(), StatusCode::OK);

    // 4. Verify GET /problems/{id} contains the new task + message, and GET /tasks/{id}/spec matches
    let view_resp = client
        .get(format!("{}/problems/{}", server.base_url, problem_id.0))
        .send()
        .await
        .unwrap();
    assert_eq!(view_resp.status(), StatusCode::OK);
    let view: ProblemDetailView = view_resp.json().await.unwrap();
    assert_eq!(view.tasks.len(), 1);
    let task_id = view.tasks[0].task_id.clone();

    let fetched_spec: TaskSpec = client
        .get(format!(
            "{}/problems/{}/tasks/{}/spec",
            server.base_url, problem_id.0, task_id.0
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fetched_spec, task_spec);

    let task_ctx: swarm_store::TaskExecutionContext = client
        .get(format!(
            "{}/problems/{}/tasks/{}/context",
            server.base_url, problem_id.0, task_id.0
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(task_ctx.task_spec, task_spec);
    assert_eq!(
        task_ctx.task_state,
        swarm_core::state::TaskState::AuditingProposal
    );

    let planner_ctx: swarm_store::PlannerTurnContext = client
        .get(format!(
            "{}/problems/{}/planner/turns/{turn}/context?cold_start=true",
            server.base_url, problem_id.0
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(planner_ctx.tasks.len(), 1);
    assert_eq!(planner_ctx.tasks[0].task_id, task_id);

    let resumed_ctx: swarm_store::PlannerTurnContext = client
        .get(format!(
            "{}/problems/{}/planner/turns/{turn}/context?cold_start=false",
            server.base_url, problem_id.0
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(resumed_ctx.tasks.is_empty()); // Turn 1 inbox only had ProblemSubmitted

    let usage_resp = client
        .get(format!(
            "{}/usage?problem_id={}",
            server.base_url, problem_id.0
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(usage_resp.status(), StatusCode::OK);

    // 5. Unknown problem / task return 404
    let missing_prob = client
        .get(format!("{}/problems/does-not-exist", server.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_prob.status(), StatusCode::NOT_FOUND);

    let missing_task = client
        .get(format!(
            "{}/problems/{}/tasks/no-such-task/spec",
            server.base_url, problem_id.0
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_task.status(), StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// Test 2: SSE Node Filtering, Last-Event-ID Replay, Live Push & Clean Shutdown
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sse_replays_from_last_event_id_filters_by_node_and_shuts_down_cleanly() {
    let server = start_test_server(64).await;
    let client = http_client();

    for (id, host) in [("node-a", "box-a"), ("node-b", "box-b")] {
        let resp = client
            .put(format!("{}/nodes/{id}", server.base_url))
            .json(&sample_host_profile(host))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // Create two problems on different nodes BEFORE node-a connects.
    let p_a: ProblemAggregate = client
        .post(format!("{}/problems", server.base_url))
        .json(&json!({
            "target_node_id": "node-a",
            "created_by": "ian",
            "spec": sample_problem_spec("Problem for A")
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let _p_b: ProblemAggregate = client
        .post(format!("{}/problems", server.base_url))
        .json(&json!({
            "target_node_id": "node-b",
            "created_by": "ian",
            "spec": sample_problem_spec("Problem for B")
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // 1. Initial connect to node-a (no Last-Event-ID): replays history, excludes node-b targeted events.
    let sse_url = format!("{}/nodes/node-a/events", server.base_url);
    let mut sse = SseReader::connect(&client, &sse_url, None).await;

    let mut seen_ids = Vec::new();
    let mut saw_wake_a = false;
    while let Ok(Some(frame)) = timeout(Duration::from_millis(250), sse.next_event()).await {
        seen_ids.push(frame.id);
        match &frame.payload {
            SseEvent::WakePlanner {
                problem_id,
                target_node_id,
                ..
            } => {
                assert_eq!(target_node_id, &NodeId("node-a".into()));
                if problem_id == &p_a.id {
                    saw_wake_a = true;
                }
            }
            SseEvent::AuditTaskProposal { target_node_id, .. }
            | SseEvent::DispatchWorker { target_node_id, .. }
            | SseEvent::KillWorker { target_node_id, .. } => {
                assert_eq!(target_node_id, &NodeId("node-a".into()));
            }
            _ => {}
        }
    }
    assert!(saw_wake_a, "node-a must receive WakePlanner for Problem A");
    assert!(seen_ids.windows(2).all(|w| w[0] < w[1]));
    let disconnect_cursor = *seen_ids.last().unwrap();
    drop(sse);

    // 2. While node-a is disconnected, submit a user message to Problem A.
    let msg_resp = client
        .post(format!(
            "{}/problems/{}/messages",
            server.base_url, p_a.id.0
        ))
        .json(&json!({ "body": "Follow-up while offline", "expected_revision": null }))
        .send()
        .await
        .unwrap();
    assert_eq!(msg_resp.status(), StatusCode::OK);

    // 3. Reconnect with Last-Event-ID -> ONLY newer events arrive (no duplicate <= disconnect_cursor).
    let mut sse2 = SseReader::connect(&client, &sse_url, Some(disconnect_cursor)).await;
    let replayed = timeout(Duration::from_secs(2), sse2.next_event())
        .await
        .expect("timed out waiting for Last-Event-ID replay")
        .expect("SSE closed unexpectedly");
    assert!(replayed.id > disconnect_cursor);

    // Drain any remaining replayed frames from the offline message
    let mut last_seen = replayed.id;
    while let Ok(Some(f)) = timeout(Duration::from_millis(150), sse2.next_event()).await {
        assert!(f.id > last_seen);
        last_seen = f.id;
    }

    // 4. Trigger a live event while connected (cancel Problem A) -> arrives immediately.
    let cancel_resp = client
        .post(format!("{}/problems/{}/cancel", server.base_url, p_a.id.0))
        .json(&json!({ "expected_revision": null }))
        .send()
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), StatusCode::OK);

    let live_kill = timeout(Duration::from_secs(2), sse2.next_event())
        .await
        .expect("timed out waiting for kill_planner event")
        .expect("SSE closed unexpectedly");
    assert!(live_kill.id > last_seen);
    assert_eq!(live_kill.event_name, "kill_planner");

    let live_update = timeout(Duration::from_secs(2), sse2.next_event())
        .await
        .expect("timed out waiting for problem_updated event")
        .expect("SSE closed unexpectedly");
    assert!(live_update.id > live_kill.id);
    assert_eq!(live_update.event_name, "problem_updated");

    // 5. Graceful shutdown closes the infinite SSE stream promptly.
    let _ = server.shutdown_tx.send(true);
    let closed = timeout(Duration::from_secs(2), sse2.next_event())
        .await
        .expect("SSE stream hung after shutdown signal");
    assert!(closed.is_none());
}

// ---------------------------------------------------------------------------
// Test 3: Broadcast Lag Recovery From SQLite Outbox (Zero Dropped Events)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sse_recovers_from_broadcast_lag_via_sqlite_outbox() {
    // Tiny capacity = 2 guarantees RecvError::Lagged when we burst messages without reading.
    let server = start_test_server(2).await;
    let client = http_client();

    client
        .put(format!("{}/nodes/node-lag", server.base_url))
        .json(&sample_host_profile("box-lag"))
        .send()
        .await
        .unwrap();

    let p: ProblemAggregate = client
        .post(format!("{}/problems", server.base_url))
        .json(&json!({
            "target_node_id": "node-lag",
            "created_by": "ian",
            "spec": sample_problem_spec("Lag recovery problem")
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Connect and drain initial events so the server enters the live `rx.recv()` loop.
    let sse_url = format!("{}/nodes/node-lag/events", server.base_url);
    let mut sse = SseReader::connect(&client, &sse_url, None).await;
    let mut cursor = 0i64;
    while let Ok(Some(frame)) = timeout(Duration::from_millis(200), sse.next_event()).await {
        cursor = frame.id;
    }
    assert!(cursor > 0);

    // Burst 8 user messages WITHOUT reading from `sse` -> overflows broadcast capacity (2).
    const BURST_COUNT: usize = 8;
    for i in 0..BURST_COUNT {
        let resp = client
            .post(format!("{}/problems/{}/messages", server.base_url, p.id.0))
            .json(&json!({ "body": format!("burst message {i}"), "expected_revision": null }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // Drain recovered events: every `ProblemUpdated` revision must arrive in strict order.
    let mut received_revisions = Vec::new();
    let mut prev_id = cursor;
    while let Ok(Some(frame)) = timeout(Duration::from_millis(300), sse.next_event()).await {
        assert!(
            frame.id > prev_id,
            "duplicate or out-of-order seq: {} after {}",
            frame.id,
            prev_id
        );
        prev_id = frame.id;
        if let SseEvent::ProblemUpdated { revision, .. } = frame.payload {
            received_revisions.push(revision);
        }
    }

    assert_eq!(
        received_revisions.len(),
        BURST_COUNT,
        "expected all {BURST_COUNT} ProblemUpdated revisions after lag recovery, got {received_revisions:?}"
    );
    assert!(received_revisions.windows(2).all(|w| w[0] < w[1]));
}

// ---------------------------------------------------------------------------
// Test 4
// ---------------------------------------------------------------------------

#[tokio::test]
async fn api_rejects_invalid_inputs_and_mismatched_audit_ids() {
    let server = start_test_server(16).await;
    let client = http_client();

    client
        .put(format!("{}/nodes/node-val", server.base_url))
        .json(&sample_host_profile("box-val"))
        .send()
        .await
        .unwrap();

    // Empty problem statement -> 400
    let bad_prob = client
        .post(format!("{}/problems", server.base_url))
        .json(&json!({
            "target_node_id": "node-val",
            "created_by": "ian",
            "spec": sample_problem_spec("   ")
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_prob.status(), StatusCode::BAD_REQUEST);

    let created: ProblemAggregate = client
        .post(format!("{}/problems", server.base_url))
        .json(&json!({
            "target_node_id": "node-val",
            "created_by": "ian",
            "spec": sample_problem_spec("Valid problem")
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Empty message body -> 400
    let bad_msg = client
        .post(format!(
            "{}/problems/{}/messages",
            server.base_url, created.id.0
        ))
        .json(&json!({ "body": "   " }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_msg.status(), StatusCode::BAD_REQUEST);

    // Mismatched problem_id in audit event body -> 400
    let bad_audit = client
        .post(format!(
            "{}/problems/{}/tasks/task-1/audit",
            server.base_url, created.id.0
        ))
        .json(&json!({
            "problem_id": "other-problem",
            "task_id": "task-1",
            "phase": "RuntimeTool",
            "tool_category": null,
            "policy_version": 1,
            "host_profile_hash": "sha256:abc",
            "decision": { "verdict": "approved" },
            "trace": null
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_audit.status(), StatusCode::BAD_REQUEST);
}
