use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
};

use serde_json::{Value, json};

use swarm_core::config::{
    effective::{ApiKeySource, ResolvedMcpServer, ResolvedMcpTransport},
    primitives::{
        AgentRole, ExtraMount, FsAccessMode, HarnessKind, McpAccessMode, McpAuthScheme,
        McpServerId, ModelId, SecretString, ToolCategory,
    },
};
use swarm_harnesses::{
    FinalHarnessResult, HarnessError, HarnessEvent, HarnessRunRequest, OutputAccumulator,
    ToolClassification, adapter_for, classify_tool_name, requires_runtime_audit,
};
use swarm_sandbox::{SANDBOX_HOME_PATH, SandboxProxyBinding};

fn sample_proxy() -> SandboxProxyBinding {
    SandboxProxyBinding {
        loopback_addr: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 18443),
        mcp_endpoints: BTreeMap::from([(
            McpServerId("docs-ro".into()),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 18444),
        )]),
        mcp_tokens: BTreeMap::from([(
            McpServerId("docs-ro".into()),
            SecretString::new("mcp-tmp-tok"),
        )]),
        llm_token: SecretString::new("ephemeral-test-token"),
        ca_cert_pem: "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n".into(),
        audit_endpoint: None,
        audit_token: None,
    }
}

fn sample_mcp_servers() -> Vec<ResolvedMcpServer> {
    vec![
        ResolvedMcpServer {
            id: McpServerId("docs-ro".into()),
            access_tier: McpAccessMode::ReadOnly,
            allowed_tools: Some(BTreeSet::from(["search_docs".into()])),
            transport: ResolvedMcpTransport::Http {
                url: "https://mcp.corp.internal/docs".into(),
                require_mtls: true,
                identity: None,
                auth_scheme: McpAuthScheme::Bearer,
                api_key_source: ApiKeySource::None,
            },
        },
        ResolvedMcpServer {
            id: McpServerId("local-sqlite".into()),
            access_tier: McpAccessMode::ReadOnly,
            allowed_tools: None,
            transport: ResolvedMcpTransport::Stdio {
                bin: PathBuf::from("/opt/mcp/sqlite-mcp"),
                args: vec!["--readonly".into()],
            },
        },
    ]
}

fn sample_mounts() -> Vec<ExtraMount> {
    vec![ExtraMount {
        path: PathBuf::from("/mnt/nfs/reference"),
        access: FsAccessMode::ReadOnly,
    }]
}

// ---------------------------------------------------------------------------
// 1. prepare() & MCP JSON/TOML Config Generation
// ---------------------------------------------------------------------------

#[test]
fn claude_prepare_stages_strict_mcp_config_and_enforces_fs_modes() {
    let adapter = adapter_for(HarnessKind::Claude);
    let model = ModelId("claude-opus".into());
    let proxy = sample_proxy();
    let mcps = sample_mcp_servers();
    let mounts = sample_mounts();
    let schema = json!({ "type": "object", "required": ["decision"] });
    let extra_path = vec![PathBuf::from("/opt/nvm/node22/bin")];

    // ReadOnly run with MCP + schema + extra mount + extra PATH
    let ro = adapter
        .prepare(&HarnessRunRequest {
            role: AgentRole::Planner,
            model: &model,
            fs_access: FsAccessMode::ReadOnly,
            max_context_size: 128_000,
            output_schema: Some(&schema),
            planner_capabilities: None,
            additional_mounts: &mounts,
            mcps: &mcps,
            proxy: &proxy,
            system_prompt: Some("You are the Swarm Planner."),
            prompt: "Inspect the repo.",
            extra_path_dirs: &extra_path,
            extra_lib_dirs: &[
                PathBuf::from("/opt/nvm/node22/lib64"),
                PathBuf::from("/opt/nvm/node22/lib"),
            ],
            sandbox_home: Path::new(SANDBOX_HOME_PATH),
            session_id: None,
            resume_session: false,
        })
        .unwrap();

    assert!(ro.args.contains(&"--strict-mcp-config".to_string()));
    assert!(ro.args.contains(&"--no-session-persistence".to_string()));
    assert!(
        ro.args
            .windows(2)
            .any(|w| w == ["--permission-mode", "dontAsk"])
    );
    assert!(ro.args.windows(2).any(|w| w
        == [
            "--disallowedTools",
            "Bash,Edit,MultiEdit,Write,NotebookEdit,WebFetch,WebSearch,Task,Agent"
        ]));
    assert!(
        ro.args
            .windows(2)
            .any(|w| w == ["--add-dir", "/mnt/nfs/reference"])
    );
    assert!(
        ro.args
            .windows(2)
            .any(|w| w == ["--append-system-prompt", "You are the Swarm Planner."])
    );
    assert!(ro.args.iter().any(|a| a == "--json-schema"));

    assert_eq!(
        ro.env.get("ANTHROPIC_BASE_URL").map(String::as_str),
        Some("https://127.0.0.1:18443")
    );
    assert_eq!(
        ro.env.get("ANTHROPIC_API_KEY").map(String::as_str),
        Some("ephemeral-test-token")
    );
    assert_eq!(
        ro.env
            .get("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        ro.env.get("PATH").map(String::as_str),
        Some("/opt/nvm/node22/bin:/usr/local/bin:/usr/bin:/bin")
    );

    // Verify staged .swarm/mcp.json points HTTP server to loopback proxy (never corp URL)
    let mcp_raw = ro
        .staged_ro_files
        .get(Path::new("/run/swarm/mcp.json"))
        .expect("Claude must stage .swarm/mcp.json");
    let mcp_json: Value = serde_json::from_str(mcp_raw).unwrap();
    assert_eq!(
        mcp_json["mcpServers"]["docs-ro"]["url"],
        "https://127.0.0.1:18444"
    );
    assert_eq!(
        mcp_json["mcpServers"]["docs-ro"]["headers"]["Authorization"],
        "Bearer mcp-tmp-tok"
    );
    assert_eq!(mcp_json["mcpServers"]["local-sqlite"]["type"], "stdio");
    assert_eq!(
        mcp_json["mcpServers"]["local-sqlite"]["command"],
        "/opt/mcp/sqlite-mcp"
    );
    assert_eq!(
        mcp_json["mcpServers"]["local-sqlite"]["args"],
        json!(["--readonly"])
    );

    // ReadWrite run with empty MCP list still writes strict empty mcp.json
    let rw = adapter
        .prepare(&HarnessRunRequest {
            role: AgentRole::Worker,
            model: &model,
            fs_access: FsAccessMode::ReadWrite,
            max_context_size: 128_000,
            output_schema: None,
            planner_capabilities: None,
            additional_mounts: &[],
            mcps: &[],
            proxy: &proxy,
            system_prompt: None,
            prompt: "Fix tests.",
            extra_path_dirs: &[],
            extra_lib_dirs: &[],
            sandbox_home: Path::new(SANDBOX_HOME_PATH),
            session_id: None,
            resume_session: false,
        })
        .unwrap();

    assert!(
        rw.args
            .windows(2)
            .any(|w| w == ["--permission-mode", "bypassPermissions"])
    );
    assert!(!rw.args.iter().any(|a| a == "--disallowedTools"));
    let empty_mcp: Value = serde_json::from_str(
        rw.staged_ro_files
            .get(Path::new("/run/swarm/mcp.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(empty_mcp, json!({ "mcpServers": {} }));
}

#[test]
fn codex_prepare_stages_config_toml_approval_policy_and_output_schema() {
    let adapter = adapter_for(HarnessKind::Codex);
    let model = ModelId("gpt-5-codex".into());
    let proxy = sample_proxy();
    let mcps = sample_mcp_servers();
    let mounts = sample_mounts();
    let schema = json!({ "type": "object", "properties": { "verdict": { "type": "string" } } });

    let prepared = adapter
        .prepare(&HarnessRunRequest {
            role: AgentRole::Worker,
            model: &model,
            fs_access: FsAccessMode::ReadWrite,
            max_context_size: 128_000,
            output_schema: Some(&schema),
            planner_capabilities: None,
            additional_mounts: &mounts,
            mcps: &mcps,
            proxy: &proxy,
            system_prompt: Some("Follow policy."),
            prompt: "Patch parser.",
            extra_path_dirs: &[],
            extra_lib_dirs: &[],
            sandbox_home: Path::new(SANDBOX_HOME_PATH),
            session_id: None,
            resume_session: false,
        })
        .unwrap();

    assert_eq!(prepared.args[0], "exec");
    assert!(prepared.args.contains(&"--json".to_string()));
    assert!(
        prepared
            .args
            .windows(2)
            .any(|w| w == ["--sandbox", "danger-full-access"])
    );
    assert!(
        prepared
            .args
            .windows(2)
            .any(|w| w == ["--add-dir", "/mnt/nfs/reference"])
    );
    assert!(!prepared.args.iter().any(|a| a == "--output-schema"));
    assert_eq!(prepared.args.last().map(String::as_str), Some("-"));
    let stdin_prompt = prepared.stdin_payload.as_deref().unwrap();
    assert!(stdin_prompt.contains("Follow policy.\n\nPatch parser."));
    assert!(stdin_prompt.contains("Respond ONLY with a single valid JSON object"));
    assert!(stdin_prompt.contains("\"verdict\": \"string\""));
    assert!(!stdin_prompt.contains("additionalProperties"));

    assert_eq!(
        prepared.env.get("CODEX_HOME").map(String::as_str),
        Some("/home/swarm/.codex")
    );
    assert_eq!(
        prepared.env.get("SWARM_OPENAI_API_KEY").map(String::as_str),
        Some("ephemeral-test-token")
    );
    assert_eq!(
        prepared.env.get("SWARM_MCP_TOKEN_0").map(String::as_str),
        Some("mcp-tmp-tok")
    );

    // Resumed Codex sessions omit --sandbox and --add-dir (not accepted by `codex exec resume`)
    let mut resumed_proxy = sample_proxy();
    resumed_proxy.audit_endpoint = Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 18445));
    resumed_proxy.audit_token = Some(SecretString::new("audit-tmp-tok"));

    let resumed = adapter
        .prepare(&HarnessRunRequest {
            role: AgentRole::Planner,
            model: &model,
            fs_access: FsAccessMode::ReadOnly,
            max_context_size: 128_000,
            output_schema: Some(&schema),
            planner_capabilities: None,
            additional_mounts: &mounts,
            mcps: &[],
            proxy: &resumed_proxy,
            system_prompt: None,
            prompt: "Continue.",
            extra_path_dirs: &[],
            extra_lib_dirs: &[],
            sandbox_home: Path::new(SANDBOX_HOME_PATH),
            session_id: Some("sess-1"),
            resume_session: true,
        })
        .unwrap();
    assert_eq!(&resumed.args[..4], ["exec", "resume", "--last", "--json"]);
    assert!(!resumed.args.iter().any(|a| a == "--sandbox"));
    assert!(!resumed.args.iter().any(|a| a == "--add-dir"));

    // Verify staged TOML parses cleanly and keeps the raw token out of config.toml
    let raw_toml = prepared
        .staged_ro_files
        .get(Path::new("/home/swarm/.codex/config.toml"))
        .expect("Codex must stage .codex/config.toml");
    assert!(
        !raw_toml.contains("ephemeral-test-token") && !raw_toml.contains("mcp-tmp-tok"),
        "Codex config.toml should reference env var rather than embedding raw token"
    );

    let cfg: toml::Value = toml::from_str(raw_toml).unwrap();
    assert_eq!(cfg["model"].as_str(), Some("gpt-5-codex"));
    assert_eq!(cfg["model_provider"].as_str(), Some("swarm"));
    assert_eq!(cfg["approval_policy"].as_str(), Some("never"));
    assert_eq!(
        cfg["model_providers"]["swarm"]["base_url"].as_str(),
        Some("https://127.0.0.1:18443")
    );
    assert_eq!(
        cfg["model_providers"]["swarm"]["wire_api"].as_str(),
        Some("responses")
    );
    assert_eq!(
        cfg["model_providers"]["swarm"]["supports_websockets"].as_bool(),
        Some(false)
    );
    assert_eq!(
        cfg["mcp_servers"]["docs-ro"]["url"].as_str(),
        Some("https://127.0.0.1:18444")
    );
    assert_eq!(
        cfg["mcp_servers"]["docs-ro"]["bearer_token_env_var"].as_str(),
        Some("SWARM_MCP_TOKEN_0")
    );
    assert_eq!(
        cfg["mcp_servers"]["local-sqlite"]["command"].as_str(),
        Some("/opt/mcp/sqlite-mcp")
    );

    // Output schema is embedded in stdin_payload instead of staged for --output-schema
    assert!(
        !prepared
            .staged_ro_files
            .contains_key(Path::new("/run/swarm/output-schema.json"))
    );
}

#[test]
fn pi_prepare_stages_models_json_optional_mcp_and_readonly_tools() {
    let adapter = adapter_for(HarnessKind::Pi);
    let model = ModelId("qwen-3.8-27b".into());
    let proxy = sample_proxy();
    let mcps = sample_mcp_servers();
    let schema = json!({ "type": "object" });

    // ReadOnly with MCP + schema
    let ro = adapter
        .prepare(&HarnessRunRequest {
            role: AgentRole::Planner,
            model: &model,
            fs_access: FsAccessMode::ReadOnly,
            max_context_size: 128_000,
            output_schema: Some(&schema),
            planner_capabilities: None,
            additional_mounts: &[],
            mcps: &mcps,
            proxy: &proxy,
            system_prompt: Some("Audit strictly."),
            prompt: "Review command.",
            extra_path_dirs: &[],
            extra_lib_dirs: &[],
            sandbox_home: Path::new(SANDBOX_HOME_PATH),
            session_id: None,
            resume_session: false,
        })
        .unwrap();

    assert!(ro.args.windows(2).any(|w| w == ["--mode", "json"]));
    assert!(ro.args.contains(&"--no-session".to_string()));
    assert!(
        ro.args
            .windows(2)
            .any(|w| w == ["--tools", "read,grep,find,ls"])
    );
    assert!(
        ro.args
            .windows(2)
            .any(|w| w == ["--append-system-prompt", "Audit strictly."])
    );

    // Pi appends schema instructions to the -p prompt
    let prompt_arg = ro.stdin_payload.as_deref().unwrap();
    assert!(prompt_arg.contains("Review command."));
    assert!(prompt_arg.contains("Respond ONLY with a single valid JSON object"));
    assert!(!prompt_arg.contains("additionalProperties"));

    assert_eq!(
        ro.env.get("PI_CODING_AGENT_DIR").map(String::as_str),
        Some("/home/swarm/.pi/agent")
    );
    assert_eq!(
        ro.env.get("SWARM_PI_API_KEY").map(String::as_str),
        Some("ephemeral-test-token")
    );

    let models_json: Value = serde_json::from_str(
        ro.staged_ro_files
            .get(Path::new("/home/swarm/.pi/agent/models.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        models_json["providers"]["swarm"]["baseUrl"],
        "https://127.0.0.1:18443"
    );
    assert_eq!(
        models_json["providers"]["swarm"]["apiKey"],
        "$SWARM_PI_API_KEY"
    );
    assert!(
        ro.staged_ro_files
            .contains_key(Path::new("/home/swarm/.pi/agent/mcp.json"))
    );

    // Auditor without tools
    let ro = adapter
        .prepare(&HarnessRunRequest {
            role: AgentRole::Auditor,
            model: &model,
            fs_access: FsAccessMode::ReadOnly,
            max_context_size: 128_000,
            output_schema: Some(&schema),
            planner_capabilities: None,
            additional_mounts: &[],
            mcps: &mcps,
            proxy: &proxy,
            system_prompt: Some("Audit strictly."),
            prompt: "Review command.",
            extra_path_dirs: &[],
            extra_lib_dirs: &[],
            sandbox_home: Path::new(SANDBOX_HOME_PATH),
            session_id: None,
            resume_session: false,
        })
        .unwrap();

    assert!(ro.args.windows(2).any(|w| w == ["--mode", "json"]));
    assert!(ro.args.contains(&"--no-session".to_string()));
    assert!(
        !ro.args
            .windows(2)
            .any(|w| w == ["--tools", "read,grep,find,ls"])
    );

    // ReadWrite without MCP omits --tools restriction and omits mcp.json
    let rw = adapter
        .prepare(&HarnessRunRequest {
            role: AgentRole::Worker,
            model: &model,
            fs_access: FsAccessMode::ReadWrite,
            max_context_size: 128_000,
            output_schema: None,
            planner_capabilities: None,
            additional_mounts: &[],
            mcps: &[],
            proxy: &proxy,
            system_prompt: None,
            prompt: "Run build.",
            extra_path_dirs: &[],
            extra_lib_dirs: &[],
            sandbox_home: Path::new(SANDBOX_HOME_PATH),
            session_id: None,
            resume_session: false,
        })
        .unwrap();

    assert!(!rw.args.iter().any(|a| a == "--tools"));
    assert!(
        !rw.staged_home_files
            .contains_key(Path::new(".pi/agent/mcp.json"))
    );
}

#[test]
fn all_adapters_fail_closed_when_http_mcp_endpoint_is_missing_from_proxy() {
    let model = ModelId("local-model".into());
    let mcps = sample_mcp_servers(); // includes HTTP server "docs-ro"
    let empty_proxy = SandboxProxyBinding {
        loopback_addr: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 18443),
        mcp_endpoints: BTreeMap::new(), // missing "docs-ro"!
        mcp_tokens: BTreeMap::new(),
        llm_token: SecretString::new("tok"),
        ca_cert_pem: String::new(),
        audit_endpoint: None,
        audit_token: None,
    };

    for kind in [HarnessKind::Claude, HarnessKind::Codex, HarnessKind::Pi] {
        let err = adapter_for(kind)
            .prepare(&HarnessRunRequest {
                role: AgentRole::Worker,
                model: &model,
                fs_access: FsAccessMode::ReadOnly,
                max_context_size: 128_000,
                output_schema: None,
                planner_capabilities: None,
                additional_mounts: &[],
                mcps: &mcps,
                proxy: &empty_proxy,
                system_prompt: None,
                prompt: "hi",
                extra_path_dirs: &[],
                extra_lib_dirs: &[],
                sandbox_home: Path::new(SANDBOX_HOME_PATH),
                session_id: None,
                resume_session: false,
            })
            .unwrap_err();

        assert!(
            matches!(err, HarnessError::MissingMcpProxyEndpoint(ref id) if id.0 == "docs-ro"),
            "expected MissingMcpProxyEndpoint for {kind:?}, got {err:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 2. JSONL Event Parsing & OutputAccumulator
// ---------------------------------------------------------------------------

#[test]
fn claude_jsonl_parsing_and_output_accumulator() {
    let adapter = adapter_for(HarnessKind::Claude);
    let mut acc = OutputAccumulator::default();

    // Non-JSON line returns empty Vec
    assert!(adapter.parse_stdout_line("not json").is_empty());

    // Thinking-only assistant frame maps to Ignored (not unparsed)
    let thinking_line = json!({
        "type": "assistant",
        "message": { "content": [{ "type": "thinking", "thinking": "hmm" }] }
    })
    .to_string();
    assert_eq!(
        adapter.parse_stdout_line(&thinking_line),
        vec![HarnessEvent::Ignored]
    );

    // Multi-block assistant frame emits both ToolCall and AssistantText
    let multi_line = json!({
        "type": "assistant",
        "message": {
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "Bash",
                    "input": { "command": "cargo test" }
                },
                {
                    "type": "text",
                    "text": "Running tests now."
                }
            ]
        }
    })
    .to_string();
    let events = adapter.parse_stdout_line(&multi_line);
    assert_eq!(events.len(), 2);
    match &events[0] {
        HarnessEvent::ToolCall(tc) => {
            assert_eq!(tc.call_id.as_deref(), Some("toolu_1"));
            assert_eq!(tc.raw_tool_name, "Bash");
            assert_eq!(
                tc.classification,
                ToolClassification::Category(ToolCategory::ShellExec)
            );
            assert_eq!(tc.summary, "Bash: cargo test");
        }
        other => panic!("expected ToolCall, got {other:?}"),
    }
    for ev in &events {
        acc.push(ev);
    }

    // Final result frame overrides AssistantText and carries structured_output
    let result_line = json!({
        "type": "result",
        "result": "All tests passed.",
        "structured_output": { "decision": { "action": "finish", "summary": "done" } },
        "is_error": false
    })
    .to_string();
    for ev in adapter.parse_stdout_line(&result_line) {
        acc.push(&ev);
    }

    assert_eq!(
        acc.finish(),
        Some(FinalHarnessResult {
            text: "All tests passed.".into(),
            structured: Some(json!({ "decision": { "action": "finish", "summary": "done" } })),
            is_error: false,
        })
    );
}

#[test]
fn codex_jsonl_parsing_drops_preamble_and_classifies_delete_vs_write() {
    let adapter = adapter_for(HarnessKind::Codex);
    let mut acc = OutputAccumulator::default();

    let lines = [
        // Preamble message before tool execution
        json!({
            "type": "item.completed",
            "item": { "type": "agent_message", "text": "Let me inspect and update files." }
        }),
        // Shell command
        json!({
            "type": "item.started",
            "item": { "id": "c1", "type": "command_execution", "command": "ls -la" }
        }),
        // File write (update)
        json!({
            "type": "item.started",
            "item": {
                "id": "f1",
                "type": "file_change",
                "changes": [{ "path": "src/lib.rs", "kind": "update" }]
            }
        }),
        // File delete
        json!({
            "type": "item.started",
            "item": {
                "id": "f2",
                "type": "file_change",
                "changes": [{ "path": "old.rs", "kind": "delete" }]
            }
        }),
        // MCP tool call
        json!({
            "type": "item.started",
            "item": { "id": "m1", "type": "mcp_tool_call", "server": "docs-ro", "tool": "search" }
        }),
        // Final structured JSON answer
        json!({
            "type": "item.completed",
            "item": { "type": "agent_message", "text": "{\"verdict\":\"approved\"}" }
        }),
        json!({ "type": "turn.completed" }),
    ];

    let mut seen_classes = Vec::new();
    let mut saw_turn_complete = false;
    for line in lines {
        for ev in adapter.parse_stdout_line(&line.to_string()) {
            match &ev {
                HarnessEvent::ToolCall(tc) => {
                    seen_classes.push((tc.raw_tool_name.clone(), tc.classification))
                }
                HarnessEvent::TurnComplete => saw_turn_complete = true,
                _ => {}
            }
            acc.push(&ev);
        }
    }

    assert!(saw_turn_complete);
    assert_eq!(
        seen_classes,
        vec![
            (
                "command_execution".into(),
                ToolClassification::Category(ToolCategory::ShellExec)
            ),
            (
                "file_change".into(),
                ToolClassification::Category(ToolCategory::FileWrite)
            ),
            (
                "file_change".into(),
                ToolClassification::Category(ToolCategory::FileDelete)
            ),
            (
                "mcp__docs-ro__search".into(),
                ToolClassification::Category(ToolCategory::McpTool)
            ),
        ]
    );

    // OutputAccumulator promotes only the post-tool agent_message and parses its JSON
    assert_eq!(
        acc.finish(),
        Some(FinalHarnessResult {
            text: "{\"verdict\":\"approved\"}".into(),
            structured: Some(json!({ "verdict": "approved" })),
            is_error: false,
        })
    );

    // Error event surfaces is_error = true
    let mut err_acc = OutputAccumulator::default();
    let fail_line = json!({
        "type": "turn.failed",
        "error": { "message": "context limit exceeded" }
    })
    .to_string();
    for ev in adapter.parse_stdout_line(&fail_line) {
        err_acc.push(&ev);
    }
    let err_res = err_acc.finish().unwrap();
    assert!(err_res.is_error);
    assert_eq!(err_res.text, "context limit exceeded");
}

#[test]
fn pi_jsonl_parsing_separates_tool_use_preamble_from_final_output() {
    let adapter = adapter_for(HarnessKind::Pi);
    let mut acc = OutputAccumulator::default();

    let lines = [
        // Preamble assistant message with stopReason == "toolUse" -> AssistantText (not FinalOutput)
        json!({
            "type": "message_end",
            "message": {
                "role": "assistant",
                "stopReason": "toolUse",
                "content": [{ "type": "text", "text": "Checking directory..." }]
            }
        }),
        // Read-only ls tool call
        json!({
            "type": "tool_execution_start",
            "toolCallId": "tc_1",
            "toolName": "ls",
            "args": { "path": "." }
        }),
        // Terminal assistant message with stopReason == "stop" -> FinalOutput
        json!({
            "type": "message_end",
            "message": {
                "role": "assistant",
                "stopReason": "stop",
                "content": [
                    { "type": "text", "text": "{\"verdict\":\"denied\",\"reason\":\"unsafe\"}" }
                ]
            }
        }),
        json!({ "type": "agent_end" }),
    ];

    let mut saw_final_event = false;
    let mut saw_tool_call = false;
    for line in lines {
        for ev in adapter.parse_stdout_line(&line.to_string()) {
            match &ev {
                HarnessEvent::FinalOutput { .. } => saw_final_event = true,
                HarnessEvent::ToolCall(tc) => {
                    saw_tool_call = true;
                    assert_eq!(tc.raw_tool_name, "ls");
                    assert_eq!(tc.classification, ToolClassification::ReadOnlySafe);
                }
                _ => {}
            }
            acc.push(&ev);
        }
    }

    assert!(saw_tool_call);
    assert!(saw_final_event);
    assert_eq!(
        acc.finish(),
        Some(FinalHarnessResult {
            text: "{\"verdict\":\"denied\",\"reason\":\"unsafe\"}".into(),
            structured: Some(json!({ "verdict": "denied", "reason": "unsafe" })),
            is_error: false,
        })
    );
}

// ---------------------------------------------------------------------------
// 3. Fail-Closed ToolCategory Normalization
// ---------------------------------------------------------------------------

#[test]
fn tool_classification_and_runtime_audit_fail_closed_on_unknown_tools() {
    let empty_input = Value::Null;

    // Known ReadOnlySafe tools
    for tool in [
        "Read",
        "read_file",
        "Grep",
        "Glob",
        "ls",
        "find",
        "list_dir",
    ] {
        assert_eq!(
            classify_tool_name(tool, &empty_input),
            ToolClassification::ReadOnlySafe,
            "tool '{tool}' should be ReadOnlySafe"
        );
    }

    // Known auditable categories
    assert_eq!(
        classify_tool_name("Bash", &empty_input),
        ToolClassification::Category(ToolCategory::ShellExec)
    );
    assert_eq!(
        classify_tool_name("Edit", &empty_input),
        ToolClassification::Category(ToolCategory::FileWrite)
    );
    assert_eq!(
        classify_tool_name("delete_file", &empty_input),
        ToolClassification::Category(ToolCategory::FileDelete)
    );
    assert_eq!(
        classify_tool_name("WebFetch", &empty_input),
        ToolClassification::Category(ToolCategory::Network)
    );
    assert_eq!(
        classify_tool_name("Task", &empty_input),
        ToolClassification::Category(ToolCategory::Subagent)
    );
    for mcp_name in [
        "mcp__jira__create_issue",
        "mcp_tool_call",
        "mcp_docs_search",
    ] {
        assert_eq!(
            classify_tool_name(mcp_name, &empty_input),
            ToolClassification::Category(ToolCategory::McpTool)
        );
    }

    // Unknown tool fails closed -> always requires audit even if reviewed_tools is empty
    let unknown = classify_tool_name("ExperimentalSuperTool", &empty_input);
    assert_eq!(unknown, ToolClassification::UnknownFailClosed);
    assert!(requires_runtime_audit(unknown, &BTreeSet::new()));

    // ReadOnlySafe never requires audit even if all categories are reviewed
    let all_reviewed = BTreeSet::from([
        ToolCategory::ShellExec,
        ToolCategory::FileWrite,
        ToolCategory::FileDelete,
        ToolCategory::Network,
        ToolCategory::Subagent,
        ToolCategory::McpTool,
    ]);
    assert!(!requires_runtime_audit(
        ToolClassification::ReadOnlySafe,
        &all_reviewed
    ));

    // Category respects reviewed_tools membership
    let shell_only = BTreeSet::from([ToolCategory::ShellExec]);
    assert!(requires_runtime_audit(
        ToolClassification::Category(ToolCategory::ShellExec),
        &shell_only
    ));
    assert!(!requires_runtime_audit(
        ToolClassification::Category(ToolCategory::FileWrite),
        &shell_only
    ));
}

#[test]
fn token_usage_extraction_works_across_claude_codex_and_pi() {
    use swarm_core::protocol::TokenUsage;

    // 1. Claude: deduplicates repeated assistant message IDs & prefers result.usage
    let claude = adapter_for(HarnessKind::Claude);
    let mut c_partial = OutputAccumulator::default();
    let step1 = json!({
        "type": "assistant",
        "message": {
            "id": "msg_1",
            "usage": {
                "input_tokens": 100,
                "cache_read_input_tokens": 400,
                "cache_creation_input_tokens": 50,
                "output_tokens": 20
            },
            "content": [{ "type": "text", "text": "step 1" }]
        }
    })
    .to_string();
    // Duplicate frame for same message ID (e.g., second content block)
    let step1_dup = json!({
        "type": "assistant",
        "message": {
            "id": "msg_1",
            "usage": {
                "input_tokens": 100,
                "cache_read_input_tokens": 400,
                "cache_creation_input_tokens": 50,
                "output_tokens": 35
            },
            "content": [{ "type": "text", "text": "step 1b" }]
        }
    })
    .to_string();
    for line in [&step1, &step1_dup] {
        for ev in claude.parse_stdout_line(line) {
            c_partial.push(&ev);
        }
    }
    // Partial/killed run retains deduplicated step usage
    assert_eq!(
        c_partial.usage(),
        Some(TokenUsage {
            input_tokens: 550,
            output_tokens: 35,
        })
    );
    // Final result overrides with authoritative cumulative total
    let result_line = json!({
        "type": "result",
        "result": "done",
        "is_error": false,
        "usage": {
            "input_tokens": 200,
            "cache_read_input_tokens": 800,
            "cache_creation_input_tokens": 100,
            "output_tokens": 90
        }
    })
    .to_string();
    for ev in claude.parse_stdout_line(&result_line) {
        c_partial.push(&ev);
    }
    assert_eq!(
        c_partial.usage(),
        Some(TokenUsage {
            input_tokens: 1100,
            output_tokens: 90,
        })
    );

    // 2. Codex: turn.completed usage (input_tokens already includes cached_input_tokens)
    let codex = adapter_for(HarnessKind::Codex);
    let mut x_acc = OutputAccumulator::default();
    let codex_done = json!({
        "type": "turn.completed",
        "usage": {
            "input_tokens": 1500,
            "cached_input_tokens": 1000,
            "output_tokens": 220
        }
    })
    .to_string();
    for ev in codex.parse_stdout_line(&codex_done) {
        x_acc.push(&ev);
    }
    assert_eq!(
        x_acc.usage(),
        Some(TokenUsage {
            input_tokens: 1500,
            output_tokens: 220,
        })
    );

    // 3. Pi: sums assistant message_end usage across tool-use turns
    let pi = adapter_for(HarnessKind::Pi);
    let mut p_acc = OutputAccumulator::default();
    let pi_turn1 = json!({
        "type": "message_end",
        "message": {
            "role": "assistant",
            "stopReason": "toolUse",
            "usage": { "input": 300, "cacheRead": 200, "cacheWrite": 50, "output": 40, "totalTokens": 590 },
            "content": [{ "type": "text", "text": "reading..." }]
        }
    })
    .to_string();
    let pi_turn2 = json!({
        "type": "message_end",
        "message": {
            "role": "assistant",
            "stopReason": "stop",
            "usage": { "input": 400, "cacheRead": 500, "cacheWrite": 0, "output": 60, "totalTokens": 960 },
            "content": [{ "type": "text", "text": "final answer" }]
        }
    })
    .to_string();
    for line in [&pi_turn1, &pi_turn2] {
        for ev in pi.parse_stdout_line(line) {
            p_acc.push(&ev);
        }
    }
    assert_eq!(
        p_acc.usage(),
        Some(TokenUsage {
            input_tokens: 1450,
            output_tokens: 100,
        })
    );
}

#[test]
fn codex_read_only_uses_danger_full_access_inside_bwrap() {
    let adapter = adapter_for(HarnessKind::Codex);
    let model = ModelId("local-model".into());
    let mut proxy = sample_proxy();
    proxy.audit_endpoint = Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 18445));
    proxy.audit_token = Some(SecretString::new("audit-tmp-tok"));

    let ro = adapter
        .prepare(&HarnessRunRequest {
            role: AgentRole::Planner,
            model: &model,
            fs_access: FsAccessMode::ReadOnly,
            max_context_size: 128_000,
            output_schema: None,
            planner_capabilities: None,
            additional_mounts: &[],
            mcps: &[],
            proxy: &proxy,
            system_prompt: None,
            prompt: "Inspect repo.",
            extra_path_dirs: &[],
            extra_lib_dirs: &[],
            sandbox_home: Path::new(SANDBOX_HOME_PATH),
            session_id: Some("sess-ro"),
            resume_session: false,
        })
        .unwrap();

    assert!(
        ro.args
            .windows(2)
            .any(|w| w == ["--sandbox", "danger-full-access"]),
        "expected --sandbox danger-full-access in args: {:?}",
        ro.args
    );
    let raw_toml = ro
        .staged_ro_files
        .get(Path::new("/home/swarm/.codex/config.toml"))
        .expect("Codex must stage .codex/config.toml");
    let cfg: toml::Value = toml::from_str(raw_toml).unwrap();
    assert_eq!(cfg["sandbox_mode"].as_str(), Some("danger-full-access"));
}

#[test]
fn harness_error_filters_ignore_benign_recover_transient_and_preserve_fatal() {
    use swarm_harnesses::{ErrorSeverity, classify_harness_error, filter_harness_stderr};

    // Claude: benign unrecognized_model & optional probes
    for benign in [
        "[unrecognized_model:corp-qwen]",
        r#"[claude-code:unrecognized_model] {"model":"my-proxy-model","query_source":"sdk"}"#,
        "HEAD /api/hello HTTP/1.1 404 Not Found",
        "404 Not Found: POST /v1/messages/count_tokens",
    ] {
        assert_eq!(
            classify_harness_error(HarnessKind::Claude, benign),
            ErrorSeverity::Benign,
            "expected Benign for: {benign}"
        );
    }

    // Claude: fatal errors stay fatal, even when mixed with benign tags/paths
    for fatal in [
        r#"[claude-code:unrecognized_model] {"model":"claude-opus-5-5"} API Error: 400 Claude Code 2.1.267 does not support this model"#,
        "[unrecognized_model:corp-qwen] 429 Too Many Requests",
        "429 Too Many Requests: POST /v1/messages/count_tokens",
        "404 Not Found: POST /v1/messages",
        "401 Unauthorized",
        "503 Service Unavailable",
        "[unrecognized_model:corp-qwen]\n429 Too Many Requests",
    ] {
        assert_eq!(
            classify_harness_error(HarnessKind::Claude, fatal),
            ErrorSeverity::Fatal,
            "expected Fatal for: {fatal}"
        );
    }

    // Claude stderr filter strips only benign lines
    let filtered = filter_harness_stderr(
        HarnessKind::Claude,
        "[unrecognized_model:corp-qwen]\nHEAD /api/hello 404 Not Found\nError: 429 Too Many Requests\n",
    );
    assert_eq!(filtered, "Error: 429 Too Many Requests");

    // Claude result event with benign is_error does not clobber earlier assistant output
    let claude = adapter_for(HarnessKind::Claude);
    let mut c_acc = OutputAccumulator::default();
    let ok_msg = json!({
        "type": "assistant",
        "message": { "content": [{ "type": "text", "text": "completed cleanly" }] }
    })
    .to_string();
    let benign_res = json!({
        "type": "result",
        "result": "[unrecognized_model:corp-qwen]",
        "is_error": true
    })
    .to_string();
    for line in [&ok_msg, &benign_res] {
        for ev in claude.parse_stdout_line(line) {
            c_acc.push(&ev);
        }
    }
    let c_out = c_acc.finish().unwrap();
    assert!(!c_out.is_error);
    assert_eq!(c_out.text, "completed cleanly");

    // Codex: transient Reconnecting... recovers when followed by valid output,
    // and still fails when the run ends with no output.
    let codex = adapter_for(HarnessKind::Codex);
    let mut x_recovered = OutputAccumulator::default();
    let reconnect = json!({
        "type": "error",
        "message": "Reconnecting... 1/5 (Selected model is at capacity. Please try a different model.)"
    })
    .to_string();
    let msg = json!({
        "type": "item.completed",
        "item": { "type": "agent_message", "text": "{\"verdict\":\"approved\"}" }
    })
    .to_string();
    for line in [&reconnect, &msg] {
        for ev in codex.parse_stdout_line(line) {
            x_recovered.push(&ev);
        }
    }
    let x_out = x_recovered.finish().unwrap();
    assert!(!x_out.is_error);
    assert_eq!(x_out.text, "{\"verdict\":\"approved\"}");

    let mut x_dead = OutputAccumulator::default();
    for ev in codex.parse_stdout_line(&reconnect) {
        x_dead.push(&ev);
    }
    let x_fail = x_dead.finish().unwrap();
    assert!(x_fail.is_error);
    assert!(x_fail.text.contains("Reconnecting... 1/5"));

    // Pi: summarization retry emits Transient diagnostic, 429 stays Fatal
    let pi = adapter_for(HarnessKind::Pi);
    let retry_line = json!({
        "type": "summarization_retry_scheduled",
        "attempt": 1,
        "maxAttempts": 3,
        "delayMs": 2000,
        "errorMessage": "terminated"
    })
    .to_string();
    assert!(matches!(
        pi.parse_stdout_line(&retry_line).as_slice(),
        [HarnessEvent::Diagnostic {
            severity: ErrorSeverity::Transient,
            ..
        }]
    ));
    assert_eq!(
        classify_harness_error(HarnessKind::Pi, "429 Too Many Requests"),
        ErrorSeverity::Fatal
    );
}
