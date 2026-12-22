use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{Value, json};

use swarm_core::config::primitives::HarnessKind;
use swarm_core::protocol::TokenUsage;

use crate::errors::HarnessError;
use crate::mcp::render_codex_mcp_toml;
use crate::normalize::{classify_tool_name, summarize_tool_input};
use crate::types::{
    HarnessAdapter, HarnessEvent, HarnessRunRequest, NormalizedToolCall, PreparedHarnessRun,
    extend_ld_library_path_env, extend_path_env, render_prompt_schema_instructions,
};
use crate::{ErrorSeverity, classify_harness_error};

pub struct CodexAdapter;

const CODEX_API_KEY_ENV: &str = "SWARM_OPENAI_API_KEY";
const CODEX_AUDIT_URL_ENV: &str = "SWARM_AUDIT_URL";
const CODEX_AUDIT_TOKEN_ENV: &str = "SWARM_AUDIT_TOKEN";
const CODEX_AUDIT_SCRIPT_PATH: &str = "/run/swarm/codex-audit-hook.sh";

const CODEX_AUDIT_SCRIPT: &str = r#"#!/bin/sh
set -eu
fail_closed() {
  printf '{"continue":false,"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}\n' "$1"
  exit 0
}
if command -v curl >/dev/null 2>&1; then
  RESP=$(curl -sS -f --max-time 300 \
    -H "Authorization: Bearer ${SWARM_AUDIT_TOKEN}" \
    -H "Content-Type: application/json" \
    --data-binary @- \
    "${SWARM_AUDIT_URL}/hook/codex") || fail_closed "swarm audit hook curl failed (fail-closed)"
  [ -n "$RESP" ] || fail_closed "swarm audit hook returned empty response (fail-closed)"
  printf '%s\n' "$RESP"
elif command -v python3 >/dev/null 2>&1; then
  python3 -c '
import os, sys, urllib.request
req = urllib.request.Request(
    os.environ["SWARM_AUDIT_URL"] + "/hook/codex",
    data=sys.stdin.buffer.read(),
    headers={"Authorization": "Bearer " + os.environ["SWARM_AUDIT_TOKEN"], "Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=300) as r:
    body = r.read()
    if not body:
        sys.exit(1)
    sys.stdout.buffer.write(body)
' || fail_closed "swarm audit hook python3 failed (fail-closed)"
else
  fail_closed "neither curl nor python3 available in sandbox (fail-closed)"
fi
"#;

impl HarnessAdapter for CodexAdapter {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Codex
    }

    fn prepare(&self, req: &HarnessRunRequest<'_>) -> Result<PreparedHarnessRun, HarnessError> {
        let staged_home_files = BTreeMap::new();
        let mut staged_ro_files = BTreeMap::new();

        // Build $CODEX_HOME/config.toml (custom provider -> loopback proxy + MCP tables)
        let mut root = toml::map::Map::new();
        root.insert("model".into(), toml::Value::String(req.model.0.clone()));
        root.insert("model_provider".into(), toml::Value::String("swarm".into()));
        root.insert(
            "model_context_window".into(),
            toml::Value::Integer(req.max_context_size.try_into().expect("u64 -> i64 failure")),
        );
        root.insert(
            "approval_policy".into(),
            toml::Value::String("never".into()),
        );

        // Always use `danger-full-access` inside `swarm-sandbox`: newer Codex CLI
        // uses nested `bwrap` for `-s read-only`, which fails inside our outer
        // `bwrap` on restricted work kernels. Kernel-level ReadOnly/offline
        // isolation is enforced by `bwrap --ro-bind` + `pasta -4`, with the
        // 3-tier PreToolUse hook providing fast read-only shell hygiene.
        let sandbox_mode = "danger-full-access";
        root.insert(
            "sandbox_mode".into(),
            toml::Value::String(sandbox_mode.into()),
        );
        root.insert(
            "sandbox_mode".into(),
            toml::Value::String(sandbox_mode.into()),
        );

        let mut features = toml::map::Map::new();
        features.insert(
            "codex_hooks".into(),
            toml::Value::Boolean(req.proxy.audit_endpoint.is_some()),
        );
        root.insert("features".into(), toml::Value::Table(features));

        let hooks_json = match req.proxy.audit_url() {
            Some(_) => {
                staged_ro_files.insert(
                    PathBuf::from(CODEX_AUDIT_SCRIPT_PATH),
                    CODEX_AUDIT_SCRIPT.to_string(),
                );
                json!({
                    "hooks": {
                        "PreToolUse": [
                            {
                                "matcher": "*",
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": format!("/bin/sh {CODEX_AUDIT_SCRIPT_PATH}"),
                                        "timeout": 300
                                    }
                                ]
                            }
                        ]
                    }
                })
            }
            None => json!({ "hooks": {} }),
        };
        let hooks_str = serde_json::to_string_pretty(&hooks_json).map_err(|e| {
            HarnessError::ConfigSerialize {
                file: "/etc/codex/hooks.json",
                reason: e.to_string(),
            }
        })?;
        staged_ro_files.insert(PathBuf::from("/etc/codex/hooks.json"), hooks_str);

        let mut provider = toml::map::Map::new();
        provider.insert("name".into(), toml::Value::String("Swarm Proxy".into()));
        provider.insert("base_url".into(), toml::Value::String(req.proxy.base_url()));
        provider.insert(
            "env_key".into(),
            toml::Value::String(CODEX_API_KEY_ENV.into()),
        );
        provider.insert("wire_api".into(), toml::Value::String("responses".into()));
        provider.insert("supports_websockets".into(), toml::Value::Boolean(false));

        let mut providers = toml::map::Map::new();
        providers.insert("swarm".into(), toml::Value::Table(provider));
        root.insert("model_providers".into(), toml::Value::Table(providers));

        let (mcp_table, mcp_env) = render_codex_mcp_toml(req.mcps, req.proxy)?;
        if !mcp_table.is_empty() {
            root.insert("mcp_servers".into(), toml::Value::Table(mcp_table));
        }

        if req.fs_access == swarm_core::config::primitives::FsAccessMode::ReadOnly
            && req.proxy.audit_endpoint.is_none()
        {
            return Err(HarnessError::ReadOnlyRequiresAuditHook(HarnessKind::Codex));
        }

        let config_toml = toml::to_string_pretty(&toml::Value::Table(root)).map_err(|e| {
            HarnessError::ConfigSerialize {
                file: ".codex/config.toml",
                reason: e.to_string(),
            }
        })?;
        staged_ro_files.insert(req.sandbox_home.join(".codex/config.toml"), config_toml);

        let mut args = if req.resume_session {
            vec![
                "exec".into(),
                "resume".into(),
                "--last".into(),
                "--json".into(),
                "--model".into(),
                req.model.0.clone(),
                "--skip-git-repo-check".into(),
            ]
        } else {
            let mut v = vec!["exec".into(), "--json".into()];
            if req.session_id.is_none() {
                v.push("--ephemeral".into());
            }
            v.extend([
                "--model".into(),
                req.model.0.clone(),
                "--skip-git-repo-check".into(),
                "--sandbox".into(),
                sandbox_mode.into(),
            ]);
            for mount in req.additional_mounts {
                v.push("--add-dir".into());
                v.push(mount.path.to_string_lossy().into_owned());
            }
            v
        };

        let base_prompt = match req.system_prompt {
            Some(sys) => format!("{sys}\n\n{prompt}", prompt = req.prompt),
            None => req.prompt.to_string(),
        };
        // Render the output schema as a concrete example (not raw JSON Schema) so local
        // models don't echo keywords like `additionalProperties`. Some backends also reject
        // wire-level `--output-schema` combined with Codex's built-in `tools`.
        let combined_prompt = match req.output_schema {
            Some(schema) => format!(
                "{base_prompt}\n\n{}",
                render_prompt_schema_instructions(schema)
            ),
            None => base_prompt,
        };
        args.push("-".into());

        let mut env = BTreeMap::new();
        env.insert(
            "CODEX_HOME".into(),
            format!("{}/.codex", req.sandbox_home.display()),
        );
        env.insert(
            CODEX_API_KEY_ENV.into(),
            req.proxy.llm_token.expose().to_string(),
        );
        env.extend(mcp_env);
        if let (Some(audit_url), Some(audit_tok)) = (req.proxy.audit_url(), req.proxy.audit_token())
        {
            env.insert(CODEX_AUDIT_URL_ENV.into(), audit_url);
            env.insert(CODEX_AUDIT_TOKEN_ENV.into(), audit_tok.expose().to_string());
        }
        extend_path_env(&mut env, req.extra_path_dirs);
        extend_ld_library_path_env(&mut env, req.extra_lib_dirs);

        Ok(PreparedHarnessRun {
            args,
            env,
            staged_home_files,
            staged_ro_files,
            stdin_payload: Some(combined_prompt),
        })
    }

    fn parse_stdout_line(&self, line: &str) -> Vec<HarnessEvent> {
        let Ok(val) = serde_json::from_str::<Value>(line.trim()) else {
            return vec![];
        };

        match val.get("type").and_then(Value::as_str) {
            Some("item.started") => {
                let Some(item) = val.get("item") else {
                    return vec![HarnessEvent::Ignored];
                };
                let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
                if matches!(
                    item_type,
                    "command_execution" | "file_change" | "mcp_tool_call" | "web_search"
                ) {
                    let call_id = item.get("id").and_then(Value::as_str).map(String::from);
                    let raw_name = if item_type == "mcp_tool_call" {
                        let server = item.get("server").and_then(Value::as_str).unwrap_or("mcp");
                        let tool = item.get("tool").and_then(Value::as_str).unwrap_or("call");
                        format!("mcp__{server}__{tool}")
                    } else {
                        item_type.to_string()
                    };
                    let classification = classify_tool_name(&raw_name, item);
                    let summary = summarize_tool_input(&raw_name, item);
                    vec![HarnessEvent::ToolCall(NormalizedToolCall {
                        call_id,
                        raw_tool_name: raw_name,
                        classification,
                        summary,
                        raw_input: item.clone(),
                    })]
                } else {
                    vec![HarnessEvent::Ignored]
                }
            }
            Some("item.completed") => {
                let Some(item) = val.get("item") else {
                    return vec![HarnessEvent::Ignored];
                };
                if item.get("type").and_then(Value::as_str) == Some("agent_message")
                    && let Some(text) = item.get("text").and_then(Value::as_str)
                {
                    return vec![HarnessEvent::AssistantText(text.to_string())];
                }
                vec![HarnessEvent::Ignored]
            }
            Some("turn.completed") => {
                let mut events = Vec::new();
                if let Some(u) = val.get("usage") {
                    let input_tokens = u
                        .get("input_tokens")
                        .or_else(|| u.get("prompt_tokens"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let output_tokens = u
                        .get("output_tokens")
                        .or_else(|| u.get("completion_tokens"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let usage = TokenUsage {
                        input_tokens,
                        output_tokens,
                    };
                    if !usage.is_zero() {
                        events.push(HarnessEvent::StepUsage {
                            step_id: None,
                            usage,
                        });
                    }
                }
                events.push(HarnessEvent::TurnComplete);
                events
            }
            Some("error") => {
                let msg = extract_codex_error_message(&val);
                let severity = classify_harness_error(HarnessKind::Codex, &msg);
                match severity {
                    ErrorSeverity::Fatal => vec![HarnessEvent::FinalOutput {
                        text: msg,
                        structured: None,
                        is_error: true,
                    }],
                    _ => vec![HarnessEvent::Diagnostic {
                        severity,
                        message: msg,
                    }],
                }
            }
            Some("turn.failed") | Some("response.failed") => {
                vec![HarnessEvent::FinalOutput {
                    text: extract_codex_error_message(&val),
                    structured: None,
                    is_error: true,
                }]
            }
            _ => vec![HarnessEvent::Ignored],
        }
    }
}

fn extract_codex_error_message(val: &Value) -> String {
    val.get("message")
        .and_then(Value::as_str)
        .or_else(|| val.get("error").and_then(Value::as_str))
        .or_else(|| {
            val.get("error")
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            val.get("response")
                .and_then(|r| r.get("error"))
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
        })
        .map(String::from)
        .unwrap_or_else(|| val.to_string())
}
