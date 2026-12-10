use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{Value, json};

use swarm_core::config::primitives::{FsAccessMode, HarnessKind};

use crate::claude::{extend_path_env, summarize_tool_input};
use crate::errors::HarnessError;
use crate::mcp::render_mcp_servers_json;
use crate::normalize::classify_tool_name;
use crate::types::{
    HarnessAdapter, HarnessEvent, HarnessRunRequest, NormalizedToolCall, PreparedHarnessRun,
};

pub struct PiAdapter;

const PI_API_KEY_ENV: &str = "SWARM_PI_API_KEY";

impl HarnessAdapter for PiAdapter {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Pi
    }

    fn prepare(&self, req: &HarnessRunRequest<'_>) -> Result<PreparedHarnessRun, HarnessError> {
        let mut staged_home_files = BTreeMap::new();

        // 1. $PI_CODING_AGENT_DIR/models.json routing all traffic to the loopback proxy
        let models_json = serde_json::to_string_pretty(&json!({
            "providers": {
                "swarm": {
                    "baseUrl": req.proxy.base_url(),
                    "api": "openai-completions",
                    "apiKey": format!("${PI_API_KEY_ENV}"),
                    "models": [
                        { "id": req.model.0 }
                    ]
                }
            }
        }))
        .map_err(|e| HarnessError::ConfigSerialize {
            file: ".pi/agent/models.json",
            reason: e.to_string(),
        })?;
        staged_home_files.insert(PathBuf::from(".pi/agent/models.json"), models_json);

        // 2. $PI_CODING_AGENT_DIR/mcp.json for Pi's MCP adapter/extension
        if !req.mcp_servers.is_empty() {
            staged_home_files.insert(
                PathBuf::from(".pi/agent/mcp.json"),
                render_mcp_servers_json(req.mcp_servers, req.proxy)?,
            );
        }

        let mut args = vec![
            "--mode".into(),
            "json".into(),
            "--no-session".into(),
            "--provider".into(),
            "swarm".into(),
            "--model".into(),
            req.model.0.clone(),
        ];

        if req.fs_access == FsAccessMode::ReadOnly {
            args.push("--tools".into());
            args.push("read,grep,find,ls".into());
        }

        if let Some(sys) = req.system_prompt {
            args.push("--append-system-prompt".into());
            args.push(sys.to_string());
        }

        // Pi does not take --json-schema natively; append schema guidance when required
        // and validate the final JSON in `swarm-agent`.
        let final_prompt = match req.output_schema {
            Some(schema) => format!(
                "{prompt}\n\nRespond ONLY with valid JSON conforming to this schema:\n{schema}",
                prompt = req.prompt
            ),
            None => req.prompt.to_string(),
        };
        args.push("-p".into());
        args.push(final_prompt);

        let mut env = BTreeMap::new();
        env.insert(
            "PI_CODING_AGENT_DIR".into(),
            format!("{}/.pi/agent", req.sandbox_home.display()),
        );
        env.insert(
            PI_API_KEY_ENV.into(),
            req.proxy.bearer_token.expose().to_string(),
        );
        extend_path_env(&mut env, req.extra_path_dirs);

        Ok(PreparedHarnessRun {
            args,
            env,
            staged_home_files,
        })
    }

    fn parse_stdout_line(&self, line: &str) -> Vec<HarnessEvent> {
        let Ok(val) = serde_json::from_str::<Value>(line.trim()) else {
            return vec![];
        };

        match val.get("type").and_then(Value::as_str) {
            Some("tool_execution_start") => {
                let name = val
                    .get("toolName")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                let args = val.get("args").cloned().unwrap_or(Value::Null);
                let call_id = val
                    .get("toolCallId")
                    .and_then(Value::as_str)
                    .map(String::from);
                let classification = classify_tool_name(&name, &args);
                let summary = summarize_tool_input(&name, &args);
                vec![HarnessEvent::ToolCall(NormalizedToolCall {
                    call_id,
                    raw_tool_name: name,
                    classification,
                    summary,
                    raw_input: args,
                })]
            }
            Some("message_end") => {
                let msg = val.get("message").unwrap_or(&Value::Null);
                if msg.get("role").and_then(Value::as_str) == Some("assistant") {
                    let stop_reason = msg.get("stopReason").and_then(Value::as_str);
                    if stop_reason == Some("error") {
                        let err_text = extract_pi_assistant_text(msg)
                            .or_else(|| {
                                msg.get("errorMessage")
                                    .and_then(Value::as_str)
                                    .map(String::from)
                            })
                            .unwrap_or_else(|| "pi assistant error".into());
                        return vec![HarnessEvent::FinalOutput {
                            text: err_text,
                            structured: None,
                            is_error: true,
                        }];
                    }
                    if let Some(text) = extract_pi_assistant_text(msg) {
                        if stop_reason == Some("toolUse") {
                            return vec![HarnessEvent::AssistantText(text)];
                        }
                        return vec![HarnessEvent::FinalOutput {
                            structured: serde_json::from_str::<Value>(&text).ok(),
                            text,
                            is_error: false,
                        }];
                    }
                }
                vec![HarnessEvent::Ignored]
            }
            Some("agent_end") => vec![HarnessEvent::TurnComplete],
            _ => vec![HarnessEvent::Ignored],
        }
    }
}

fn extract_pi_assistant_text(msg: &Value) -> Option<String> {
    if let Some(s) = msg.get("content").and_then(Value::as_str) {
        return Some(s.to_string());
    }
    let blocks = msg.get("content").and_then(Value::as_array)?;
    let joined: String = blocks
        .iter()
        .filter_map(|b| {
            (b.get("type").and_then(Value::as_str) == Some("text"))
                .then(|| b.get("text").and_then(Value::as_str))
                .flatten()
        })
        .collect::<Vec<_>>()
        .join("\n");
    (!joined.is_empty()).then_some(joined)
}
