use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::Value;

use swarm_core::config::primitives::{FsAccessMode, HarnessKind};

use crate::claude::{extend_path_env, summarize_tool_input};
use crate::errors::HarnessError;
use crate::mcp::render_codex_mcp_toml;
use crate::normalize::classify_tool_name;
use crate::types::{
    HarnessAdapter, HarnessEvent, HarnessRunRequest, NormalizedToolCall, PreparedHarnessRun,
};

pub struct CodexAdapter;

const CODEX_API_KEY_ENV: &str = "SWARM_OPENAI_API_KEY";
const CODEX_MCP_TOKEN_ENV: &str = "SWARM_MCP_TOKEN";

impl HarnessAdapter for CodexAdapter {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Codex
    }

    fn prepare(&self, req: &HarnessRunRequest<'_>) -> Result<PreparedHarnessRun, HarnessError> {
        let mut staged_home_files = BTreeMap::new();

        // Build $CODEX_HOME/config.toml (custom provider -> loopback proxy + MCP tables)
        let mut root = toml::map::Map::new();
        root.insert("model".into(), toml::Value::String(req.model.0.clone()));
        root.insert("model_provider".into(), toml::Value::String("swarm".into()));
        root.insert(
            "approval_policy".into(),
            toml::Value::String("never".into()),
        );

        let mut provider = toml::map::Map::new();
        provider.insert("name".into(), toml::Value::String("Swarm Proxy".into()));
        provider.insert("base_url".into(), toml::Value::String(req.proxy.base_url()));
        provider.insert(
            "env_key".into(),
            toml::Value::String(CODEX_API_KEY_ENV.into()),
        );
        provider.insert("wire_api".into(), toml::Value::String("responses".into()));

        let mut providers = toml::map::Map::new();
        providers.insert("swarm".into(), toml::Value::Table(provider));
        root.insert("model_providers".into(), toml::Value::Table(providers));

        let mcp_table = render_codex_mcp_toml(req.mcp_servers, req.proxy, CODEX_MCP_TOKEN_ENV)?;
        if !mcp_table.is_empty() {
            root.insert("mcp_servers".into(), toml::Value::Table(mcp_table));
        }

        let config_toml = toml::to_string_pretty(&toml::Value::Table(root)).map_err(|e| {
            HarnessError::ConfigSerialize {
                file: ".codex/config.toml",
                reason: e.to_string(),
            }
        })?;
        staged_home_files.insert(PathBuf::from(".codex/config.toml"), config_toml);

        let mut args = vec![
            "exec".into(),
            "--json".into(),
            "--model".into(),
            req.model.0.clone(),
            "--skip-git-repo-check".into(),
            "--sandbox".into(),
            match req.fs_access {
                FsAccessMode::ReadOnly => "read-only".into(),
                FsAccessMode::ReadWrite => "workspace-write".into(),
            },
        ];

        for mount in req.additional_mounts {
            args.push("--add-dir".into());
            args.push(mount.path.to_string_lossy().into_owned());
        }

        if let Some(schema) = req.output_schema {
            let schema_rel = PathBuf::from(".swarm/output-schema.json");
            let schema_abs = format!("{}/.swarm/output-schema.json", req.sandbox_home.display());
            let schema_str = serde_json::to_string_pretty(schema).map_err(|e| {
                HarnessError::ConfigSerialize {
                    file: ".swarm/output-schema.json",
                    reason: e.to_string(),
                }
            })?;
            staged_home_files.insert(schema_rel, schema_str);
            args.push("--output-schema".into());
            args.push(schema_abs);
        }

        let combined_prompt = match req.system_prompt {
            Some(sys) => format!("{sys}\n\n{prompt}", prompt = req.prompt),
            None => req.prompt.to_string(),
        };
        args.push("--".into());
        args.push(combined_prompt);

        let mut env = BTreeMap::new();
        env.insert(
            "CODEX_HOME".into(),
            format!("{}/.codex", req.sandbox_home.display()),
        );
        env.insert(
            CODEX_API_KEY_ENV.into(),
            req.proxy.bearer_token.expose().to_string(),
        );
        env.insert(
            CODEX_MCP_TOKEN_ENV.into(),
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
            Some("turn.completed") => vec![HarnessEvent::TurnComplete],
            Some("turn.failed") | Some("error") => {
                let msg = val
                    .get("message")
                    .or_else(|| val.get("error").and_then(|e| e.get("message")))
                    .and_then(Value::as_str)
                    .unwrap_or("codex turn failed")
                    .to_string();
                vec![HarnessEvent::FinalOutput {
                    text: msg,
                    structured: None,
                    is_error: true,
                }]
            }
            _ => vec![HarnessEvent::Ignored],
        }
    }
}
