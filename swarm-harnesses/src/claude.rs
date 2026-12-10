use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::Value;

use swarm_core::config::primitives::{FsAccessMode, HarnessKind};

use crate::errors::HarnessError;
use crate::mcp::render_mcp_servers_json;
use crate::normalize::classify_tool_name;
use crate::types::{
    HarnessAdapter, HarnessEvent, HarnessRunRequest, NormalizedToolCall, PreparedHarnessRun,
};

pub struct ClaudeAdapter;

impl HarnessAdapter for ClaudeAdapter {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Claude
    }

    fn prepare(&self, req: &HarnessRunRequest<'_>) -> Result<PreparedHarnessRun, HarnessError> {
        let mut staged_home_files = BTreeMap::new();
        let mcp_rel = PathBuf::from(".swarm/mcp.json");
        let mcp_abs = format!("{}/.swarm/mcp.json", req.sandbox_home.display());
        staged_home_files.insert(
            mcp_rel,
            render_mcp_servers_json(req.mcp_servers, req.proxy)?,
        );

        let mut args = vec![
            "-p".into(),
            req.prompt.to_string(),
            "--output-format".into(),
            "stream-json".into(),
            "--verbose".into(),
            "--model".into(),
            req.model.0.clone(),
            "--strict-mcp-config".into(),
            "--mcp-config".into(),
            mcp_abs,
            "--no-session-persistence".into(),
        ];

        if let Some(sys) = req.system_prompt {
            args.push("--append-system-prompt".into());
            args.push(sys.to_string());
        }

        if let Some(schema) = req.output_schema {
            args.push("--json-schema".into());
            args.push(schema.to_string());
        }

        match req.fs_access {
            FsAccessMode::ReadOnly => {
                args.push("--permission-mode".into());
                args.push("dontAsk".into());
                let mut disallowed = vec![
                    "Bash",
                    "Edit",
                    "Write",
                    "NotebookEdit",
                    "WebFetch",
                    "WebSearch",
                ];
                let allow_subagents = req
                    .planner_capabilities
                    .is_some_and(|caps| caps.spawn_subagents);
                if !allow_subagents {
                    disallowed.push("Task");
                }
                args.push("--disallowedTools".into());
                args.push(disallowed.join(","));
            }
            FsAccessMode::ReadWrite => {
                // Hard isolation is enforced by bwrap + pasta -4 + host runtime Auditor.
                args.push("--permission-mode".into());
                args.push("bypassPermissions".into());
            }
        }

        for mount in req.additional_mounts {
            args.push("--add-dir".into());
            args.push(mount.path.to_string_lossy().into_owned());
        }

        let mut env = BTreeMap::new();
        env.insert("ANTHROPIC_BASE_URL".into(), req.proxy.base_url());
        env.insert(
            "ANTHROPIC_API_KEY".into(),
            req.proxy.bearer_token.expose().to_string(),
        );
        env.insert(
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".into(),
            "1".into(),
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
            Some("assistant") => {
                let mut events = Vec::new();
                if let Some(blocks) = val
                    .get("message")
                    .and_then(|m| m.get("content"))
                    .and_then(Value::as_array)
                {
                    for block in blocks {
                        match block.get("type").and_then(Value::as_str) {
                            Some("tool_use") => {
                                let name = block
                                    .get("name")
                                    .and_then(Value::as_str)
                                    .unwrap_or("unknown")
                                    .to_string();
                                let input = block.get("input").cloned().unwrap_or(Value::Null);
                                let call_id =
                                    block.get("id").and_then(Value::as_str).map(String::from);
                                let classification = classify_tool_name(&name, &input);
                                let summary = summarize_tool_input(&name, &input);
                                events.push(HarnessEvent::ToolCall(NormalizedToolCall {
                                    call_id,
                                    raw_tool_name: name,
                                    classification,
                                    summary,
                                    raw_input: input,
                                }));
                            }
                            Some("text") => {
                                if let Some(text) = block.get("text").and_then(Value::as_str) {
                                    events.push(HarnessEvent::AssistantText(text.to_string()));
                                }
                            }
                            _ => {}
                        }
                    }
                }

                if events.is_empty() {
                    vec![HarnessEvent::Ignored]
                } else {
                    events
                }
            }
            Some("result") => {
                let text = val
                    .get("result")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let structured = val
                    .get("structured_output")
                    .filter(|v| !v.is_null())
                    .cloned();
                let is_error = val
                    .get("is_error")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                vec![HarnessEvent::FinalOutput {
                    text,
                    structured,
                    is_error,
                }]
            }
            _ => vec![HarnessEvent::Ignored],
        }
    }
}

pub(crate) fn extend_path_env(env: &mut BTreeMap<String, String>, extra_dirs: &[PathBuf]) {
    if extra_dirs.is_empty() {
        return;
    }
    let mut parts: Vec<String> = extra_dirs
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    parts.push("/usr/local/bin:/usr/bin:/bin".into());
    env.insert("PATH".into(), parts.join(":"));
}

pub(crate) fn summarize_tool_input(name: &str, input: &Value) -> String {
    if let Some(cmd) = input.get("command").and_then(Value::as_str) {
        return format!("{name}: {cmd}");
    }
    if let Some(path) = input
        .get("file_path")
        .or_else(|| input.get("path"))
        .and_then(Value::as_str)
    {
        return format!("{name}: {path}");
    }
    if let Some(pattern) = input.get("pattern").and_then(Value::as_str) {
        return format!("{name}: {pattern}");
    }
    name.to_string()
}
