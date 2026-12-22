use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{Value, json};

use swarm_core::config::primitives::{AgentRole, FsAccessMode, HarnessKind};
use swarm_core::protocol::TokenUsage;

use crate::errors::HarnessError;
use crate::mcp::render_mcp_servers_json;
use crate::normalize::{classify_tool_name, summarize_tool_input};
use crate::types::{
    HarnessAdapter, HarnessEvent, HarnessRunRequest, NormalizedToolCall, PreparedHarnessRun,
    extend_ld_library_path_env, extend_path_env, render_prompt_schema_instructions,
};
use crate::{ErrorSeverity, classify_harness_error};

pub struct PiAdapter;

const PI_API_KEY_ENV: &str = "SWARM_PI_API_KEY";
const PI_AUDIT_URL_ENV: &str = "SWARM_AUDIT_URL";
const PI_AUDIT_TOKEN_ENV: &str = "SWARM_AUDIT_TOKEN";
const PI_AUDIT_EXT_PATH: &str = "/run/swarm/pi-audit-hook.ts";

const PI_AUDIT_EXTENSION: &str = r#"export default function (pi: any) {
  const auditUrl = process.env.SWARM_AUDIT_URL;
  const token = process.env.SWARM_AUDIT_TOKEN;
  if (!auditUrl || !token) {
    pi.on("tool_call", async () => ({
      block: true,
      reason: "Swarm audit hook environment variables missing (fail-closed)",
    }));
    return;
  }
  pi.on("tool_call", async (event: any) => {
    try {
      const resp = await fetch(`${auditUrl}/hook/pi`, {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          tool_name: event?.toolName ?? event?.name ?? "unknown",
          tool_input: event?.input ?? event?.args ?? {},
          tool_use_id: event?.toolCallId ?? event?.id ?? null,
        }),
      });
      if (!resp.ok) {
        return { block: true, reason: `Swarm audit proxy HTTP ${resp.status} (fail-closed)` };
      }
      const data = await resp.json();
      if (data?.allow === true) {
        return undefined;
      }
      return { block: true, reason: data?.reason ?? "Blocked by Swarm Auditor" };
    } catch (err: any) {
      return { block: true, reason: `Swarm audit hook error (fail-closed): ${err?.message ?? err}` };
    }
  });
}
"#;

impl HarnessAdapter for PiAdapter {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Pi
    }

    fn prepare(&self, req: &HarnessRunRequest<'_>) -> Result<PreparedHarnessRun, HarnessError> {
        let staged_home_files = BTreeMap::new();
        let mut staged_ro_files = BTreeMap::new();

        // 1. $PI_CODING_AGENT_DIR/models.json routing all traffic to the loopback proxy
        let models_json = serde_json::to_string_pretty(&json!({
            "providers": {
                "swarm": {
                    "baseUrl": req.proxy.base_url(),
                    "api": "openai-completions",
                    "apiKey": format!("${PI_API_KEY_ENV}"),
                    "models": [
                        {
                            "id": req.model.0,
                            "contextWindow": req.max_context_size,
                        }
                    ]
                }
            }
        }))
        .map_err(|e| HarnessError::ConfigSerialize {
            file: ".pi/agent/models.json",
            reason: e.to_string(),
        })?;
        staged_ro_files.insert(req.sandbox_home.join(".pi/agent/models.json"), models_json);

        let mut args = vec![
            "--mode".into(),
            "json".into(),
            "--no-extensions".into(),
            "--provider".into(),
            "swarm".into(),
            "--model".into(),
            req.model.0.clone(),
        ];
        match req.session_id {
            Some(sid) => {
                args.push("--session".into());
                args.push(format!(
                    "{}/.pi/sessions/{sid}.jsonl",
                    req.sandbox_home.display()
                ));
            }
            None => args.push("--no-session".into()),
        }

        // 2. $PI_CODING_AGENT_DIR/mcp.json for Pi's MCP extension
        if !req.mcps.is_empty() {
            staged_ro_files.insert(
                req.sandbox_home.join(".pi/agent/mcp.json"),
                render_mcp_servers_json(req.mcps, req.proxy)?,
            );
            args.push("-e".into());
            args.push("builtin:mcp".into());
        }

        // 3. Synchronous pre-tool-use audit extension (mounted RO)
        if req.proxy.audit_endpoint.is_some() {
            staged_ro_files.insert(
                PathBuf::from(PI_AUDIT_EXT_PATH),
                PI_AUDIT_EXTENSION.to_string(),
            );
            args.push("-e".into());
            args.push(PI_AUDIT_EXT_PATH.into());
        }

        if req.role == AgentRole::Auditor {
            args.push("--no-tools".into());
            args.push("--no-context-files".into());
        } else if req.fs_access == FsAccessMode::ReadOnly {
            args.push("--tools".into());
            args.push("read,grep,find,ls".into());
        }

        let mounts_note = (!req.additional_mounts.is_empty()).then(|| {
            let paths = req
                .additional_mounts
                .iter()
                .map(|p| format!("- {:?}: {}", p.access, p.path.display()))
                .collect::<Vec<_>>()
                .join("\n");
            format!("The following additional directories are available:\n{paths}")
        });
        let combined_sys = match (req.system_prompt, mounts_note) {
            (Some(sys), Some(note)) => Some(format!("{sys}\n\n{note}")),
            (Some(sys), None) => Some(sys.to_string()),
            (None, Some(note)) => Some(note),
            (None, None) => None,
        };
        if let Some(sys) = combined_sys {
            args.push("--append-system-prompt".into());
            args.push(sys);
        }

        let final_prompt = match req.output_schema {
            Some(schema) => format!(
                "{prompt}\n\n{}",
                render_prompt_schema_instructions(schema),
                prompt = req.prompt
            ),
            None => req.prompt.to_string(),
        };
        args.push("-p".into());

        let mut env = BTreeMap::new();
        env.insert(
            "PI_CODING_AGENT_DIR".into(),
            format!("{}/.pi/agent", req.sandbox_home.display()),
        );
        env.insert(
            PI_API_KEY_ENV.into(),
            req.proxy.llm_token.expose().to_string(),
        );
        if let (Some(audit_url), Some(audit_tok)) = (req.proxy.audit_url(), req.proxy.audit_token())
        {
            env.insert(PI_AUDIT_URL_ENV.into(), audit_url);
            env.insert(PI_AUDIT_TOKEN_ENV.into(), audit_tok.expose().to_string());
        }
        extend_path_env(&mut env, req.extra_path_dirs);
        extend_ld_library_path_env(&mut env, req.extra_lib_dirs);

        Ok(PreparedHarnessRun {
            args,
            env,
            staged_home_files,
            staged_ro_files,
            stdin_payload: Some(final_prompt),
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
                    let mut events = Vec::new();
                    if let Some(usage) = extract_pi_usage(msg) {
                        events.push(HarnessEvent::StepUsage {
                            step_id: None,
                            usage,
                        });
                    }

                    let stop_reason = msg.get("stopReason").and_then(Value::as_str);
                    if matches!(stop_reason, Some("error" | "aborted")) {
                        let err_text = extract_pi_assistant_text(msg)
                            .or_else(|| {
                                msg.get("errorMessage")
                                    .and_then(Value::as_str)
                                    .map(String::from)
                            })
                            .unwrap_or_else(|| {
                                format!("pi assistant stopped ({})", stop_reason.unwrap_or("error"))
                            });
                        let severity = classify_harness_error(HarnessKind::Pi, &err_text);
                        match severity {
                            ErrorSeverity::Fatal => events.push(HarnessEvent::FinalOutput {
                                text: err_text,
                                structured: None,
                                is_error: true,
                            }),
                            _ => events.push(HarnessEvent::Diagnostic {
                                severity,
                                message: err_text,
                            }),
                        }
                        return events;
                    }
                    if let Some(text) = extract_pi_assistant_text(msg) {
                        if stop_reason == Some("toolUse") {
                            events.push(HarnessEvent::AssistantText(text));
                        } else {
                            events.push(HarnessEvent::FinalOutput {
                                structured: serde_json::from_str::<Value>(&text)
                                    .ok()
                                    .filter(Value::is_object),
                                text,
                                is_error: false,
                            });
                        }
                    }
                    if !events.is_empty() {
                        return events;
                    }
                }
                vec![HarnessEvent::Ignored]
            }
            Some("summarization_retry_scheduled") => {
                let attempt = val.get("attempt").and_then(Value::as_u64).unwrap_or(0);
                let max_attempts = val.get("maxAttempts").and_then(Value::as_u64).unwrap_or(0);
                let err_msg = val
                    .get("errorMessage")
                    .and_then(Value::as_str)
                    .unwrap_or("retrying summarization");
                vec![HarnessEvent::Diagnostic {
                    severity: ErrorSeverity::Transient,
                    message: format!("pi summarization retry {attempt}/{max_attempts}: {err_msg}"),
                }]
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

fn extract_pi_usage(msg: &Value) -> Option<TokenUsage> {
    let u = msg.get("usage")?;
    let base_in = u
        .get("input")
        .or_else(|| u.get("input_tokens"))
        .or_else(|| u.get("prompt_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cache_read = u
        .get("cacheRead")
        .or_else(|| u.get("cache_read_input_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cache_write = u
        .get("cacheWrite")
        .or_else(|| u.get("cache_creation_input_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let output_tokens = u
        .get("output")
        .or_else(|| u.get("output_tokens"))
        .or_else(|| u.get("completion_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let total_hint = u
        .get("totalTokens")
        .or_else(|| u.get("total_tokens"))
        .and_then(Value::as_u64);
    let input_tokens = if total_hint == Some(base_in.saturating_add(output_tokens)) {
        base_in
    } else {
        base_in
            .saturating_add(cache_read)
            .saturating_add(cache_write)
    };

    let usage = TokenUsage {
        input_tokens,
        output_tokens,
    };
    (!usage.is_zero()).then_some(usage)
}
