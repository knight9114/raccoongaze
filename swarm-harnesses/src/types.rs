use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use serde_json::Value;

use swarm_core::{
    config::{
        effective::{PlannerCapabilities, ResolvedMcpServer},
        primitives::{AgentRole, ExtraMount, FsAccessMode, HarnessKind, ModelId, ToolCategory},
    },
    protocol::TokenUsage,
};
use swarm_sandbox::SandboxProxyBinding;

use crate::{ErrorSeverity, errors::HarnessError};

/// Everything a `HarnessAdapter` needs to synthesize a sandboxed run.
pub struct HarnessRunRequest<'a> {
    pub role: AgentRole,
    pub model: &'a ModelId,
    pub fs_access: FsAccessMode,
    pub max_context_size: u64,
    /// Optional structured JSON Schema enforced on final output (PlannerOutput / AuditDecision).
    pub output_schema: Option<&'a Value>,
    /// Populated only for `AgentRole::Planner` (prompt/tool capability framing).
    pub planner_capabilities: Option<&'a PlannerCapabilities>,
    pub additional_mounts: &'a [ExtraMount],
    pub mcps: &'a [ResolvedMcpServer],
    pub proxy: &'a SandboxProxyBinding,
    pub system_prompt: Option<&'a str>,
    pub prompt: &'a str,
    /// Optional extra PATH directories (e.g., harness `runtime_ro_dirs` containing `node`).
    pub extra_path_dirs: &'a [PathBuf],
    pub extra_lib_dirs: &'a [PathBuf],
    pub sandbox_home: &'a Path,
    pub session_id: Option<&'a str>,
    pub resume_session: bool,
}

/// Pure output consumed directly by `swarm-sandbox::spawn_sandbox`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedHarnessRun {
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    /// Files written into `scratch.home_dir` before spawning `bwrap` (visible under `/home/swarm/...`).
    pub staged_home_files: BTreeMap<PathBuf, String>,
    pub staged_ro_files: BTreeMap<PathBuf, String>,
    pub stdin_payload: Option<String>,
}

/// Normalized event stream emitted line-by-line from harness stdout.
#[derive(Debug, Clone, PartialEq)]
pub enum HarnessEvent {
    ToolCall(NormalizedToolCall),
    AssistantText(String),
    FinalOutput {
        text: String,
        structured: Option<Value>,
        is_error: bool,
    },
    /// Per-turn or per-message usage reported mid-run (deduplicated by `step_id` when present).
    StepUsage {
        step_id: Option<String>,
        usage: TokenUsage,
    },
    TotalUsage(TokenUsage),
    /// Benign warning or transient retry notice that must not fail a run on its own.
    Diagnostic {
        severity: ErrorSeverity,
        message: String,
    },
    /// Signals end-of-turn when a harness separates text chunks from completion (Codex / Pi).
    TurnComplete,
    Ignored,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FinalHarnessResult {
    pub text: String,
    pub structured: Option<Value>,
    pub is_error: bool,
}

/// Collects streaming `HarnessEvent`s into a single terminal outcome and token usage total
/// across Claude, Codex, and Pi.
#[derive(Debug, Default, Clone)]
pub struct OutputAccumulator {
    latest_assistant_text: Option<String>,
    final_output: Option<FinalHarnessResult>,
    latest_transient_error: Option<String>,
    step_usages: BTreeMap<String, TokenUsage>,
    anon_step_seq: u64,
    total_usage: Option<TokenUsage>,
}

impl OutputAccumulator {
    pub fn push(&mut self, event: &HarnessEvent) {
        match event {
            HarnessEvent::AssistantText(text) => {
                self.latest_assistant_text = Some(text.clone());
            }
            HarnessEvent::FinalOutput {
                text,
                structured,
                is_error,
            } => {
                self.final_output = Some(FinalHarnessResult {
                    text: text.clone(),
                    structured: structured.clone(),
                    is_error: *is_error,
                });
            }
            HarnessEvent::Diagnostic {
                severity: ErrorSeverity::Transient,
                message,
            } => {
                self.latest_transient_error = Some(message.clone());
            }
            HarnessEvent::Diagnostic { .. } => {}
            HarnessEvent::StepUsage { step_id, usage } => {
                if usage.is_zero() {
                    return;
                }
                match step_id {
                    Some(id) => {
                        let entry = self.step_usages.entry(id.clone()).or_default();
                        entry.input_tokens = entry.input_tokens.max(usage.input_tokens);
                        entry.output_tokens = entry.output_tokens.max(usage.output_tokens);
                    }
                    None => {
                        let key = format!("__anon_{}", self.anon_step_seq);
                        self.anon_step_seq += 1;
                        self.step_usages.insert(key, *usage);
                    }
                }
            }
            HarnessEvent::TotalUsage(usage) => {
                if !usage.is_zero() {
                    self.total_usage = Some(*usage);
                }
            }
            HarnessEvent::ToolCall(_) | HarnessEvent::TurnComplete | HarnessEvent::Ignored => {}
        }
    }

    /// Returns accumulated token usage observed so far (prefers authoritative `TotalUsage`,
    /// otherwise sums `StepUsage` entries—which preserves counts on killed/timed-out runs).
    pub fn usage(&self) -> Option<TokenUsage> {
        if let Some(total) = self.total_usage {
            return (!total.is_zero()).then_some(total);
        }
        let mut sum = TokenUsage::default();
        for u in self.step_usages.values() {
            sum.saturating_add_assign(*u);
        }
        (!sum.is_zero()).then_some(sum)
    }

    /// Call after stdout reaches EOF (or on `TurnComplete`).
    /// Prefers an explicit `FinalOutput` (Claude `result`, Pi stop, Codex fatal error);
    /// otherwise promotes the final `AssistantText` (Codex `agent_message`). Only surfaces
    /// `latest_transient_error` if the run ended with zero usable output.
    pub fn finish(self) -> Option<FinalHarnessResult> {
        if let Some(final_out) = self.final_output {
            return Some(final_out);
        }
        if let Some(text) = self.latest_assistant_text {
            let structured = parse_json_object_tolerant(&text);
            return Some(FinalHarnessResult {
                text,
                structured,
                is_error: false,
            });
        }
        self.latest_transient_error.map(|text| FinalHarnessResult {
            text,
            structured: None,
            is_error: true,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct NormalizedToolCall {
    pub call_id: Option<String>,
    pub raw_tool_name: String,
    pub classification: ToolClassification,
    /// Compact human/auditor-readable summary (e.g., command string or target path).
    pub summary: String,
    pub raw_input: Value,
}

/// Separates explicitly safe read-only tools from auditable categories and unknown tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolClassification {
    /// Explicitly recognized read-only inspection tool (`Read`, `Grep`, `Glob`, `LS`).
    ReadOnlySafe,
    /// Mapped to an `AdminPolicy` `ToolCategory` checked against `AuditPolicy.reviewed_tools`.
    Category(ToolCategory),
    /// Unrecognized tool name: `swarm-agent` treats this as auditable when `on_worker_tool`
    /// is enabled so harness upgrades never fail open.
    UnknownFailClosed,
}

pub trait HarnessAdapter: Send + Sync {
    fn kind(&self) -> HarnessKind;

    fn prepare(&self, req: &HarnessRunRequest<'_>) -> Result<PreparedHarnessRun, HarnessError>;

    /// Parses one JSONL line from harness stdout into zero or more normalized events
    /// (a single Claude `assistant` message can contain multiple `tool_use` blocks).
    fn parse_stdout_line(&self, line: &str) -> Vec<HarnessEvent>;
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

pub(crate) fn extend_ld_library_path_env(
    env: &mut BTreeMap<String, String>,
    extra_dirs: &[PathBuf],
) {
    if extra_dirs.is_empty() {
        return;
    }
    let parts: Vec<String> = extra_dirs
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if !parts.is_empty() {
        env.insert("LD_LIBRARY_PATH".into(), parts.join(":"));
    }
}

/// Renders a flat JSON Schema as a concrete JSON example plus plain field notes
/// for prompt-based structured output (`Codex` and `Pi`). Avoiding raw schema
/// keywords (`type`, `properties`, `required`, `additionalProperties`) in the prompt
/// keeps local models from echoing schema metadata back in their JSON response.
pub fn render_prompt_schema_instructions(schema: &Value) -> String {
    let mut notes = Vec::new();
    let example = schema_to_example_value(schema, "", &mut notes);
    let example_str = serde_json::to_string_pretty(&example).unwrap_or_else(|_| "{}".into());

    let mut out = format!(
        "Respond ONLY with a single valid JSON object (no prose, no markdown fences) \
         using this exact shape:\n{example_str}"
    );
    if !notes.is_empty() {
        out.push_str("\n\nField notes:");
        for note in notes {
            out.push_str("\n- ");
            out.push_str(&note);
        }
    }
    out
}

fn schema_to_example_value(schema: &Value, path: &str, notes: &mut Vec<String>) -> Value {
    let Some(obj) = schema.as_object() else {
        return Value::Null;
    };

    let desc = obj
        .get("description")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let enum_vals = obj
        .get("enum")
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty());

    if !path.is_empty() {
        let enum_note = enum_vals.and_then(|vals| {
            (vals.len() > 1).then(|| {
                let opts: Vec<String> = vals.iter().map(Value::to_string).collect();
                format!("one of {}", opts.join(", "))
            })
        });
        match (enum_note, desc) {
            (Some(e), Some(d)) => notes.push(format!("`{path}`: {e}. {d}")),
            (Some(e), None) => notes.push(format!("`{path}`: {e}")),
            (None, Some(d)) => notes.push(format!("`{path}`: {d}")),
            (None, None) => {}
        }
    }

    if let Some(vals) = enum_vals {
        return vals[0].clone();
    }
    if let Some(c) = obj.get("const") {
        return c.clone();
    }

    if let Some(variants) = obj
        .get("oneOf")
        .or_else(|| obj.get("anyOf"))
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty())
    {
        let mut rendered = Vec::with_capacity(variants.len());
        for (idx, variant) in variants.iter().enumerate() {
            let v_example = schema_to_example_value(variant, path, notes);
            if idx == 0 {
                rendered.push(v_example);
            } else if !path.is_empty() {
                notes.push(format!("`{path}` alternative {}: {}", idx + 1, v_example));
            }
        }
        return rendered.into_iter().next().unwrap_or(Value::Null);
    }

    match obj.get("type").and_then(Value::as_str) {
        Some("object") => {
            let mut map = serde_json::Map::new();
            if let Some(props) = obj.get("properties").and_then(Value::as_object) {
                for (k, v) in props {
                    let child_path = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    map.insert(k.clone(), schema_to_example_value(v, &child_path, notes));
                }
            }
            Value::Object(map)
        }
        Some("array") => {
            let item_path = format!("{path}[]");
            match obj.get("items") {
                Some(items) => {
                    Value::Array(vec![schema_to_example_value(items, &item_path, notes)])
                }
                None => Value::Array(Vec::new()),
            }
        }
        Some("string") => Value::String("string".into()),
        Some("integer") => Value::Number(0.into()),
        Some("number") => serde_json::json!(0.0),
        Some("boolean") => Value::Bool(false),
        _ => Value::Null,
    }
}

/// Parses a JSON object from model output, tolerating whitespace or a single
/// surrounding markdown code fence (```json ... ```).
pub(crate) fn parse_json_object_tolerant(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed)
        && v.is_object()
    {
        return Some(v);
    }

    let rest = trimmed.strip_prefix("```")?;
    let after_lang = rest.split_once('\n')?.1;
    let body = after_lang.trim_end().strip_suffix("```")?.trim();
    serde_json::from_str::<Value>(body)
        .ok()
        .filter(Value::is_object)
}
