use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

use swarm_core::config::effective::{PlannerCapabilities, ResolvedMcpServer};
use swarm_core::config::primitives::{
    AgentRole, ExtraMount, FsAccessMode, HarnessKind, ModelId, ToolCategory,
};
use swarm_core::protocol::TokenUsage;
use swarm_sandbox::SandboxProxyBinding;

use crate::errors::HarnessError;

/// Everything a `HarnessAdapter` needs to synthesize a sandboxed run.
pub struct HarnessRunRequest<'a> {
    pub role: AgentRole,
    pub model: &'a ModelId,
    pub fs_access: FsAccessMode,
    /// Optional structured JSON Schema enforced on final output (PlannerOutput / AuditDecision).
    pub output_schema: Option<&'a Value>,
    /// Populated only for `AgentRole::Planner` (prompt/tool capability framing).
    pub planner_capabilities: Option<&'a PlannerCapabilities>,
    pub additional_mounts: &'a [ExtraMount],
    pub mcp_servers: &'a [ResolvedMcpServer],
    pub proxy: &'a SandboxProxyBinding,
    pub system_prompt: Option<&'a str>,
    pub prompt: &'a str,
    /// Optional extra PATH directories (e.g., harness `runtime_ro_dirs` containing `node`).
    pub extra_path_dirs: &'a [PathBuf],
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
    /// Authoritative cumulative usage for the whole harness invocation (e.g. Claude `result`).
    TotalUsage(TokenUsage),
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
    last_assistant_text: Option<String>,
    final_output: Option<FinalHarnessResult>,
    step_usages: BTreeMap<String, TokenUsage>,
    anon_step_seq: u64,
    total_usage: Option<TokenUsage>,
}

impl OutputAccumulator {
    pub fn push(&mut self, event: &HarnessEvent) {
        match event {
            HarnessEvent::AssistantText(text) => {
                self.last_assistant_text = Some(text.clone());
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
    /// Prefers an explicit `FinalOutput` (Claude `result`, Pi stop, Codex error);
    /// otherwise promotes the final `AssistantText` (Codex `agent_message`).
    pub fn finish(self) -> Option<FinalHarnessResult> {
        if let Some(final_out) = self.final_output {
            return Some(final_out);
        }
        self.last_assistant_text.map(|text| {
            let structured = serde_json::from_str::<Value>(&text)
                .ok()
                .filter(Value::is_object);
            FinalHarnessResult {
                text,
                structured,
                is_error: false,
            }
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
