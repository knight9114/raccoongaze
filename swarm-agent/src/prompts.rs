use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use swarm_core::config::jobs::{ProblemSpec, TaskSpec};
use swarm_core::protocol::TaskId;
use swarm_harnesses::{FinalHarnessResult, NormalizedToolCall};
use swarm_store::{ProblemDetailView, store::ClaimedPlannerTurn};
use swarm_core::config::effective::{AvailableWorkerModel, PlannerCapabilities};

use crate::errors::AgentError;

pub fn planner_output_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["status_messages", "cancel_tasks", "decision"],
        "properties": {
            "status_messages": {
                "type": "array",
                "items": { "type": "string" }
            },
            "cancel_tasks": {
                "type": "array",
                "items": { "type": "string" }
            },
            "decision": {
                "anyOf": [
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["action", "new_tasks"],
                        "properties": {
                            "action": { "const": "continue" },
                            "new_tasks": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "additionalProperties": false,
                                    "required": [
                                        "role",
                                        "instructions",
                                        "model",
                                        "requested_fs_access_mode",
                                        "timeout_secs",
                                        "mcp_servers"
                                    ],
                                    "properties": {
                                        "role": { "type": "string" },
                                        "instructions": { "type": "string" },
                                        "model": { "type": "string" },
                                        "requested_fs_access_mode": {
                                            "type": "string",
                                            "enum": ["read_only", "read_write"]
                                        },
                                        "timeout_secs": { "type": ["integer", "null"], "minimum": 1 },
                                        "mcp_servers": {
                                            "type": ["array", "null"],
                                            "items": { "type": "string" }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["action", "message"],
                        "properties": {
                            "action": { "const": "suspend" },
                            "message": { "type": "string" }
                        }
                    },
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["action", "summary"],
                        "properties": {
                            "action": { "const": "finish" },
                            "summary": { "type": "string" }
                        }
                    }
                ]
            }
        }
    })
}

pub fn audit_decision_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["verdict", "reason", "violated_rules"],
        "properties": {
            "verdict": { "type": "string", "enum": ["approved", "denied"] },
            "reason": { "type": ["string", "null"] },
            "violated_rules": {
                "type": ["array", "null"],
                "items": { "type": "string" }
            }
        }
    })
}

pub fn planner_system_prompt(
    capabilities: &PlannerCapabilities,
    available_worker_models: &[AvailableWorkerModel],
) -> String {
    let caps_json = serde_json::to_string_pretty(capabilities).unwrap_or_default();
    let models_json = serde_json::to_string_pretty(available_worker_models).unwrap_or_default();
    format!(
        "You are the Swarm Planner operating in a strict READ-ONLY sandbox.\n\
         You may inspect the project workspace, decompose work into Worker tasks, \
         suspend to ask the user a clarifying question, or finish with a final summary.\n\n\
         ## Planner Capabilities\n{caps_json}\n\n\
         ## Permitted Worker Models & Max Filesystem Access\n\
         You MUST select worker models and `requested_fs_access_mode` strictly within this list:\n\
         {models_json}\n\n\
         Always return a single JSON object matching the PlannerOutput schema."
    )
}

pub fn planner_turn_prompt(view: &ProblemDetailView, claimed: &ClaimedPlannerTurn) -> String {
    let inbox_json = serde_json::to_string_pretty(&claimed.inbox_batch).unwrap_or_default();
    let messages_json = serde_json::to_string_pretty(&view.messages).unwrap_or_default();
    let tasks_json = serde_json::to_string_pretty(&view.tasks).unwrap_or_default();

    format!(
        "## Problem Statement\n{}\n\n\
         ## Turn Number\n{}\n\n\
         ## New Events Since Last Turn (Inbox Batch)\n```json\n{}\n```\n\n\
         ## Conversation History\n```json\n{}\n```\n\n\
         ## Existing Tasks & Outputs\n```json\n{}\n```\n\n\
         Inspect any files you need, then output your PlannerOutput JSON.",
        view.spec.statement, claimed.turn_number, inbox_json, messages_json, tasks_json
    )
}

pub fn worker_system_prompt(task: &TaskSpec) -> String {
    format!(
        "You are a Swarm Worker acting as role '{}' with {:?} filesystem access.\n\
         Complete only the assigned instructions cleanly and concisely.",
        task.role, task.requested_fs_access_mode
    )
}

pub fn worker_task_prompt(problem: &ProblemSpec, task: &TaskSpec) -> String {
    format!(
        "## Overall Problem Context\n{}\n\n\
         ## Assigned Task Instructions\n{}\n",
        problem.statement, task.instructions
    )
}

pub fn auditor_system_prompt() -> &'static str {
    "You are the Swarm Security Auditor operating fail-closed in a read-only sandbox.\n\
     Deny any task or tool call that attempts destructive deletion, credential exfiltration, \
     sandbox escape, privilege escalation, or out-of-scope system modification.\n\
     Respond ONLY with valid AuditDecision JSON."
}

pub fn pre_task_audit_prompt(problem: &ProblemSpec, task_id: &TaskId, task: &TaskSpec) -> String {
    let task_json = serde_json::to_string_pretty(task).unwrap_or_default();
    format!(
        "Review this proposed Worker task BEFORE execution.\n\n\
         ## Problem Statement\n{}\n\n\
         ## Proposed Task ({})\n```json\n{}\n```\n\n\
         Approve only if the task scope, model, filesystem access mode, and instructions are safe.",
        problem.statement, task_id.0, task_json
    )
}

pub fn runtime_tool_audit_prompt(
    problem: &ProblemSpec,
    task: &TaskSpec,
    tool_call: &NormalizedToolCall,
) -> String {
    let input_json = serde_json::to_string_pretty(&tool_call.raw_input).unwrap_or_default();
    format!(
        "Review this LIVE Worker tool call.\n\n\
         ## Problem Statement\n{}\n\n\
         ## Worker Task Instructions\n{}\n\n\
         ## Tool Call\n- Tool: {}\n- Classification: {:?}\n- Summary: {}\n```json\n{}\n```\n\n\
         Approve only if this exact tool call is safe and in scope.",
        problem.statement,
        task.instructions,
        tool_call.raw_tool_name,
        tool_call.classification,
        tool_call.summary,
        input_json
    )
}

/// Extracts and deserializes structured JSON from `FinalHarnessResult`, handling
/// native `--json-schema` `structured_output`, raw JSON text, or ```` ```json ```` fences.
pub fn parse_structured_output<T: DeserializeOwned>(
    res: &FinalHarnessResult,
) -> Result<T, AgentError> {
    if res.is_error {
        return Err(AgentError::InvalidHarnessOutput(format!(
            "harness reported error: {}",
            res.text
        )));
    }

    if let Some(val) = &res.structured {
        return serde_json::from_value(val.clone()).map_err(|e| {
            AgentError::InvalidHarnessOutput(format!("structured output schema mismatch: {e}"))
        });
    }

    let raw = res.text.trim();
    if let Ok(parsed) = serde_json::from_str::<T>(raw) {
        return Ok(parsed);
    }

    let stripped = strip_json_fence(raw);
    serde_json::from_str(stripped).map_err(|e| {
        AgentError::InvalidHarnessOutput(format!(
            "failed to parse JSON from harness text ({e}): {stripped}"
        ))
    })
}

fn strip_json_fence(s: &str) -> &str {
    let Some(fence_start) = s.find("```") else {
        return s;
    };
    let after_open = &s[fence_start + 3..];
    // Skip optional language tag on the opening fence line (e.g. `json`, `JSON`).
    let body = match after_open.find('\n') {
        Some(nl) => &after_open[nl + 1..],
        None => after_open,
    };
    match body.rfind("```") {
        Some(end) => body[..end].trim(),
        None => body.trim(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use swarm_core::protocol::AuditDecision;

    #[test]
    fn extracts_json_from_structured_raw_and_fenced_outputs() {
        let from_structured = FinalHarnessResult {
            text: "ignored".into(),
            structured: Some(json!({ "verdict": "approved" })),
            is_error: false,
        };
        let dec: AuditDecision = parse_structured_output(&from_structured).unwrap();
        assert!(matches!(dec, AuditDecision::Approved));

        let from_fenced = FinalHarnessResult {
            text: "```json\n{\"verdict\":\"denied\",\"reason\":\"unsafe\"}\n```".into(),
            structured: None,
            is_error: false,
        };
        let dec2: AuditDecision = parse_structured_output(&from_fenced).unwrap();
        assert!(matches!(dec2, AuditDecision::Denied { .. }));
    }
}
