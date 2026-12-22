use std::fmt;

use serde::{Deserialize, Serialize};

use crate::config::{primitives::PolicyVersion, turns::TaskSpec};

macro_rules! string_id {
    ($name:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub String);

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

string_id!(NodeId);
string_id!(ProblemId);
string_id!(TaskId);
string_id!(MessageId);

/// Normalized LLM token counts reported across Planner, Worker, and Auditor executions.
/// `input_tokens` represents total prompt/input tokens (including any cached prompt tokens)
/// so counts are comparable across Anthropic and OpenAI-compatible backends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
}

impl TokenUsage {
    pub fn total_tokens(&self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }

    pub fn is_zero(&self) -> bool {
        self.input_tokens == 0 && self.output_tokens == 0
    }

    pub fn saturating_add_assign(&mut self, other: Self) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
    }
}

/// Structured JSON payload emitted by the Planner harness at the end of a turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannerOutput {
    /// Non-blocking status updates delivered to the user without pausing execution.
    #[serde(default)]
    pub status_messages: Vec<String>,
    /// Active or queued tasks the Planner wants terminated early.
    #[serde(default)]
    pub cancel_tasks: Vec<TaskId>,
    pub decision: PlannerDecision,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum PlannerDecision {
    /// Spawn zero or more new tasks and keep waiting on active workers.
    Continue {
        #[serde(default)]
        new_tasks: Vec<TaskSpec>,
    },
    /// Pause the problem until the user replies to `message`.
    /// Existing running workers are allowed to finish; their results queue in `inbox`.
    Suspend { message: String },
    /// Declare the problem complete. Any still-running workers are killed automatically.
    Finish { summary: String },
}

/// Structured verdict emitted by the Auditor for both pre-task and runtime tool checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuditDecision {
    Approved,
    Denied {
        reason: String,
        #[serde(default)]
        violated_rules: Vec<String>,
    },
}

/// Server-Sent Event payloads pushed from `swarm-server` to `swarm node` and the Web UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SseEvent {
    PolicyUpdated {
        version: PolicyVersion,
    },
    WakePlanner {
        problem_id: ProblemId,
        target_node_id: NodeId,
        revision: u64,
    },
    AuditTaskProposal {
        problem_id: ProblemId,
        task_id: TaskId,
        target_node_id: NodeId,
    },
    DispatchWorker {
        problem_id: ProblemId,
        task_id: TaskId,
        target_node_id: NodeId,
    },
    KillWorker {
        problem_id: ProblemId,
        task_id: TaskId,
        target_node_id: NodeId,
        reason: String,
    },
    ProblemUpdated {
        problem_id: ProblemId,
        revision: u64,
    },
    KillPlanner {
        problem_id: ProblemId,
        target_node_id: NodeId,
        reason: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_decision_wire_format_round_trips() {
        let ok: AuditDecision = serde_json::from_str(r#"{"verdict":"approved"}"#).unwrap();
        assert_eq!(ok, AuditDecision::Approved);

        let denied: AuditDecision = serde_json::from_str(
            r#"{"verdict":"denied","reason":"rm -rf","violated_rules":["no-delete"]}"#,
        )
        .unwrap();
        assert!(matches!(denied, AuditDecision::Denied { .. }));
    }
}
