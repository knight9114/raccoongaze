pub mod claude;
pub mod codex;
pub mod errors;
pub mod filter;
pub mod mcp;
pub mod normalize;
pub mod pi;
pub mod types;

use swarm_core::config::primitives::HarnessKind;

pub use errors::HarnessError;
pub use filter::{ErrorSeverity, classify_harness_error, filter_harness_stderr};
pub use normalize::{classify_tool_name, requires_runtime_audit, summarize_tool_input};
pub use types::{
    FinalHarnessResult, HarnessAdapter, HarnessEvent, HarnessRunRequest, NormalizedToolCall,
    OutputAccumulator, PreparedHarnessRun, ToolClassification,
};

pub fn adapter_for(kind: HarnessKind) -> Box<dyn HarnessAdapter> {
    match kind {
        HarnessKind::Claude => Box::new(claude::ClaudeAdapter),
        HarnessKind::Codex => Box::new(codex::CodexAdapter),
        HarnessKind::Pi => Box::new(pi::PiAdapter),
    }
}
