use thiserror::Error;

use swarm_core::config::primitives::{HarnessKind, McpServerId};

#[derive(Debug, Error)]
pub enum HarnessError {
    #[error("missing loopback proxy endpoint for HTTP MCP server '{0}'")]
    MissingMcpProxyEndpoint(McpServerId),

    #[error("failed to serialize harness config '{file}': {reason}")]
    ConfigSerialize { file: &'static str, reason: String },

    #[error("harness {0:?} cannot enforce ReadOnly mode without an active PreToolUse audit hook")]
    ReadOnlyRequiresAuditHook(HarnessKind),
}
