use swarm_core::config::primitives::McpServerId;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HarnessError {
    #[error("missing loopback proxy endpoint for HTTP MCP server '{0}'")]
    MissingMcpProxyEndpoint(McpServerId),

    #[error("failed to serialize harness config '{file}': {reason}")]
    ConfigSerialize { file: &'static str, reason: String },

    #[error("invalid staged relative path '{0}'")]
    InvalidStagedPath(String),
}
