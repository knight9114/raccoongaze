use std::path::PathBuf;

use reqwest::StatusCode;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AgentError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("failed to parse host config '{}': {reason}", path.display())]
    ConfigParse { path: PathBuf, reason: String },

    #[error("host config error: {0}")]
    ConfigValidation(String),

    #[error("policy resolution error: {0}")]
    Policy(#[from] swarm_core::config::resolver::ConfigError),

    #[error("sandbox error: {0}")]
    Sandbox(#[from] swarm_sandbox::SandboxError),

    #[error("harness error: {0}")]
    Harness(#[from] swarm_harnesses::HarnessError),

    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("server returned HTTP {status} for {endpoint}: {body}")]
    ServerStatus {
        endpoint: String,
        status: StatusCode,
        body: String,
    },

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("harness produced invalid or empty output: {0}")]
    InvalidHarnessOutput(String),

    #[error("execution cancelled: {0}")]
    Cancelled(String),

    #[error("SSE protocol error: {0}")]
    SseProtocol(String),
}
