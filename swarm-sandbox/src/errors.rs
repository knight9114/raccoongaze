use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("ephemeral TLS generation failed: {0}")]
    CertGen(String),

    #[error("TLS configuration failed: {0}")]
    Tls(String),

    #[error("PKCS#12 (.pfx) loading failed for '{}': {reason}", path.display())]
    PfxLoad { path: PathBuf, reason: String },

    #[error("missing host-local API key in HostSecrets for model '{0}'")]
    MissingHostApiKey(String),

    #[error("admin secret ref '{0}' is not set in environment")]
    MissingAdminSecret(String),

    #[error("HTTP client setup failed: {0}")]
    HttpClient(#[from] reqwest::Error),

    #[error("upstream base_url '{0}' is invalid")]
    InvalidBaseUrl(String),

    #[error("sandbox startup probe failed: {0}")]
    ProbeFailed(String),

    #[error("sandbox execution is only supported on Linux")]
    UnsupportedPlatform,

    #[error("missing host-local MCP token in HostSecrets for server '{0}'")]
    MissingHostMcpToken(String),
}
