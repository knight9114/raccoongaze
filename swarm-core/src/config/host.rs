use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use serde::{Deserialize, Serialize};

use crate::config::primitives::{
    FsAccessMode, HarnessKind, McpAuthScheme, McpServerId, ModelId, RLimitOverride, SecretString,
};

/// Non-secret host configuration registered with the Control Plane at `swarm node` startup.
/// Safe to serialize, persist, and SHA-256 hash into `HostProfileHash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostProfile {
    pub username: String,
    pub hostname: String,
    pub identity: IdentityProfile,

    /// Machine-local executable definitions keyed by harness kind.
    /// Problems may select a `HarnessKind`, never an arbitrary binary path.
    pub harnesses: BTreeMap<HarnessKind, HarnessHostConfig>,

    pub planner: SingleModelAgentConfig,
    pub worker: MultiModelAgentConfig,
    pub auditor: SingleModelAgentConfig,

    pub sandbox: SandboxProfile,
    #[serde(default)]
    pub models: BTreeMap<ModelId, HostModelConfig>,
    /// Optional local resource ceiling tighter than the org-wide AdminPolicy.
    #[serde(default)]
    pub local_rlimits_cap: Option<RLimitOverride>,
    #[serde(default)]
    pub mcp_servers: BTreeMap<McpServerId, HostMcpServerConfig>,
}

/// Sensitive host-local credentials loaded alongside `HostProfile`.
/// Stays strictly in memory on the analyst node; never implements `Serialize`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HostSecrets {
    pub pfx_password: Option<SecretString>,
    pub model_api_keys: BTreeMap<ModelId, SecretString>,
    pub mcp_auth_tokens: BTreeMap<McpServerId, SecretString>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityProfile {
    pub ca_bundle_path: PathBuf,
    pub pfx_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxProfile {
    pub bwrap_bin: PathBuf,
    /// Raw output of `bwrap --version` (stored as String to tolerate distro suffixes).
    pub bwrap_version_raw: String,

    pub pasta_bin: PathBuf,
    /// Raw output of `pasta --version` (calendar/commit format, not SemVer).
    pub pasta_version_raw: String,

    /// Concrete feature flags verified by the startup `HostProbe`.
    pub capabilities: SandboxCapabilities,

    /// Default local EXT4 scratch path (avoids NFS lock/metadata issues inside sandboxes).
    pub default_scratch_dir: PathBuf,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SandboxCapabilities {
    pub bwrap_clearenv: bool,
    pub bwrap_die_with_parent: bool,
    pub user_namespaces_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessHostConfig {
    pub bin: PathBuf,
    #[serde(default)]
    pub runtime_ro_dirs: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SingleModelAgentConfig {
    #[serde(default)]
    pub model: Option<ModelId>,
    pub harness: HarnessKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultiModelAgentConfig {
    pub models: BTreeSet<ModelId>,
    pub harness: HarnessKind,
    #[serde(default = "default_inherit_policy_models")]
    pub inherit_policy_models: bool,
}

const fn default_inherit_policy_models() -> bool { true }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostModelConfig {
    #[serde(default)]
    pub description: Option<String>,
    /// Optional local ceiling (`None` inherits AdminPolicy without risking drift conflicts).
    #[serde(default)]
    pub max_fs_access_mode: Option<FsAccessMode>,
    #[serde(default)]
    pub base_url: Option<String>,
    /// Optional expected TLS certificate hostname when `base_url` is an SSH-forwarded loopback URL.
    #[serde(default)]
    pub tls_server_name: Option<String>,
    #[serde(default)]
    pub has_local_api_key: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "transport", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostMcpServerConfig {
    /// External Streamable HTTP or legacy SSE MCP server (proxied on host).
    Http {
        /// Optional host override; inherits `McpServerPolicy.url` when `None`.
        #[serde(default)]
        url: Option<String>,
        /// Optional host override; inherits `McpServerPolicy.auth_scheme` (or `Bearer`).
        #[serde(default)]
        auth_scheme: Option<McpAuthScheme>,
        #[serde(default)]
        has_local_token: bool,
    },
    /// Local stdio MCP server spawned inside `bwrap` (no network).
    Stdio {
        bin: PathBuf,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        runtime_ro_dirs: Vec<PathBuf>,
    },
}
