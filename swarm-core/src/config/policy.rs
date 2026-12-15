use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::config::primitives::{
    AgentRole, AllowedUpstream, FsAccessMode, McpAccessTier, McpAuthScheme, McpServerId, ModelId,
    PolicyVersion, ScalarPolicy, SecretRef, SetPolicy, TogglePolicy, ToolCategory,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminPolicy {
    pub version: PolicyVersion,
    pub models: ModelsPolicy,
    pub audit: AuditPolicy,
    pub rlimits: RLimitPolicy,
    pub problems: ProblemPolicy,
    pub mcp: McpPolicy,
    pub access: AccessPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelsPolicy {
    pub default_base_url: String,
    /// Optional expected TLS certificate hostname when tunneling over loopback/SSH
    /// (e.g., `"llm.official.corp"` when `base_url` is `"https://127.0.0.1:9443/v1"`).
    #[serde(default)]
    pub default_tls_server_name: Option<String>,
    /// Fail-closed allowlist of permitted upstream LLM hostnames or URL prefixes.
    pub allowed_upstreams: BTreeSet<AllowedUpstream>,
    /// Admin-only invariant: require host proxy to present client mTLS certs upstream.
    pub require_upstream_mtls: bool,

    pub models: BTreeMap<ModelId, ModelSpec>,

    /// Admin-only switch: whether hosts/tasks may use models absent from `models`.
    pub unlisted_allowed: bool,
    pub unlisted_fs_access_mode: ScalarPolicy<FsAccessMode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelSpec {
    /// Admin-only switch: disabled models cannot be enabled by hosts or problems.
    pub enabled: bool,
    pub allowed_roles: SetPolicy<AgentRole>,
    pub description: String,
    pub fs_access_mode: ScalarPolicy<FsAccessMode>,
    #[serde(default)]
    pub base_url: Option<String>,
    /// Optional expected TLS certificate hostname override for this model.
    #[serde(default)]
    pub tls_server_name: Option<String>,
    /// Reference to an admin-managed secret rather than raw key material.
    #[serde(default)]
    pub api_key_ref: Option<SecretRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditPolicy {
    pub on_task_proposed: TogglePolicy,
    pub on_worker_tool: TogglePolicy,
    pub reviewed_tools: SetPolicy<ToolCategory>,
    /// Admin-only invariant: abort the task immediately if the auditor fails or times out.
    pub fail_closed_on_error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RLimitPolicy {
    pub max_memory_bytes: ScalarPolicy<u64>,
    pub max_cpu_secs: ScalarPolicy<u64>,
    pub max_open_files: ScalarPolicy<u64>,
    pub max_processes: ScalarPolicy<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProblemPolicy {
    pub max_planner_turns: ScalarPolicy<u64>,
    pub max_parallel_workers: ScalarPolicy<u64>,
    /// Wall-clock task deadline (complements `max_cpu_secs` for hung network I/O).
    pub task_timeout_secs: ScalarPolicy<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpPolicy {
    pub allowed_upstreams: BTreeSet<AllowedUpstream>,
    pub require_upstream_mtls: bool,
    pub allow_stdio_servers: bool,
    pub unlisted_allowed: bool,
    /// Access tier assumed when `unlisted_allowed` is true (default `Mutating` = blocked from Planners/Auditors).
    pub unlisted_access_tier: McpAccessTier,
    /// Roles permitted to use unlisted servers when `unlisted_allowed` is true.
    pub unlisted_allowed_roles: BTreeSet<AgentRole>,
    pub servers: BTreeMap<McpServerId, McpServerPolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerPolicy {
    pub enabled: bool,
    pub allowed_roles: BTreeSet<AgentRole>,
    pub access_tier: McpAccessTier,
    /// Optional centrally published URL for corporate HTTP/SSE MCP servers.
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub auth_scheme: Option<McpAuthScheme>,
    /// Optional tool-name allowlist enforced by the host proxy on JSON-RPC `tools/call`.
    #[serde(default)]
    pub allowed_tools: Option<BTreeSet<String>>,
    #[serde(default)]
    pub api_key_ref: Option<SecretRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessPolicy {
    /// Approved corporate email identities (normalized lowercase) permitted to use the control plane.
    pub allowed_users: SetPolicy<String>,
    /// Approved admin email identities (normalized lowercase) permitted to publish policies and manage access.
    pub admin_users: SetPolicy<String>,
}
