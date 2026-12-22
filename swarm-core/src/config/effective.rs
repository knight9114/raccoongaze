use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::config::{
    host::{IdentityProfile, SandboxCapabilities},
    primitives::{
        ExtraMount, FsAccessMode, HarnessKind, HostProfileHash, McpAccessMode, McpAuthScheme,
        McpServerId, ModelId, PolicyVersion, SecretReference, ToolCategory,
    },
};

// ---------------------------------------------------------------------------
// Shared Resolved Building Blocks (All `Option`s resolved; zero raw secrets)
// ---------------------------------------------------------------------------

/// Stamps every persisted run with the exact inputs that produced it.
/// Execution timestamps live on the SQLite row so `resolve()` stays deterministic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigProvenance {
    pub policy_version: PolicyVersion,
    pub host_profile_hash: HostProfileHash,
    pub username: String,
    pub hostname: String,
}

/// Concrete resource limits applied via `setrlimit`/`prlimit` before `exec`ing `bwrap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedRLimits {
    pub max_memory_bytes: u64,
    pub max_cpu_secs: u64,
    pub max_open_files: u64,
    pub max_processes: u64,
}

/// Identifies the harness kind and host binary path.
/// Free-form `extra_args` are intentionally excluded; `swarm-harnesses` synthesizes
/// all CLI flags strictly from structured capability and mount fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedHarness {
    pub kind: HarnessKind,
    pub bin: PathBuf,
}

/// Directs the host TLS-to-mTLS proxy to the upstream API key without persisting
/// secret material into SQLite snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum ApiKeySource {
    None,
    /// Look up `HostSecrets.model_api_keys[&model]` in memory on the analyst host.
    HostLocal,
    /// Resolve via admin-configured secret reference.
    AdminSecretRef {
        key_ref: SecretReference,
    },
}

/// Upstream LLM target validated against `AdminPolicy.models.allowed_upstreams`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedUpstream {
    pub base_url: String,
    /// Optional expected certificate DNS name/IP when connecting through an SSH tunnel
    /// or local loopback forwarder whose URL host does not match the upstream cert SAN.
    #[serde(default)]
    pub tls_server_name: Option<String>,
    pub require_mtls: bool,
    /// Non-secret cert/bundle paths on the analyst host (`None` only when mTLS is off and no TLS override is active).
    pub identity: Option<IdentityProfile>,
    pub api_key_source: ApiKeySource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedMcpServer {
    pub id: McpServerId,
    pub access_tier: McpAccessMode,
    pub allowed_tools: Option<BTreeSet<String>>,
    pub transport: ResolvedMcpTransport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "transport", rename_all = "snake_case")]
pub enum ResolvedMcpTransport {
    Http {
        url: String,
        require_mtls: bool,
        identity: Option<IdentityProfile>,
        auth_scheme: McpAuthScheme,
        api_key_source: ApiKeySource,
    },
    Stdio {
        bin: PathBuf,
        args: Vec<String>,
    },
}

/// Machine-specific sandbox parameters ready for `swarm-sandbox` (`bwrap` + `pasta -4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSandbox {
    pub bwrap_bin: PathBuf,
    pub pasta_bin: PathBuf,
    pub capabilities: SandboxCapabilities,
    pub scratch_dir: PathBuf,
    pub agent_root_dir: Option<PathBuf>,
    /// Host directories mounted read-only strictly so the harness binary can execute
    /// (e.g., NVM Node or custom libs). Not exposed as workspace dirs to `--add-dir`.
    pub runtime_ro_dirs: Vec<PathBuf>,
    /// Validated extra workspace/reference directories.
    /// `swarm-sandbox` bind-mounts these into `bwrap`, and `swarm-harnesses` reads
    /// the exact same list to emit harness flags (such as Claude's `--add-dir`).
    pub additional_mounts: Vec<ExtraMount>,
    pub rlimits: ResolvedRLimits,
    pub mcp_servers: Vec<ResolvedMcpServer>,
    /// Scrubbed against reserved proxy, TLS, loader, and harness-auth variables.
    pub env: BTreeMap<String, String>,
}

// ---------------------------------------------------------------------------
// 1. EffectivePlannerConfig
// ---------------------------------------------------------------------------

/// Harness-agnostic Planner policy intent.
/// `swarm-harnesses` maps these flags to concrete CLI options per `HarnessKind`
/// and fails loudly if a harness cannot enforce them.
/// Deliberately omits `write_workspace` and `exec_shell` fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannerCapabilities {
    pub read_workspace: bool,
    pub spawn_subagents: bool,
    pub emit_tasks: bool,
    pub message_user: bool,
}

/// Policy-filtered worker model entry surfaced to the Planner prompt/schema
/// so it knows which models exist and which are restricted to ReadOnly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailableWorkerModel {
    pub model: ModelId,
    pub description: String,
    pub max_fs_access_mode: FsAccessMode,
}

/// Immutable snapshot persisted per Planner session/turn.
/// Always mounts `problem_dir` and all `additional_mounts` as `ReadOnly`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectivePlannerConfig {
    pub(crate) provenance: ConfigProvenance,
    pub(crate) problem_dir: PathBuf,
    pub(crate) model: ModelId,
    pub(crate) max_context_size: u64,
    pub(crate) harness: ResolvedHarness,
    pub(crate) upstream: ResolvedUpstream,
    pub(crate) sandbox: ResolvedSandbox,
    pub(crate) max_turns: u64,
    pub(crate) max_parallel_workers: u64,
    pub(crate) turn_timeout_secs: u64,
    pub(crate) capabilities: PlannerCapabilities,
    pub(crate) available_worker_models: Vec<AvailableWorkerModel>,
    pub(crate) audit_proposed_tasks: bool,
}

impl EffectivePlannerConfig {
    pub fn provenance(&self) -> &ConfigProvenance {
        &self.provenance
    }
    pub fn problem_dir(&self) -> &Path {
        &self.problem_dir
    }
    pub fn model(&self) -> &ModelId {
        &self.model
    }
    pub fn max_context_size(&self) -> u64 {
        self.max_context_size
    }
    pub fn harness(&self) -> &ResolvedHarness {
        &self.harness
    }
    pub fn upstream(&self) -> &ResolvedUpstream {
        &self.upstream
    }
    pub fn sandbox(&self) -> &ResolvedSandbox {
        &self.sandbox
    }
    pub fn max_turns(&self) -> u64 {
        self.max_turns
    }
    pub fn max_parallel_workers(&self) -> u64 {
        self.max_parallel_workers
    }
    pub fn turn_timeout_secs(&self) -> u64 {
        self.turn_timeout_secs
    }
    pub fn capabilities(&self) -> PlannerCapabilities {
        self.capabilities
    }
    pub fn available_worker_models(&self) -> &[AvailableWorkerModel] {
        &self.available_worker_models
    }
    pub fn audit_proposed_tasks(&self) -> bool {
        self.audit_proposed_tasks
    }
}

// ---------------------------------------------------------------------------
// 2. EffectiveWorkerConfig
// ---------------------------------------------------------------------------

/// Runtime tool-call audit settings attached to a Worker execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedWorkerAudit {
    pub enabled: bool,
    pub reviewed_tools: BTreeSet<ToolCategory>,
    pub fail_closed_on_error: bool,
}

/// Immutable snapshot computed atomically at Task Claim and persisted on `task_run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveWorkerConfig {
    pub(crate) provenance: ConfigProvenance,
    pub(crate) problem_dir: PathBuf,
    /// Validated against `min(policy_max, host_max)` for `self.model`.
    pub(crate) fs_access_mode: FsAccessMode,
    pub(crate) model: ModelId,
    pub(crate) max_context_size: u64,
    pub(crate) harness: ResolvedHarness,
    pub(crate) upstream: ResolvedUpstream,
    pub(crate) sandbox: ResolvedSandbox,
    pub(crate) timeout_secs: u64,
    pub(crate) runtime_audit: ResolvedWorkerAudit,
}

impl EffectiveWorkerConfig {
    pub fn provenance(&self) -> &ConfigProvenance {
        &self.provenance
    }
    pub fn problem_dir(&self) -> &Path {
        &self.problem_dir
    }
    pub fn fs_access_mode(&self) -> FsAccessMode {
        self.fs_access_mode
    }
    pub fn model(&self) -> &ModelId {
        &self.model
    }
    pub fn max_context_size(&self) -> u64 {
        self.max_context_size
    }
    pub fn harness(&self) -> &ResolvedHarness {
        &self.harness
    }
    pub fn upstream(&self) -> &ResolvedUpstream {
        &self.upstream
    }
    pub fn sandbox(&self) -> &ResolvedSandbox {
        &self.sandbox
    }
    pub fn timeout_secs(&self) -> u64 {
        self.timeout_secs
    }
    pub fn runtime_audit(&self) -> &ResolvedWorkerAudit {
        &self.runtime_audit
    }
}

// ---------------------------------------------------------------------------
// 3. EffectiveAuditorConfig
// ---------------------------------------------------------------------------

/// Immutable snapshot persisted for pre-task and runtime Worker audits.
/// Always mounts `problem_dir` and all `additional_mounts` as `ReadOnly`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveAuditorConfig {
    pub(crate) provenance: ConfigProvenance,
    pub(crate) problem_dir: PathBuf,
    pub(crate) model: ModelId,
    pub(crate) max_context_size: u64,
    pub(crate) harness: ResolvedHarness,
    pub(crate) upstream: ResolvedUpstream,
    pub(crate) sandbox: ResolvedSandbox,
    pub(crate) timeout_secs: u64,
    pub(crate) reviewed_tools: BTreeSet<ToolCategory>,
    pub(crate) fail_closed_on_error: bool,
}

impl EffectiveAuditorConfig {
    pub fn provenance(&self) -> &ConfigProvenance {
        &self.provenance
    }
    pub fn problem_dir(&self) -> &Path {
        &self.problem_dir
    }
    pub fn model(&self) -> &ModelId {
        &self.model
    }
    pub fn max_context_size(&self) -> u64 {
        self.max_context_size
    }
    pub fn harness(&self) -> &ResolvedHarness {
        &self.harness
    }
    pub fn upstream(&self) -> &ResolvedUpstream {
        &self.upstream
    }
    pub fn sandbox(&self) -> &ResolvedSandbox {
        &self.sandbox
    }
    pub fn timeout_secs(&self) -> u64 {
        self.timeout_secs
    }
    pub fn reviewed_tools(&self) -> &BTreeSet<ToolCategory> {
        &self.reviewed_tools
    }
    pub fn fail_closed_on_error(&self) -> bool {
        self.fail_closed_on_error
    }
}
