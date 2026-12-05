use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddrV4,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::config::{
    host::{IdentityProfile, SandboxCapabilities},
    primitives::{
        FsAccessMode, HarnessKind, HostProfileHash, ModelId, PolicyVersion, SecretRef, SecretString,
    },
};

// ---------------------------------------------------------------------------
// Shared Resolved Building Blocks (All `Option`s resolved; zero raw secrets)
// ---------------------------------------------------------------------------

/// Stamps every persisted run with the exact inputs that produced it.
/// Note: `resolved_at` timestamps belong on the SQLite row, not here, so
/// `resolve()` remains 100% pure and deterministic in unit tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigProvenance {
    pub policy_version: PolicyVersion,
    pub host_profile_hash: HostProfileHash,
    pub username: String,
    pub hostname: String,
}

/// Concrete resource limits ready for `setrlimit`/`prlimit` before `exec`ing `bwrap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedRLimits {
    pub max_memory_bytes: u64,
    pub max_cpu_secs: u64,
    pub max_open_files: u64,
    pub max_processes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedHarness {
    pub kind: HarnessKind,
    pub bin: PathBuf,
    pub extra_args: Vec<String>,
}

/// Tells the host TLS-to-mTLS proxy where to obtain an upstream API key at runtime
/// without storing any secret material inside the persisted config snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum ApiKeySource {
    None,
    /// Look up `HostSecrets.model_api_keys[&model]` in memory on the analyst host.
    HostLocal,
    /// Resolve via admin-configured secret reference.
    AdminSecretRef {
        key_ref: SecretRef,
    },
}

/// Upstream LLM target already validated against `AdminPolicy.models.allowed_upstreams`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedUpstream {
    pub base_url: String,
    pub require_mtls: bool,
    /// Non-secret cert/bundle paths on the analyst host (`None` only when mTLS is off).
    pub identity: Option<IdentityProfile>,
    pub api_key_source: ApiKeySource,
}

/// Machine-specific sandbox parameters ready for `swarm-sandbox` (`bwrap` + `pasta -4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSandbox {
    pub bwrap_bin: PathBuf,
    pub pasta_bin: PathBuf,
    pub capabilities: SandboxCapabilities,
    pub scratch_dir: PathBuf,
    pub agent_root_dir: Option<PathBuf>,
    pub rlimits: ResolvedRLimits,
    /// Scrubbed against reserved proxy/loader variables (`SSL_CERT_FILE`,
    /// `NODE_EXTRA_CA_CERTS`, `LD_PRELOAD`, `HTTPS_PROXY`, etc.).
    pub env: BTreeMap<String, String>,
}

// ---------------------------------------------------------------------------
// 1. EffectivePlannerConfig
// ---------------------------------------------------------------------------

/// Exhaustive allowlist of tools a Planner may invoke.
/// Deliberately omits `Bash` and `Write` so those capabilities are unrepresentable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannerTool {
    Read,
    Grep,
    Glob,
    Subagent,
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
/// Has NO `FsAccessMode` field because Planners always mount `project_dir` ReadOnly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectivePlannerConfig {
    pub(crate) provenance: ConfigProvenance,
    pub(crate) project_dir: PathBuf,
    pub(crate) model: ModelId,
    pub(crate) harness: ResolvedHarness,
    pub(crate) upstream: ResolvedUpstream,
    pub(crate) sandbox: ResolvedSandbox,
    pub(crate) max_turns: u64,
    pub(crate) max_parallel_workers: u64,
    pub(crate) turn_timeout_secs: u64,
    pub(crate) allowed_tools: BTreeSet<PlannerTool>,
    pub(crate) available_worker_models: Vec<AvailableWorkerModel>,
    pub(crate) audit_proposed_tasks: bool,
}

impl EffectivePlannerConfig {
    pub fn provenance(&self) -> &ConfigProvenance {
        &self.provenance
    }
    pub fn project_dir(&self) -> &Path {
        &self.project_dir
    }
    pub fn model(&self) -> &ModelId {
        &self.model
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
    pub fn allowed_tools(&self) -> &BTreeSet<PlannerTool> {
        &self.allowed_tools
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
    pub reviewed_tools: BTreeSet<String>,
    pub fail_closed_on_error: bool,
}

/// Immutable snapshot computed atomically at Task Claim and persisted on `task_run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveWorkerConfig {
    pub(crate) provenance: ConfigProvenance,
    pub(crate) project_dir: PathBuf,
    /// Validated against `min(policy_max, host_max)` for `self.model`.
    pub(crate) fs_access_mode: FsAccessMode,
    pub(crate) model: ModelId,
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
    pub fn project_dir(&self) -> &Path {
        &self.project_dir
    }
    pub fn fs_access_mode(&self) -> FsAccessMode {
        self.fs_access_mode
    }
    pub fn model(&self) -> &ModelId {
        &self.model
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
/// Always mounts `project_dir` ReadOnly (if mounted at all) so an Auditor can
/// inspect repository context without ever modifying workspace files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveAuditorConfig {
    pub(crate) provenance: ConfigProvenance,
    pub(crate) project_dir: PathBuf,
    pub(crate) model: ModelId,
    pub(crate) harness: ResolvedHarness,
    pub(crate) upstream: ResolvedUpstream,
    pub(crate) sandbox: ResolvedSandbox,
    pub(crate) timeout_secs: u64,
    pub(crate) reviewed_tools: BTreeSet<String>,
    pub(crate) fail_closed_on_error: bool,
}

impl EffectiveAuditorConfig {
    pub fn provenance(&self) -> &ConfigProvenance {
        &self.provenance
    }
    pub fn project_dir(&self) -> &Path {
        &self.project_dir
    }
    pub fn model(&self) -> &ModelId {
        &self.model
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
    pub fn reviewed_tools(&self) -> &BTreeSet<String> {
        &self.reviewed_tools
    }
    pub fn fail_closed_on_error(&self) -> bool {
        self.fail_closed_on_error
    }
}

// ---------------------------------------------------------------------------
// 4. Ephemeral Runtime Binding (In-Memory Only, Strictly IPv4)
// ---------------------------------------------------------------------------

/// Minted by `swarm-sandbox` immediately before spawning `bwrap` + `pasta -4`.
/// Intentionally omits `Serialize`/`Deserialize` so ephemeral certs and bearer
/// tokens can never be written to SQLite.
#[derive(Debug)]
pub struct EphemeralProxyBinding {
    /// Strictly IPv4 (`127.0.0.1:<ephemeral_port>`) — eliminates IPv6 `::1` quirks.
    pub loopback_addr: SocketAddrV4,
    pub bearer_token: SecretString,
    /// Ephemeral CA PEM mounted read-only into the sandbox via `SSL_CERT_FILE`
    /// and `NODE_EXTRA_CA_CERTS`. Leaf cert includes `127.0.0.1` IP SAN.
    pub ca_cert_pem: String,
    pub leaf_cert_pem: String,
    pub leaf_key_pem: SecretString,
}
