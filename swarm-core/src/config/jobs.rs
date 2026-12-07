use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use serde::{Deserialize, Serialize};

use crate::config::primitives::{
    ExtraMount, FsAccessMode, HarnessKind, McpServerId, ModelId, RLimitOverride,
};

/// Submitted by the analyst via the Web UI; immutable once accepted by the Control Plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProblemSpec {
    pub statement: String,
    pub project_directory: PathBuf,

    #[serde(default)]
    pub agent_root_directory: Option<PathBuf>,
    /// Overrides `HostProfile.sandbox.default_scratch_dir` when set.
    #[serde(default)]
    pub scratch_directory: Option<PathBuf>,
    #[serde(default)]
    pub additional_mounts: Vec<ExtraMount>,

    #[serde(default)]
    pub planner: Option<PlannerSpec>,
    #[serde(default)]
    pub worker: Option<WorkerSpec>,
    #[serde(default)]
    pub auditor: Option<AuditorSpec>,
    #[serde(default)]
    pub mcp_servers: BTreeSet<McpServerId>,

    #[serde(default)]
    pub max_planner_turns: Option<u64>,
    #[serde(default)]
    pub max_parallel_workers: Option<u64>,
    #[serde(default)]
    pub task_timeout_secs: Option<u64>,
    #[serde(default)]
    pub rlimits: RLimitOverride,

    /// Extra environment variables injected into agent sandboxes.
    /// Resolver must reject reserved proxy/loader keys (e.g. `SSL_CERT_FILE`,
    /// `NODE_EXTRA_CA_CERTS`, `LD_PRELOAD`, `HTTPS_PROXY`).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

/// Generated as JSON by the Planner and validated by both the Auditor and `swarm-core`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskSpec {
    pub role: String,
    pub instructions: String,
    pub model: ModelId,
    pub requested_fs_access_mode: FsAccessMode,
    #[serde(default)]
    pub mcp_servers: Option<BTreeSet<McpServerId>>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PlannerSpec {
    pub model: Option<ModelId>,
    pub harness: Option<HarnessKind>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WorkerSpec {
    /// `None` inherits `HostProfile.worker.models`; `Some(set)` restricts/selects worker models.
    pub models: Option<BTreeSet<ModelId>>,
    pub harness: Option<HarnessKind>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditorSpec {
    pub model: Option<ModelId>,
    pub harness: Option<HarnessKind>,
}
