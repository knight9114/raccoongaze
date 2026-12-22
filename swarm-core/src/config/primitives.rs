use std::{collections::BTreeSet, fmt, path::PathBuf};

use serde::{Deserialize, Serialize};

// ------------------------------------------------------------------------
//  Policy Values
// ------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PolicyVersion(pub u64);

impl fmt::Display for PolicyVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Governance rule for ordered scalar values (numbers, `FsAccessMode`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyScalar<T> {
    Locked {
        value: T,
    },
    Bounded {
        default: T,
        #[serde(default)]
        min: Option<T>,
        #[serde(default)]
        max: Option<T>,
    },
    Default {
        value: T,
    },
}

/// Governance rule for boolean flags that lower layers are permitted to override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyToggle {
    Locked { value: bool },
    Default { value: bool },
}

/// Governance rule for sets (`BTreeSet` guarantees deterministic hashing and no duplicates).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "mode",
    rename_all = "snake_case",
    deny_unknown_fields,
    bound(
        serialize = "T: Ord + Serialize",
        deserialize = "T: Ord + Deserialize<'de>"
    )
)]
pub enum PolicySet<T> {
    /// Exact set enforced by admin.
    Locked { values: BTreeSet<T> },
    /// Lower layers may narrow the set (e.g., `allowed_roles`), never add unlisted entries.
    SubsetOf {
        default: BTreeSet<T>,
        allowed: BTreeSet<T>,
    },
    /// Lower layers may expand the set (e.g., `reviewed_tools`), never remove required entries.
    SupersetOf {
        default: BTreeSet<T>,
        required: BTreeSet<T>,
    },
}

// ------------------------------------------------------------------------
//  Host Values
// ------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HostProfileHash(pub String);

impl fmt::Display for HostProfileHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Ordered strictly from least privilege to most privilege.
/// `ReadOnly < ReadWrite` enables direct ceiling checks (`requested <= max`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FsAccessMode {
    ReadOnly,
    ReadWrite,
}

impl Default for FsAccessMode {
    fn default() -> Self {
        Self::ReadOnly
    }
}

/// Optional resource-limit overrides or local host caps, applied via `setrlimit`/`prlimit`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RLimitOverride {
    pub max_memory_bytes: Option<u64>,
    pub max_cpu_secs: Option<u64>,
    pub max_open_files: Option<u64>,
    pub max_processes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtraMount {
    pub path: PathBuf,
    pub access: FsAccessMode,
}

// ------------------------------------------------------------------------
//  Network Values
// ------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowedScheme {
    HttpsOnly,
    HttpOrHttps,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum PortRule {
    Any,
    Exact { port: u16 },
    Range { min: u16, max: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedUpstream {
    pub scheme: AllowedScheme,
    pub host: String,
    pub port: PortRule,
}

// ------------------------------------------------------------------------
//  Agent Values
// ------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ModelId(pub String);

impl fmt::Display for ModelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRole {
    Planner,
    Worker,
    Auditor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessKind {
    Claude,
    Codex,
    Pi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolCategory {
    ShellExec,
    FileWrite,
    FileDelete,
    Network,
    Subagent,
    McpTool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct McpServerId(pub String);

impl fmt::Display for McpServerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scheme", rename_all = "snake_case", deny_unknown_fields)]
pub enum McpAuthScheme {
    /// Sends `Authorization: Bearer <token>`
    Bearer,
    /// Sends `<name>: <token>` (e.g., `X-Api-Key`)
    RawHeader { name: String },
}

/// Analogous to `FsAccessMode` (`ReadOnly < Mutating`): prevents Planners and
/// read-only Workers from calling external MCP servers that mutate external state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpAccessMode {
    ReadOnly,
    Mutating,
}

// ------------------------------------------------------------------------
//  Secret Values
// ------------------------------------------------------------------------

/// Reference to a secret stored outside the versioned policy (e.g., an env var name
/// or secret manager key). Safe to serialize, hash, and display in logs.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretReference(pub String);

/// In-memory secret loaded on the analyst host.
/// Deliberately omits `Serialize` and redacts `Debug` so it cannot leak into
/// SQLite snapshots, HTTP payloads, or tracing logs.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for FsAccessMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadOnly => f.write_str("read-only"),
            Self::ReadWrite => f.write_str("read-write"),
        }
    }
}
