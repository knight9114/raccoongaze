use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::{Component, Path, PathBuf},
};

use thiserror::Error;
use url::{Host, Url};

use crate::config::{
    defaults::DEFAULT_MAX_CONTEXT_SIZE,
    effective::{
        ApiKeySource, AvailableWorkerModel, ConfigProvenance, EffectiveAuditorConfig,
        EffectivePlannerConfig, EffectiveWorkerConfig, PlannerCapabilities, ResolvedHarness,
        ResolvedMcpServer, ResolvedMcpTransport, ResolvedRLimits, ResolvedSandbox,
        ResolvedUpstream, ResolvedWorkerAudit,
    },
    host::{HarnessHostConfig, HostMcpServerConfig, HostModelConfig, HostProfile},
    policy::{AdminPolicy, ModelSpec, RLimitPolicy},
    primitives::{
        AgentRole, AllowedScheme, AllowedUpstream, ExtraMount, FsAccessMode, HarnessKind,
        HostProfileHash, McpAccessMode, McpAuthScheme, McpServerId, ModelId, PolicyScalar,
        PolicySet, PolicyToggle, PolicyVersion, PortRule, RLimitOverride,
    },
    turns::{ProblemSpec, TaskSpec},
};

/// Environment variable names blocked from `ProblemSpec.env` so user jobs cannot
/// bypass the loopback TLS proxy, hijack dynamic linking, or override harness auth.
const RESERVED_ENV_KEYS: &[&str] = &[
    // Core sandbox paths & shell behavior
    "PATH",
    "HOME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "USER",
    "LOGNAME",
    "SHELL",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    // TLS trust roots & HTTP proxies
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "NODE_TLS_REJECT_UNAUTHORIZED",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    // Dynamic linker, loader & runtime injection
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_DEBUG",
    "GCONV_PATH",
    "IFS",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PERL5OPT",
    "RUBYOPT",
    // Harness upstream endpoints, config dirs & credentials
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "CLAUDE_CONFIG_DIR",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
    "OPENAI_BASE_URL",
    "OPENAI_API_KEY",
    "CODEX_API_KEY",
    "CODEX_HOME",
    "PI_CODING_AGENT_DIR",
];

const RESERVED_ENV_PREFIXES: &[&str] = &["SWARM_", "LD_", "DYLD_"];

/// Root/shared directories rejected only on exact match (problem subdirs underneath are allowed).
const FORBIDDEN_EXACT_DIRS: &[&str] = &[
    "/", "/home", "/opt", "/srv", "/tmp", "/var", "/var/tmp", "/mnt",
];

/// OS/kernel directories rejected both on exact match AND for any nested subdirectory.
const FORBIDDEN_SYSTEM_SUBTREES: &[&str] = &[
    "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys",
    "/usr",
];

/// Sensitive home subdirectories that must never be mounted into an agent sandbox.
const FORBIDDEN_HOME_SUBDIRS: &[&str] = &[".swarm", ".ssh", ".gnupg", ".aws", ".kube"];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("field '{field}' is locked by admin policy v{policy_version}")]
    FieldLocked {
        field: &'static str,
        policy_version: u64,
    },

    #[error(
        "field '{field}' requested {requested}, below minimum {min} (admin policy v{policy_version})"
    )]
    BelowMin {
        field: &'static str,
        requested: String,
        min: String,
        policy_version: u64,
    },

    #[error(
        "field '{field}' requested {requested}, exceeding maximum {max} (admin policy v{policy_version})"
    )]
    ExceedsMax {
        field: &'static str,
        requested: String,
        max: String,
        policy_version: u64,
    },

    #[error("field '{field}' requested {requested}, exceeding host local cap {host_cap}")]
    ExceedsHostCap {
        field: &'static str,
        requested: u64,
        host_cap: u64,
    },

    #[error(
        "host local cap ({host_cap}) for '{field}' conflicts with admin policy v{policy_version} minimum/locked value ({policy_floor})"
    )]
    HostCapConflictsWithPolicy {
        field: &'static str,
        host_cap: String,
        policy_floor: String,
        policy_version: u64,
    },

    #[error("admin policy v{policy_version} has invalid bounds for '{field}'")]
    InvalidPolicyBounds {
        field: &'static str,
        policy_version: u64,
    },

    #[error("field '{field}' includes disallowed set entries under admin policy v{policy_version}")]
    SetContainsDisallowed {
        field: &'static str,
        policy_version: u64,
    },

    #[error("field '{field}' is missing required entries under admin policy v{policy_version}")]
    SetMissingRequired {
        field: &'static str,
        policy_version: u64,
    },

    #[error("no model configured for {role:?} in problem spec or host profile")]
    MissingModelSelection { role: AgentRole },

    #[error("model '{model}' is disabled under admin policy v{policy_version}")]
    ModelDisabled { model: ModelId, policy_version: u64 },

    #[error("unlisted model '{model}' is not permitted under admin policy v{policy_version}")]
    UnlistedModelDisallowed { model: ModelId, policy_version: u64 },

    #[error(
        "model '{model}' is not permitted for role {role:?} under admin policy v{policy_version}"
    )]
    ModelRoleDisallowed {
        model: ModelId,
        role: AgentRole,
        policy_version: u64,
    },

    #[error("worker model '{model}' is not available in the host's configured worker models")]
    WorkerModelNotOnHost { model: ModelId },

    #[error("worker model '{model}' is not in the problem's allowed worker model set")]
    WorkerModelNotInProblemSet { model: ModelId },

    #[error("no permitted worker models remain after applying admin policy v{policy_version}")]
    NoAvailableWorkerModels { policy_version: u64 },

    #[error(
        "model '{model}' requested {requested:?} access, exceeding effective ceiling {max_allowed:?} (policy v{policy_version})"
    )]
    FsAccessExceedsLimit {
        model: ModelId,
        requested: FsAccessMode,
        max_allowed: FsAccessMode,
        policy_version: u64,
    },

    #[error("harness {kind:?} is not configured on host '{hostname}'")]
    HarnessNotConfigured { kind: HarnessKind, hostname: String },

    #[error("upstream URL '{url}' for model '{model}' is invalid: {reason}")]
    InvalidUpstreamUrl {
        model: ModelId,
        url: String,
        reason: &'static str,
    },

    #[error(
        "upstream URL '{url}' for model '{model}' does not match any allowed upstream in policy v{policy_version}"
    )]
    UpstreamNotAllowed {
        model: ModelId,
        url: String,
        policy_version: u64,
    },

    #[error("environment variable '{key}' is reserved by the sandbox runtime")]
    ReservedEnvVar { key: String },

    #[error("mount path '{}' is rejected: {reason}", path.display())]
    ForbiddenMountDir { path: PathBuf, reason: &'static str },

    #[error("duplicate mount path '{}' in additional_mounts (or collides with problem_directory)", path.display())]
    DuplicateMountPath { path: PathBuf },

    #[error("harness runtime_ro_dir '{}' is invalid: {reason}", path.display())]
    InvalidRuntimeDir { path: PathBuf, reason: &'static str },

    #[error("MCP server '{server}' is disabled under admin policy v{policy_version}")]
    McpServerDisabled {
        server: McpServerId,
        policy_version: u64,
    },

    #[error("unlisted MCP server '{server}' is not permitted under admin policy v{policy_version}")]
    UnlistedMcpDisallowed {
        server: McpServerId,
        policy_version: u64,
    },

    #[error(
        "MCP server '{server}' is not permitted for role {role:?} under admin policy v{policy_version}"
    )]
    McpRoleDisallowed {
        server: McpServerId,
        role: AgentRole,
        policy_version: u64,
    },

    #[error(
        "MCP server '{server}' requires {server_tier:?} access, exceeding ceiling {max_tier:?}"
    )]
    McpAccessModeDisallowed {
        server: McpServerId,
        server_tier: McpAccessMode,
        max_tier: McpAccessMode,
    },

    #[error("stdio MCP server '{server}' is disallowed by admin policy v{policy_version}")]
    McpStdioDisallowed {
        server: McpServerId,
        policy_version: u64,
    },

    #[error(
        "MCP server '{server}' has no transport configured on host '{hostname}' and no central policy URL"
    )]
    McpMissingTransport {
        server: McpServerId,
        hostname: String,
    },

    #[error("HTTP MCP server '{server}' has no URL in host profile or admin policy")]
    McpMissingUrl { server: McpServerId },

    #[error("task requested MCP server '{server}', which is not enabled on the problem")]
    McpNotInProblemSet { server: McpServerId },

    #[error("upstream URL '{url}' for MCP server '{server}' is invalid: {reason}")]
    InvalidMcpUrl {
        server: McpServerId,
        url: String,
        reason: &'static str,
    },

    #[error(
        "upstream URL '{url}' for MCP server '{server}' does not match any allowed MCP upstream in policy v{policy_version}"
    )]
    McpUpstreamNotAllowed {
        server: McpServerId,
        url: String,
        policy_version: u64,
    },

    #[error("stdio MCP binary '{}' for '{server}' is invalid: {reason}", path.display())]
    InvalidMcpBin {
        server: McpServerId,
        path: PathBuf,
        reason: &'static str,
    },
}

// ---------------------------------------------------------------------------
// Public Resolution Entrypoints
// ---------------------------------------------------------------------------

/// Validates an `AdminPolicy` for internal consistency before persisting it.
pub fn validate_admin_policy(policy: &AdminPolicy) -> Result<(), ConfigError> {
    // 1. Scalar & set bounds
    resolve_scalar(
        "rlimits.max_memory_bytes",
        policy.version,
        &policy.rlimits.max_memory_bytes,
        None,
    )?;
    resolve_scalar(
        "rlimits.max_cpu_secs",
        policy.version,
        &policy.rlimits.max_cpu_secs,
        None,
    )?;
    resolve_scalar(
        "rlimits.max_open_files",
        policy.version,
        &policy.rlimits.max_open_files,
        None,
    )?;
    resolve_scalar(
        "rlimits.max_processes",
        policy.version,
        &policy.rlimits.max_processes,
        None,
    )?;
    resolve_scalar(
        "problems.max_planner_turns",
        policy.version,
        &policy.problems.max_planner_turns,
        None,
    )?;
    resolve_scalar(
        "problems.max_parallel_workers",
        policy.version,
        &policy.problems.max_parallel_workers,
        None,
    )?;
    resolve_scalar(
        "problems.task_timeout_secs",
        policy.version,
        &policy.problems.task_timeout_secs,
        None,
    )?;
    resolve_set(
        "audit.reviewed_tools",
        policy.version,
        &policy.audit.reviewed_tools,
        None,
    )?;
    resolve_set(
        "access.allowed_users",
        policy.version,
        &policy.access.allowed_users,
        None,
    )?;
    resolve_set(
        "access.admin_users",
        policy.version,
        &policy.access.admin_users,
        None,
    )?;
    validate_access_identities(
        "access.allowed_users",
        policy.version,
        &policy.access.allowed_users,
    )?;
    validate_access_identities(
        "access.admin_users",
        policy.version,
        &policy.access.admin_users,
    )?;
    worker_fs_ceiling(policy.version, &policy.models.unlisted_fs_access_mode, None)?;

    // 2. Upstream port ranges
    for (field, rules) in [
        ("models.allowed_upstreams", &policy.models.allowed_upstreams),
        ("mcp.allowed_upstreams", &policy.mcp.allowed_upstreams),
    ] {
        for rule in rules {
            if let PortRule::Range { min, max } = rule.port
                && min > max
            {
                return Err(ConfigError::InvalidPolicyBounds {
                    field,
                    policy_version: policy.version.0,
                });
            }
        }
    }

    validate_upstream_url(
        &ModelId("default_base_url".into()),
        &policy.models.default_base_url,
        &policy.models.allowed_upstreams,
        policy.version,
    )?;
    if let Some(ref name) = policy.models.default_tls_server_name
        && !name.trim().is_empty()
    {
        validate_tls_server_name(&ModelId("default_tls_server_name".into()), name)?;
    }

    // 3. Per-model rules
    for (model_id, spec) in &policy.models.models {
        resolve_set(
            "models.allowed_roles",
            policy.version,
            &spec.allowed_roles,
            None,
        )?;
        worker_fs_ceiling(policy.version, &spec.fs_access_mode, None)?;
        if spec.enabled
            && let Some(ref url) = spec.base_url
        {
            validate_upstream_url(
                model_id,
                url,
                &policy.models.allowed_upstreams,
                policy.version,
            )?;
        }
        if let Some(ref name) = spec.tls_server_name
            && !name.trim().is_empty()
        {
            validate_tls_server_name(model_id, name)?;
        }
        if spec.max_context_size == 0 {
            return Err(ConfigError::InvalidPolicyBounds {
                field: "models.max_context_size",
                policy_version: policy.version.0,
            });
        }
    }

    // 4. MCP raw header names
    for (server_id, server) in &policy.mcp.servers {
        if let Some(McpAuthScheme::RawHeader { name }) = &server.auth_scheme {
            validate_header_name(name, policy.version)?;
        }
        if server.enabled
            && let Some(ref url) = server.url
        {
            validate_mcp_url(
                server_id,
                url,
                &policy.mcp.allowed_upstreams,
                policy.version,
            )?;
        }
    }

    Ok(())
}

/// Resolves an immutable Planner configuration on problem launch or Planner wake-up.
/// Planners are structurally ReadOnly: both `problem_dir` and any `additional_mounts`
/// are clamped to `FsAccessMode::ReadOnly`.
pub fn resolve_planner_config(
    policy: &AdminPolicy,
    host: &HostProfile,
    host_hash: HostProfileHash,
    problem: &ProblemSpec,
) -> Result<EffectivePlannerConfig, ConfigError> {
    validate_mount_dir(&problem.problem_dir, &host.username)?;

    let model = problem
        .planner
        .as_ref()
        .and_then(|p| p.model.clone())
        .or_else(|| host.planner.model.clone())
        .ok_or(ConfigError::MissingModelSelection {
            role: AgentRole::Planner,
        })?;

    let max_context_size = resolve_max_context_size(policy, host, &model);

    let harness_kind = problem
        .planner
        .as_ref()
        .and_then(|p| p.harness)
        .unwrap_or(host.planner.harness);

    let (harness, harness_cfg) = resolve_harness(host, harness_kind)?;
    let resolved_model = resolve_model_for_role(policy, host, &model, AgentRole::Planner)?;
    let sandbox = resolve_sandbox(
        policy,
        host,
        problem,
        &harness_cfg.runtime_ro_dirs,
        AgentRole::Planner,
        FsAccessMode::ReadOnly,
        McpAccessMode::ReadOnly,
        None,
    )?;

    let max_turns = resolve_scalar(
        "problems.max_planner_turns",
        policy.version,
        &policy.problems.max_planner_turns,
        problem.max_planner_turns,
    )?;
    let max_parallel_workers = resolve_scalar(
        "problems.max_parallel_workers",
        policy.version,
        &policy.problems.max_parallel_workers,
        problem.max_parallel_workers,
    )?;
    let turn_timeout_secs = resolve_scalar(
        "problems.task_timeout_secs",
        policy.version,
        &policy.problems.task_timeout_secs,
        problem.task_timeout_secs,
    )?;
    let audit_proposed_tasks = resolve_toggle(
        "audit.on_task_proposed",
        policy.version,
        policy.audit.on_task_proposed,
        None,
    )?;

    let available_worker_models = resolve_available_worker_models(policy, host, problem)?;

    let capabilities = PlannerCapabilities {
        read_workspace: true,
        spawn_subagents: true,
        emit_tasks: true,
        message_user: true,
    };

    Ok(EffectivePlannerConfig {
        provenance: provenance(policy, host, host_hash),
        problem_dir: problem.problem_dir.clone(),
        model,
        max_context_size,
        harness,
        upstream: resolved_model.upstream,
        sandbox,
        max_turns,
        max_parallel_workers,
        turn_timeout_secs,
        capabilities,
        available_worker_models,
        audit_proposed_tasks,
    })
}

/// Resolves an immutable Worker configuration atomically at Task Claim.
/// Enforces latest `AdminPolicy` ceilings, host model caps, and Planner task constraints.
/// Each `additional_mount` is clamped to `min(mount.access, task_fs_access_mode)`.
pub fn resolve_worker_config(
    policy: &AdminPolicy,
    host: &HostProfile,
    host_hash: HostProfileHash,
    problem: &ProblemSpec,
    task: &TaskSpec,
) -> Result<EffectiveWorkerConfig, ConfigError> {
    validate_mount_dir(&problem.problem_dir, &host.username)?;

    let allowed_pool = allowed_worker_model_pool(policy, host, problem)?;
    if !allowed_pool.contains(&task.model) {
        return Err(ConfigError::WorkerModelNotInProblemSet {
            model: task.model.clone(),
        });
    }

    let max_context_size = resolve_max_context_size(policy, host, &task.model);

    let harness_kind = problem
        .worker
        .as_ref()
        .and_then(|w| w.harness)
        .unwrap_or(host.worker.harness);
    let (harness, harness_cfg) = resolve_harness(host, harness_kind)?;

    let resolved_model = resolve_model_for_role(policy, host, &task.model, AgentRole::Worker)?;
    let fs_access_mode = resolve_worker_fs_access(
        &task.model,
        policy.version,
        resolved_model.fs_policy,
        resolved_model.host_fs_cap,
        task.requested_fs_access_mode,
    )?;

    let max_mcp_tier = match fs_access_mode {
        FsAccessMode::ReadOnly => McpAccessMode::ReadOnly,
        FsAccessMode::ReadWrite => McpAccessMode::Mutating,
    };
    let sandbox = resolve_sandbox(
        policy,
        host,
        problem,
        &harness_cfg.runtime_ro_dirs,
        AgentRole::Worker,
        fs_access_mode,
        max_mcp_tier,
        task.mcps.as_ref(),
    )?;

    let requested_timeout = match (task.timeout_secs, problem.task_timeout_secs) {
        (Some(task_t), Some(problem_t)) => Some(task_t.min(problem_t)),
        (a, b) => a.or(b),
    };
    let timeout_secs = resolve_scalar(
        "problems.task_timeout_secs",
        policy.version,
        &policy.problems.task_timeout_secs,
        requested_timeout,
    )?;

    let runtime_audit = ResolvedWorkerAudit {
        enabled: resolve_toggle(
            "audit.on_worker_tool",
            policy.version,
            policy.audit.on_worker_tool,
            None,
        )?,
        reviewed_tools: resolve_set(
            "audit.reviewed_tools",
            policy.version,
            &policy.audit.reviewed_tools,
            None,
        )?,
        fail_closed_on_error: policy.audit.fail_closed_on_error,
    };

    Ok(EffectiveWorkerConfig {
        provenance: provenance(policy, host, host_hash),
        problem_dir: problem.problem_dir.clone(),
        fs_access_mode,
        model: task.model.clone(),
        max_context_size,
        harness,
        upstream: resolved_model.upstream,
        sandbox,
        timeout_secs,
        runtime_audit,
    })
}

/// Resolves an immutable Auditor configuration for pre-task or runtime Worker audits.
/// Auditors are structurally ReadOnly: `problem_dir` and all `additional_mounts`
/// are clamped to `FsAccessMode::ReadOnly`.
pub fn resolve_auditor_config(
    policy: &AdminPolicy,
    host: &HostProfile,
    host_hash: HostProfileHash,
    problem: &ProblemSpec,
) -> Result<EffectiveAuditorConfig, ConfigError> {
    validate_mount_dir(&problem.problem_dir, &host.username)?;

    let model = problem
        .auditor
        .as_ref()
        .and_then(|a| a.model.clone())
        .or_else(|| host.auditor.model.clone())
        .ok_or(ConfigError::MissingModelSelection {
            role: AgentRole::Auditor,
        })?;

    let max_context_size = resolve_max_context_size(policy, host, &model);

    let harness_kind = problem
        .auditor
        .as_ref()
        .and_then(|a| a.harness)
        .unwrap_or(host.auditor.harness);
    let (harness, harness_cfg) = resolve_harness(host, harness_kind)?;

    let resolved_model = resolve_model_for_role(policy, host, &model, AgentRole::Auditor)?;
    let sandbox = resolve_sandbox(
        policy,
        host,
        problem,
        &harness_cfg.runtime_ro_dirs,
        AgentRole::Auditor,
        FsAccessMode::ReadOnly,
        McpAccessMode::ReadOnly,
        None,
    )?;

    let timeout_secs = resolve_scalar(
        "problems.task_timeout_secs",
        policy.version,
        &policy.problems.task_timeout_secs,
        problem.task_timeout_secs,
    )?;
    let reviewed_tools = resolve_set(
        "audit.reviewed_tools",
        policy.version,
        &policy.audit.reviewed_tools,
        None,
    )?;

    Ok(EffectiveAuditorConfig {
        provenance: provenance(policy, host, host_hash),
        problem_dir: problem.problem_dir.clone(),
        model,
        max_context_size,
        harness,
        upstream: resolved_model.upstream,
        sandbox,
        timeout_secs,
        reviewed_tools,
        fail_closed_on_error: policy.audit.fail_closed_on_error,
    })
}

/// Pure path guardrail (no filesystem I/O). Callers should canonicalize on disk before
/// calling `resolve_*` so symlinks and `..` segments are already resolved.
pub fn validate_mount_dir(path: &Path, username: &str) -> Result<(), ConfigError> {
    if !path.is_absolute() {
        return Err(ConfigError::ForbiddenMountDir {
            path: path.to_path_buf(),
            reason: "path must be absolute",
        });
    }

    if path.components().any(|c| {
        matches!(c, Component::Normal(sub) if FORBIDDEN_HOME_SUBDIRS.iter().any(|&f| sub == std::ffi::OsStr::new(f)))
    }) {
        return Err(ConfigError::ForbiddenMountDir {
            path: path.to_path_buf(),
            reason: "mounting sensitive credential/config directories is forbidden",
        });
    }

    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(ConfigError::ForbiddenMountDir {
            path: path.to_path_buf(),
            reason: "path must be normalized without '.' or '..' segments",
        });
    }

    if FORBIDDEN_EXACT_DIRS
        .iter()
        .any(|&sys| Path::new(sys) == path)
        || FORBIDDEN_SYSTEM_SUBTREES
            .iter()
            .any(|&sys| path.starts_with(sys))
    {
        return Err(ConfigError::ForbiddenMountDir {
            path: path.to_path_buf(),
            reason: "mounting a system directory is forbidden",
        });
    }

    // Block mounting ANY user's home directory directly or any sensitive subdir under /home/<user>/...
    if let Ok(rel) = path.strip_prefix("/home") {
        let mut comps = rel.components();
        if comps.next().is_some() {
            match comps.next() {
                None => {
                    return Err(ConfigError::ForbiddenMountDir {
                        path: path.to_path_buf(),
                        reason: "mounting a user's home directory directly is forbidden; select a problem subdirectory",
                    });
                }
                Some(Component::Normal(sub))
                    if FORBIDDEN_HOME_SUBDIRS
                        .iter()
                        .any(|&f| sub == std::ffi::OsStr::new(f)) =>
                {
                    return Err(ConfigError::ForbiddenMountDir {
                        path: path.to_path_buf(),
                        reason: "mounting sensitive credential/config directories under home is forbidden",
                    });
                }
                _ => {}
            }
        }
    }

    // Keep explicit check for host.username in case of non-standard matching
    let user_home = PathBuf::from("/home").join(username);
    if path == user_home {
        return Err(ConfigError::ForbiddenMountDir {
            path: path.to_path_buf(),
            reason: "mounting the user's home directory directly is forbidden; select a problem subdirectory",
        });
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Policy Evaluators (Option-Preserving)
// ---------------------------------------------------------------------------

pub fn resolve_scalar<T: Copy + Ord + fmt::Debug>(
    field: &'static str,
    policy_version: PolicyVersion,
    rule: &PolicyScalar<T>,
    requested: Option<T>,
) -> Result<T, ConfigError> {
    match rule {
        PolicyScalar::Locked { value } => match requested {
            None => Ok(*value),
            Some(req) if req == *value => Ok(*value),
            Some(_) => Err(ConfigError::FieldLocked {
                field,
                policy_version: policy_version.0,
            }),
        },
        PolicyScalar::Bounded { default, min, max } => {
            if let (Some(lo), Some(hi)) = (min, max)
                && lo > hi
            {
                return Err(ConfigError::InvalidPolicyBounds {
                    field,
                    policy_version: policy_version.0,
                });
            }
            if let Some(lo) = min
                && default < lo
            {
                return Err(ConfigError::InvalidPolicyBounds {
                    field,
                    policy_version: policy_version.0,
                });
            }
            if let Some(hi) = max
                && default > hi
            {
                return Err(ConfigError::InvalidPolicyBounds {
                    field,
                    policy_version: policy_version.0,
                });
            }

            let val = requested.unwrap_or(*default);
            if let Some(lo) = min
                && val < *lo
            {
                return Err(ConfigError::BelowMin {
                    field,
                    requested: format!("{val:?}"),
                    min: format!("{lo:?}"),
                    policy_version: policy_version.0,
                });
            }
            if let Some(hi) = max
                && val > *hi
            {
                return Err(ConfigError::ExceedsMax {
                    field,
                    requested: format!("{val:?}"),
                    max: format!("{hi:?}"),
                    policy_version: policy_version.0,
                });
            }
            Ok(val)
        }
        PolicyScalar::Default { value } => Ok(requested.unwrap_or(*value)),
    }
}

pub fn resolve_toggle(
    field: &'static str,
    policy_version: PolicyVersion,
    rule: PolicyToggle,
    requested: Option<bool>,
) -> Result<bool, ConfigError> {
    match (rule, requested) {
        (PolicyToggle::Locked { value }, None) => Ok(value),
        (PolicyToggle::Locked { value }, Some(req)) if req == value => Ok(value),
        (PolicyToggle::Locked { .. }, Some(_)) => Err(ConfigError::FieldLocked {
            field,
            policy_version: policy_version.0,
        }),
        (PolicyToggle::Default { value }, None) => Ok(value),
        (PolicyToggle::Default { .. }, Some(req)) => Ok(req),
    }
}

pub fn resolve_set<T: Clone + Ord>(
    field: &'static str,
    policy_version: PolicyVersion,
    rule: &PolicySet<T>,
    requested: Option<&BTreeSet<T>>,
) -> Result<BTreeSet<T>, ConfigError> {
    match rule {
        PolicySet::Locked { values } => match requested {
            None => Ok(values.clone()),
            Some(req) if req == values => Ok(values.clone()),
            Some(_) => Err(ConfigError::FieldLocked {
                field,
                policy_version: policy_version.0,
            }),
        },
        PolicySet::SubsetOf { default, allowed } => {
            if !default.is_subset(allowed) {
                return Err(ConfigError::InvalidPolicyBounds {
                    field,
                    policy_version: policy_version.0,
                });
            }
            match requested {
                None => Ok(default.clone()),
                Some(req) if req.is_subset(allowed) => Ok(req.clone()),
                Some(_) => Err(ConfigError::SetContainsDisallowed {
                    field,
                    policy_version: policy_version.0,
                }),
            }
        }
        PolicySet::SupersetOf { default, required } => {
            if !required.is_subset(default) {
                return Err(ConfigError::InvalidPolicyBounds {
                    field,
                    policy_version: policy_version.0,
                });
            }
            match requested {
                None => Ok(default.clone()),
                Some(req) if required.is_subset(req) => Ok(req.clone()),
                Some(_) => Err(ConfigError::SetMissingRequired {
                    field,
                    policy_version: policy_version.0,
                }),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Upstream URL Validation (IPv4-Only, Scheme + Host + Port)
// ---------------------------------------------------------------------------

pub fn validate_upstream_url(
    model: &ModelId,
    raw_url: &str,
    allowed: &BTreeSet<AllowedUpstream>,
    policy_version: PolicyVersion,
) -> Result<String, ConfigError> {
    let parsed = Url::parse(raw_url).map_err(|_| ConfigError::InvalidUpstreamUrl {
        model: model.clone(),
        url: raw_url.to_string(),
        reason: "malformed URL",
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConfigError::InvalidUpstreamUrl {
            model: model.clone(),
            url: raw_url.to_string(),
            reason: "embedded credentials in URL are forbidden",
        });
    }

    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(ConfigError::InvalidUpstreamUrl {
            model: model.clone(),
            url: raw_url.to_string(),
            reason: "only http and https schemes are supported",
        });
    }

    let host_str = match parsed.host() {
        Some(Host::Domain(domain)) => domain.to_ascii_lowercase(),
        Some(Host::Ipv4(ip)) => ip.to_string(),
        Some(Host::Ipv6(_)) => {
            return Err(ConfigError::InvalidUpstreamUrl {
                model: model.clone(),
                url: raw_url.to_string(),
                reason: "IPv6 upstreams are disallowed (IPv4-only policy)",
            });
        }
        None => {
            return Err(ConfigError::InvalidUpstreamUrl {
                model: model.clone(),
                url: raw_url.to_string(),
                reason: "URL is missing a host",
            });
        }
    };

    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| ConfigError::InvalidUpstreamUrl {
            model: model.clone(),
            url: raw_url.to_string(),
            reason: "URL is missing a port",
        })?;

    let matched = allowed
        .iter()
        .any(|rule| upstream_rule_matches(rule, scheme, &host_str, port));

    if !matched {
        return Err(ConfigError::UpstreamNotAllowed {
            model: model.clone(),
            url: raw_url.to_string(),
            policy_version: policy_version.0,
        });
    }

    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConfigError::InvalidUpstreamUrl {
            model: model.clone(),
            url: raw_url.to_string(),
            reason: "base URL must not include a query string or fragment",
        });
    }

    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

// ---------------------------------------------------------------------------
// Internal Helpers: Sandbox, Mounts, RLimits, Models, Guardrails
// ---------------------------------------------------------------------------

fn validate_header_name(name: &str, policy_version: PolicyVersion) -> Result<(), ConfigError> {
    let valid_chars = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    let lower = name.to_ascii_lowercase();
    let forbidden = matches!(
        lower.as_str(),
        "host" | "content-length" | "transfer-encoding" | "connection"
    );
    if !valid_chars || forbidden {
        return Err(ConfigError::InvalidPolicyBounds {
            field: "mcp.auth_scheme.name",
            policy_version: policy_version.0,
        });
    }
    Ok(())
}

fn provenance(
    policy: &AdminPolicy,
    host: &HostProfile,
    host_hash: HostProfileHash,
) -> ConfigProvenance {
    ConfigProvenance {
        policy_version: policy.version,
        host_profile_hash: host_hash,
        username: host.username.clone(),
        hostname: host.hostname.clone(),
    }
}

fn resolve_harness(
    host: &HostProfile,
    kind: HarnessKind,
) -> Result<(ResolvedHarness, &HarnessHostConfig), ConfigError> {
    let cfg = host
        .harnesses
        .get(&kind)
        .ok_or_else(|| ConfigError::HarnessNotConfigured {
            kind,
            hostname: host.hostname.clone(),
        })?;

    Ok((
        ResolvedHarness {
            kind,
            bin: cfg.bin.clone(),
        },
        cfg,
    ))
}

#[allow(clippy::too_many_arguments)]
fn resolve_sandbox(
    policy: &AdminPolicy,
    host: &HostProfile,
    problem: &ProblemSpec,
    harness_runtime_ro_dirs: &[PathBuf],
    role: AgentRole,
    max_fs_access: FsAccessMode,
    max_mcp_tier: McpAccessMode,
    explicit_task_mcp: Option<&BTreeSet<McpServerId>>,
) -> Result<ResolvedSandbox, ConfigError> {
    validate_env(&problem.env)?;

    let (mcp_servers, mcp_ro_dirs) = resolve_mcp_servers(
        policy,
        host,
        role,
        max_mcp_tier,
        &problem.mcp_servers,
        explicit_task_mcp,
    )?;

    let mut combined_ro_dirs =
        Vec::with_capacity(harness_runtime_ro_dirs.len() + mcp_ro_dirs.len());
    combined_ro_dirs.extend_from_slice(harness_runtime_ro_dirs);
    combined_ro_dirs.extend(mcp_ro_dirs);
    let runtime_ro_dirs = validate_runtime_ro_dirs(&combined_ro_dirs, &host.identity.pfx_path)?;

    let additional_mounts = resolve_additional_mounts(
        &problem.problem_dir,
        &host.username,
        &problem.additional_mounts,
        max_fs_access,
    )?;

    if let Some(agent_root) = &problem.agent_root_directory {
        validate_mount_dir(agent_root, &host.username)?;
        if agent_root == &problem.problem_dir
            || additional_mounts.iter().any(|m| &m.path == agent_root)
        {
            return Err(ConfigError::DuplicateMountPath {
                path: agent_root.clone(),
            });
        }
    }

    let rlimits = resolve_rlimits(
        policy.version,
        &policy.rlimits,
        host.local_rlimits_cap.unwrap_or_default(),
        problem.rlimits,
    )?;

    let scratch_dir = problem
        .scratch_directory
        .clone()
        .unwrap_or_else(|| host.sandbox.default_scratch_dir.clone());
    validate_scratch_dir(&scratch_dir, &host.username)?;
    if host.identity.pfx_path.starts_with(&scratch_dir) {
        return Err(ConfigError::ForbiddenMountDir {
            path: scratch_dir,
            reason: "scratch_directory must not expose host mTLS identity file",
        });
    }

    let workspace_mounts: Vec<&Path> = std::iter::once(problem.problem_dir.as_path())
        .chain(problem.agent_root_directory.as_deref())
        .chain(additional_mounts.iter().map(|m| m.path.as_path()))
        .collect();

    for (i, a) in workspace_mounts.iter().enumerate() {
        for b in &workspace_mounts[i + 1..] {
            if a.starts_with(b) || b.starts_with(a) {
                return Err(ConfigError::ForbiddenMountDir {
                    path: b.to_path_buf(),
                    reason: "workspace mounts must not overlap each other",
                });
            }
        }
    }

    for mount_path in std::iter::once(&problem.problem_dir)
        .chain(problem.agent_root_directory.iter())
        .chain(additional_mounts.iter().map(|m| &m.path))
    {
        if mount_path.starts_with(&scratch_dir) || scratch_dir.starts_with(mount_path) {
            return Err(ConfigError::ForbiddenMountDir {
                path: mount_path.clone(),
                reason: "workspace mount must not overlap with sandbox scratch_directory",
            });
        }
        if host.identity.pfx_path.starts_with(mount_path) {
            return Err(ConfigError::ForbiddenMountDir {
                path: mount_path.clone(),
                reason: "workspace mount must not expose host mTLS identity file",
            });
        }
    }

    Ok(ResolvedSandbox {
        bwrap_bin: host.sandbox.bwrap_bin.clone(),
        pasta_bin: host.sandbox.pasta_bin.clone(),
        capabilities: host.sandbox.capabilities,
        scratch_dir,
        agent_root_dir: problem.agent_root_directory.clone(),
        runtime_ro_dirs,
        additional_mounts,
        mcp_servers,
        rlimits,
        env: problem.env.clone(),
    })
}

fn validate_env(env: &BTreeMap<String, String>) -> Result<(), ConfigError> {
    for (key, value) in env {
        if key.is_empty() || key.contains('=') || key.contains('\0') || value.contains('\0') {
            return Err(ConfigError::ReservedEnvVar { key: key.clone() });
        }
        let upper = key.to_ascii_uppercase();
        if RESERVED_ENV_KEYS.contains(&upper.as_str())
            || RESERVED_ENV_PREFIXES
                .iter()
                .any(|prefix| upper.starts_with(prefix))
        {
            return Err(ConfigError::ReservedEnvVar { key: key.clone() });
        }
    }
    Ok(())
}

fn validate_scratch_dir(path: &Path, username: &str) -> Result<(), ConfigError> {
    validate_mount_dir(path, username).map_err(|err| match err {
        ConfigError::ForbiddenMountDir { path, .. } => ConfigError::ForbiddenMountDir {
            path,
            reason: "scratch_directory must be an absolute non-system directory",
        },
        other => other,
    })
}

fn resolve_mcp_servers(
    policy: &AdminPolicy,
    host: &HostProfile,
    role: AgentRole,
    max_tier: McpAccessMode,
    problem_servers: &BTreeSet<McpServerId>,
    explicit_task_servers: Option<&BTreeSet<McpServerId>>,
) -> Result<(Vec<ResolvedMcpServer>, Vec<PathBuf>), ConfigError> {
    let (requested, explicit) = match explicit_task_servers {
        Some(task_set) => {
            for id in task_set {
                if !problem_servers.contains(id) {
                    return Err(ConfigError::McpNotInProblemSet { server: id.clone() });
                }
            }
            (task_set, true)
        }
        None => (problem_servers, false),
    };

    let mut resolved = Vec::with_capacity(requested.len());
    let mut extra_ro_dirs = Vec::new();

    for id in requested {
        let policy_spec = policy.mcp.servers.get(id);
        let host_cfg = host.mcps.get(id);

        let (access_tier, allowed_roles, policy_url, policy_auth, allowed_tools, api_key_ref) =
            match policy_spec {
                Some(spec) => {
                    if !spec.enabled {
                        return Err(ConfigError::McpServerDisabled {
                            server: id.clone(),
                            policy_version: policy.version.0,
                        });
                    }
                    (
                        spec.access_tier,
                        &spec.allowed_roles,
                        spec.url.as_deref(),
                        spec.auth_scheme.clone(),
                        spec.allowed_tools.clone(),
                        spec.api_key_ref.clone(),
                    )
                }
                None => {
                    if !policy.mcp.unlisted_allowed {
                        return Err(ConfigError::UnlistedMcpDisallowed {
                            server: id.clone(),
                            policy_version: policy.version.0,
                        });
                    }
                    (
                        policy.mcp.unlisted_access_tier,
                        &policy.mcp.unlisted_allowed_roles,
                        None,
                        None,
                        None,
                        None,
                    )
                }
            };

        if !allowed_roles.contains(&role) {
            if explicit {
                return Err(ConfigError::McpRoleDisallowed {
                    server: id.clone(),
                    role,
                    policy_version: policy.version.0,
                });
            }
            continue;
        }

        if access_tier > max_tier {
            if explicit {
                return Err(ConfigError::McpAccessModeDisallowed {
                    server: id.clone(),
                    server_tier: access_tier,
                    max_tier,
                });
            }
            continue;
        }

        let transport = match host_cfg {
            Some(HostMcpServerConfig::Stdio {
                bin,
                args,
                runtime_ro_dirs,
            }) => {
                if !policy.mcp.allow_stdio_servers {
                    return Err(ConfigError::McpStdioDisallowed {
                        server: id.clone(),
                        policy_version: policy.version.0,
                    });
                }
                validate_mcp_stdio_bin(id, bin)?;
                extra_ro_dirs.extend(runtime_ro_dirs.iter().cloned());
                ResolvedMcpTransport::Stdio {
                    bin: bin.clone(),
                    args: args.clone(),
                }
            }
            Some(HostMcpServerConfig::Http {
                url,
                auth_scheme,
                has_local_token,
            }) => {
                let raw_url = url
                    .as_deref()
                    .or(policy_url)
                    .ok_or_else(|| ConfigError::McpMissingUrl { server: id.clone() })?;
                let validated_url =
                    validate_mcp_url(id, raw_url, &policy.mcp.allowed_upstreams, policy.version)?;
                let api_key_source = if *has_local_token {
                    ApiKeySource::HostLocal
                } else if let Some(key_ref) = api_key_ref {
                    ApiKeySource::AdminSecretRef { key_ref }
                } else {
                    ApiKeySource::None
                };
                let identity =
                    if policy.mcp.require_upstream_mtls || validated_url.starts_with("https://") {
                        Some(host.identity.clone())
                    } else {
                        None
                    };
                let resolved_auth = auth_scheme
                    .clone()
                    .or(policy_auth)
                    .unwrap_or(McpAuthScheme::Bearer);
                if let McpAuthScheme::RawHeader { ref name } = resolved_auth {
                    validate_header_name(name, policy.version)?;
                }
                ResolvedMcpTransport::Http {
                    url: validated_url,
                    require_mtls: policy.mcp.require_upstream_mtls,
                    identity,
                    auth_scheme: resolved_auth,
                    api_key_source,
                }
            }
            None => {
                let raw_url = policy_url.ok_or_else(|| ConfigError::McpMissingTransport {
                    server: id.clone(),
                    hostname: host.hostname.clone(),
                })?;
                let validated_url =
                    validate_mcp_url(id, raw_url, &policy.mcp.allowed_upstreams, policy.version)?;
                let api_key_source = match api_key_ref {
                    Some(key_ref) => ApiKeySource::AdminSecretRef { key_ref },
                    None => ApiKeySource::None,
                };
                let identity =
                    if policy.mcp.require_upstream_mtls || validated_url.starts_with("https://") {
                        Some(host.identity.clone())
                    } else {
                        None
                    };
                let resolved_auth = policy_auth.unwrap_or(McpAuthScheme::Bearer);
                if let McpAuthScheme::RawHeader { ref name } = resolved_auth {
                    validate_header_name(name, policy.version)?;
                }
                ResolvedMcpTransport::Http {
                    url: validated_url,
                    require_mtls: policy.mcp.require_upstream_mtls,
                    identity,
                    auth_scheme: resolved_auth,
                    api_key_source,
                }
            }
        };

        resolved.push(ResolvedMcpServer {
            id: id.clone(),
            access_tier,
            allowed_tools,
            transport,
        });
    }

    Ok((resolved, extra_ro_dirs))
}

fn validate_mcp_stdio_bin(server: &McpServerId, bin: &Path) -> Result<(), ConfigError> {
    if !bin.is_absolute() {
        return Err(ConfigError::InvalidMcpBin {
            server: server.clone(),
            path: bin.to_path_buf(),
            reason: "binary path must be absolute",
        });
    }
    if bin
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(ConfigError::InvalidMcpBin {
            server: server.clone(),
            path: bin.to_path_buf(),
            reason: "binary path must be normalized without '.' or '..' segments",
        });
    }
    Ok(())
}

fn validate_mcp_url(
    server: &McpServerId,
    raw_url: &str,
    allowed: &BTreeSet<AllowedUpstream>,
    policy_version: PolicyVersion,
) -> Result<String, ConfigError> {
    // Reuse the exact same IPv4/scheme/host/port parser as model upstreams.
    validate_upstream_url(&ModelId(server.0.clone()), raw_url, allowed, policy_version).map_err(
        |err| match err {
            ConfigError::InvalidUpstreamUrl { url, reason, .. } => ConfigError::InvalidMcpUrl {
                server: server.clone(),
                url,
                reason,
            },
            ConfigError::UpstreamNotAllowed {
                url,
                policy_version,
                ..
            } => ConfigError::McpUpstreamNotAllowed {
                server: server.clone(),
                url,
                policy_version,
            },
            other => other,
        },
    )
}

fn validate_runtime_ro_dirs(
    dirs: &[PathBuf],
    pfx_path: &Path,
) -> Result<Vec<PathBuf>, ConfigError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(dirs.len());

    for dir in dirs {
        if !dir.is_absolute() {
            return Err(ConfigError::InvalidRuntimeDir {
                path: dir.clone(),
                reason: "path must be absolute",
            });
        }
        if dir
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(ConfigError::InvalidRuntimeDir {
                path: dir.clone(),
                reason: "path must be normalized without '.' or '..' segments",
            });
        }
        if dir == Path::new("/") || dir == Path::new("/home") || dir.starts_with("/root") {
            return Err(ConfigError::InvalidRuntimeDir {
                path: dir.clone(),
                reason: "mounting '/', '/home', or '/root' as a runtime dir is forbidden",
            });
        }
        if pfx_path.starts_with(dir) {
            return Err(ConfigError::InvalidRuntimeDir {
                path: dir.clone(),
                reason: "runtime_ro_dir must not expose host mTLS identity file",
            });
        }
        if let Ok(rel) = dir.strip_prefix("/home") {
            let mut comps = rel.components();
            if comps.next().is_some() {
                match comps.next() {
                    None => {
                        return Err(ConfigError::InvalidRuntimeDir {
                            path: dir.clone(),
                            reason: "mounting a user's home directory directly as a runtime dir is forbidden",
                        });
                    }
                    Some(Component::Normal(sub))
                        if FORBIDDEN_HOME_SUBDIRS
                            .iter()
                            .any(|&f| sub == std::ffi::OsStr::new(f)) =>
                    {
                        return Err(ConfigError::InvalidRuntimeDir {
                            path: dir.clone(),
                            reason: "mounting sensitive credential/config directories under home is forbidden",
                        });
                    }
                    _ => {}
                }
            }
        }
        if seen.insert(dir.clone()) {
            out.push(dir.clone());
        }
    }

    Ok(out)
}

/// Validates every extra mount against workspace guardrails, rejects duplicate paths
/// (including collisions with `problem_dir`), and monotonically caps each mount's
/// access mode by `max_fs_access` so Planners, Auditors, and ReadOnly Workers never
/// inherit a writable bind mount.
fn resolve_additional_mounts(
    problem_dir: &Path,
    username: &str,
    requested: &[ExtraMount],
    max_fs_access: FsAccessMode,
) -> Result<Vec<ExtraMount>, ConfigError> {
    let mut seen = BTreeSet::from([problem_dir.to_path_buf()]);
    let mut resolved = Vec::with_capacity(requested.len());

    for mount in requested {
        validate_mount_dir(&mount.path, username)?;

        if !seen.insert(mount.path.clone()) {
            return Err(ConfigError::DuplicateMountPath {
                path: mount.path.clone(),
            });
        }

        resolved.push(ExtraMount {
            path: mount.path.clone(),
            access: mount.access.min(max_fs_access),
        });
    }

    Ok(resolved)
}

fn resolve_rlimits(
    policy_version: PolicyVersion,
    policy: &RLimitPolicy,
    host_cap: RLimitOverride,
    problem_req: RLimitOverride,
) -> Result<ResolvedRLimits, ConfigError> {
    Ok(ResolvedRLimits {
        max_memory_bytes: resolve_rlimit_field(
            "rlimits.max_memory_bytes",
            policy_version,
            &policy.max_memory_bytes,
            problem_req.max_memory_bytes,
            host_cap.max_memory_bytes,
        )?,
        max_cpu_secs: resolve_rlimit_field(
            "rlimits.max_cpu_secs",
            policy_version,
            &policy.max_cpu_secs,
            problem_req.max_cpu_secs,
            host_cap.max_cpu_secs,
        )?,
        max_open_files: resolve_rlimit_field(
            "rlimits.max_open_files",
            policy_version,
            &policy.max_open_files,
            problem_req.max_open_files,
            host_cap.max_open_files,
        )?,
        max_processes: resolve_rlimit_field(
            "rlimits.max_processes",
            policy_version,
            &policy.max_processes,
            problem_req.max_processes,
            host_cap.max_processes,
        )?,
    })
}

fn resolve_rlimit_field(
    field: &'static str,
    policy_version: PolicyVersion,
    rule: &PolicyScalar<u64>,
    problem_req: Option<u64>,
    host_cap: Option<u64>,
) -> Result<u64, ConfigError> {
    let resolved = resolve_scalar(field, policy_version, rule, problem_req)?;

    let Some(cap) = host_cap else {
        return Ok(resolved);
    };

    if resolved <= cap {
        return Ok(resolved);
    }

    if problem_req.is_some() {
        return Err(ConfigError::ExceedsHostCap {
            field,
            requested: resolved,
            host_cap: cap,
        });
    }

    match rule {
        PolicyScalar::Locked { value } => Err(ConfigError::HostCapConflictsWithPolicy {
            field,
            host_cap: cap.to_string(),
            policy_floor: value.to_string(),
            policy_version: policy_version.0,
        }),
        PolicyScalar::Bounded { min: Some(lo), .. } if cap < *lo => {
            Err(ConfigError::HostCapConflictsWithPolicy {
                field,
                host_cap: cap.to_string(),
                policy_floor: lo.to_string(),
                policy_version: policy_version.0,
            })
        }
        PolicyScalar::Bounded { .. } | PolicyScalar::Default { .. } => Ok(cap),
    }
}

struct ResolvedModelMeta<'a> {
    upstream: ResolvedUpstream,
    description: String,
    fs_policy: &'a PolicyScalar<FsAccessMode>,
    host_fs_cap: Option<FsAccessMode>,
}

fn resolve_model_for_role<'a>(
    policy: &'a AdminPolicy,
    host: &HostProfile,
    model: &ModelId,
    role: AgentRole,
) -> Result<ResolvedModelMeta<'a>, ConfigError> {
    let host_model: Option<&HostModelConfig> = host.models.get(model);
    let policy_model: Option<&ModelSpec> = policy.models.models.get(model);

    let (fs_policy, policy_base_url, policy_tls_server_name, policy_desc, api_key_ref) =
        match policy_model {
            Some(spec) => {
                if !spec.enabled {
                    return Err(ConfigError::ModelDisabled {
                        model: model.clone(),
                        policy_version: policy.version.0,
                    });
                }
                let permitted_roles = match &spec.allowed_roles {
                    PolicySet::SubsetOf { default, allowed } => {
                        if !default.is_subset(allowed) {
                            return Err(ConfigError::InvalidPolicyBounds {
                                field: "models.allowed_roles",
                                policy_version: policy.version.0,
                            });
                        }
                        allowed.clone()
                    }
                    other => resolve_set("models.allowed_roles", policy.version, other, None)?,
                };
                if !permitted_roles.contains(&role) {
                    return Err(ConfigError::ModelRoleDisallowed {
                        model: model.clone(),
                        role,
                        policy_version: policy.version.0,
                    });
                }
                (
                    &spec.fs_access_mode,
                    spec.base_url.as_deref(),
                    spec.tls_server_name.as_deref(),
                    spec.description.as_str(),
                    spec.api_key_ref.clone(),
                )
            }
            None => {
                if !policy.models.unlisted_allowed {
                    return Err(ConfigError::UnlistedModelDisallowed {
                        model: model.clone(),
                        policy_version: policy.version.0,
                    });
                }
                (&policy.models.unlisted_fs_access_mode, None, None, "", None)
            }
        };

    let raw_url = host_model
        .and_then(|m| m.base_url.as_deref())
        .or(policy_base_url)
        .unwrap_or(policy.models.default_base_url.as_str());

    let base_url = validate_upstream_url(
        model,
        raw_url,
        &policy.models.allowed_upstreams,
        policy.version,
    )?;

    let raw_tls_server_name = host_model
        .and_then(|m| m.tls_server_name.as_deref())
        .or(policy_tls_server_name)
        .or(policy.models.default_tls_server_name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let tls_server_name = match raw_tls_server_name {
        Some(name) => Some(validate_tls_server_name(model, name)?),
        None => None,
    };

    let api_key_source = if host_model.is_some_and(|m| m.has_local_api_key) {
        ApiKeySource::HostLocal
    } else if let Some(key_ref) = api_key_ref {
        ApiKeySource::AdminSecretRef { key_ref }
    } else {
        ApiKeySource::None
    };

    let identity = if policy.models.require_upstream_mtls || base_url.starts_with("https://") {
        Some(host.identity.clone())
    } else {
        None
    };

    let description = host_model
        .and_then(|m| m.description.clone())
        .unwrap_or_else(|| policy_desc.to_string());

    Ok(ResolvedModelMeta {
        upstream: ResolvedUpstream {
            base_url,
            tls_server_name,
            require_mtls: policy.models.require_upstream_mtls,
            identity,
            api_key_source,
        },
        description,
        fs_policy,
        host_fs_cap: host_model.and_then(|m| m.max_fs_access_mode),
    })
}

fn validate_tls_server_name(model: &ModelId, raw: &str) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains(':')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(ConfigError::InvalidUpstreamUrl {
            model: model.clone(),
            url: raw.to_string(),
            reason: "tls_server_name must be a bare hostname or IPv4 address",
        });
    }
    match Host::parse(trimmed) {
        Ok(Host::Domain(d)) => Ok(d.to_ascii_lowercase()),
        Ok(Host::Ipv4(ip)) => Ok(ip.to_string()),
        Ok(Host::Ipv6(_)) => Err(ConfigError::InvalidUpstreamUrl {
            model: model.clone(),
            url: raw.to_string(),
            reason: "IPv6 tls_server_name is disallowed (IPv4-only policy)",
        }),
        Err(_) => Err(ConfigError::InvalidUpstreamUrl {
            model: model.clone(),
            url: raw.to_string(),
            reason: "invalid tls_server_name",
        }),
    }
}

fn worker_fs_ceiling(
    policy_version: PolicyVersion,
    rule: &PolicyScalar<FsAccessMode>,
    host_cap: Option<FsAccessMode>,
) -> Result<FsAccessMode, ConfigError> {
    let policy_max = match rule {
        PolicyScalar::Locked { value } => *value,
        PolicyScalar::Bounded { default, min, max } => {
            let lo = min.unwrap_or(FsAccessMode::ReadOnly);
            let hi = max.unwrap_or(FsAccessMode::ReadWrite);
            if lo > hi || *default < lo || *default > hi {
                return Err(ConfigError::InvalidPolicyBounds {
                    field: "models.fs_access_mode",
                    policy_version: policy_version.0,
                });
            }
            hi
        }
        PolicyScalar::Default { .. } => FsAccessMode::ReadWrite,
    };

    Ok(match host_cap {
        Some(cap) => policy_max.min(cap),
        None => policy_max,
    })
}

fn resolve_worker_fs_access(
    model: &ModelId,
    policy_version: PolicyVersion,
    rule: &PolicyScalar<FsAccessMode>,
    host_cap: Option<FsAccessMode>,
    requested: FsAccessMode,
) -> Result<FsAccessMode, ConfigError> {
    let max_allowed = worker_fs_ceiling(policy_version, rule, host_cap)?;

    if requested > max_allowed {
        return Err(ConfigError::FsAccessExceedsLimit {
            model: model.clone(),
            requested,
            max_allowed,
            policy_version: policy_version.0,
        });
    }

    Ok(requested)
}

fn resolve_available_worker_models(
    policy: &AdminPolicy,
    host: &HostProfile,
    problem: &ProblemSpec,
) -> Result<Vec<AvailableWorkerModel>, ConfigError> {
    let explicitly_requested = problem
        .worker
        .as_ref()
        .and_then(|w| w.models.as_ref())
        .is_some();
    let pool = allowed_worker_model_pool(policy, host, problem)?;

    let mut available = Vec::new();
    for model in pool {
        match resolve_model_for_role(policy, host, &model, AgentRole::Worker) {
            Ok(meta) => {
                let max_fs = worker_fs_ceiling(policy.version, meta.fs_policy, meta.host_fs_cap)?;
                available.push(AvailableWorkerModel {
                    model,
                    description: meta.description,
                    max_fs_access_mode: max_fs,
                });
            }
            Err(err) if explicitly_requested => return Err(err),
            Err(
                ConfigError::ModelDisabled { .. }
                | ConfigError::UnlistedModelDisallowed { .. }
                | ConfigError::ModelRoleDisallowed { .. },
            ) => continue,
            Err(err) => return Err(err),
        }
    }

    if available.is_empty() {
        return Err(ConfigError::NoAvailableWorkerModels {
            policy_version: policy.version.0,
        });
    }

    Ok(available)
}

fn upstream_rule_matches(rule: &AllowedUpstream, scheme: &str, host: &str, port: u16) -> bool {
    let scheme_ok = match rule.scheme {
        AllowedScheme::HttpsOnly => scheme == "https",
        AllowedScheme::HttpOrHttps => scheme == "http" || scheme == "https",
    };
    if !scheme_ok {
        return false;
    }

    if !rule.host.eq_ignore_ascii_case(host) {
        return false;
    }

    match rule.port {
        PortRule::Any => true,
        PortRule::Exact { port: expected } => port == expected,
        PortRule::Range { min, max } => port >= min && port <= max,
    }
}

fn host_worker_model_pool(policy: &AdminPolicy, host: &HostProfile) -> BTreeSet<ModelId> {
    let mut pool = host.worker.models.clone();
    if host.worker.inherit_policy_models {
        for (id, spec) in &policy.models.models {
            if !spec.enabled {
                continue;
            }
            let role_ok = match &spec.allowed_roles {
                PolicySet::SubsetOf { default, allowed } => {
                    default.is_subset(allowed) && allowed.contains(&AgentRole::Worker)
                }
                other => resolve_set("models.allowed_roles", policy.version, other, None)
                    .is_ok_and(|roles| roles.contains(&AgentRole::Worker)),
            };
            if role_ok {
                pool.insert(id.clone());
            }
        }
    }
    pool
}

fn allowed_worker_model_pool(
    policy: &AdminPolicy,
    host: &HostProfile,
    problem: &ProblemSpec,
) -> Result<BTreeSet<ModelId>, ConfigError> {
    let host_pool = host_worker_model_pool(policy, host);
    match problem.worker.as_ref().and_then(|w| w.models.as_ref()) {
        Some(requested) => {
            for model in requested {
                if !host_pool.contains(model) {
                    return Err(ConfigError::WorkerModelNotOnHost {
                        model: model.clone(),
                    });
                }
            }
            Ok(requested.clone())
        }
        None => Ok(host_pool),
    }
}

fn validate_access_identities(
    field: &'static str,
    policy_version: PolicyVersion,
    rule: &PolicySet<String>,
) -> Result<(), ConfigError> {
    let check = |set: &BTreeSet<String>| -> Result<(), ConfigError> {
        for id in set {
            if id.is_empty()
                || id != id.trim()
                || id.chars().any(|c| c.is_ascii_uppercase() || c.is_control())
            {
                return Err(ConfigError::InvalidPolicyBounds {
                    field,
                    policy_version: policy_version.0,
                });
            }
        }
        Ok(())
    };

    match rule {
        PolicySet::Locked { values } => check(values),
        PolicySet::SubsetOf { default, allowed } => {
            check(default)?;
            check(allowed)
        }
        PolicySet::SupersetOf { default, required } => {
            check(default)?;
            check(required)
        }
    }
}

fn resolve_max_context_size(policy: &AdminPolicy, host: &HostProfile, model: &ModelId) -> u64 {
    let host_cap = host
        .models
        .get(model)
        .and_then(|m| m.max_context_size)
        .filter(|&n| n > 0);
    match (policy.models.models.get(model), host_cap) {
        (Some(spec), Some(cap)) => spec.max_context_size.min(cap),
        (Some(spec), None) => spec.max_context_size,
        (None, Some(cap)) => cap,
        (None, None) => DEFAULT_MAX_CONTEXT_SIZE,
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::host::{
        IdentityProfile, MultiModelAgentConfig, SandboxCapabilities, SandboxProfile,
        SingleModelAgentConfig,
    };
    use crate::config::policy::{AccessPolicy, AuditPolicy, ModelsPolicy, ProblemPolicy};
    use crate::config::primitives::{SecretReference, ToolCategory};
    use crate::config::turns::{AuditorSpec, PlannerSpec, WorkerSpec};

    fn sample_policy() -> AdminPolicy {
        let mut models = BTreeMap::new();
        models.insert(
            ModelId("claude-opus".into()),
            ModelSpec {
                enabled: true,
                allowed_roles: PolicySet::Locked {
                    values: BTreeSet::from([
                        AgentRole::Planner,
                        AgentRole::Worker,
                        AgentRole::Auditor,
                    ]),
                },
                description: "Primary reasoning model".into(),
                max_context_size: 128_000,
                fs_access_mode: PolicyScalar::Bounded {
                    default: FsAccessMode::ReadOnly,
                    min: None,
                    max: Some(FsAccessMode::ReadWrite),
                },
                base_url: None,
                tls_server_name: None,
                api_key_ref: Some(SecretReference("CORP_CLAUDE_KEY".into())),
            },
        );
        models.insert(
            ModelId("fast-ro-model".into()),
            ModelSpec {
                enabled: true,
                allowed_roles: PolicySet::Locked {
                    values: BTreeSet::from([AgentRole::Worker]),
                },
                description: "Fast read-only analysis model".into(),
                max_context_size: 128_000,
                fs_access_mode: PolicyScalar::Locked {
                    value: FsAccessMode::ReadOnly,
                },
                base_url: None,
                tls_server_name: None,
                api_key_ref: None,
            },
        );

        AdminPolicy {
            version: PolicyVersion(10),
            models: ModelsPolicy {
                default_base_url: "https://api.official.corporate.com/v1".into(),
                default_tls_server_name: None,
                allowed_upstreams: BTreeSet::from([
                    AllowedUpstream {
                        scheme: AllowedScheme::HttpsOnly,
                        host: "api.official.corporate.com".into(),
                        port: PortRule::Exact { port: 443 },
                    },
                    AllowedUpstream {
                        scheme: AllowedScheme::HttpOrHttps,
                        host: "127.0.0.1".into(),
                        port: PortRule::Any,
                    },
                    AllowedUpstream {
                        scheme: AllowedScheme::HttpOrHttps,
                        host: "localhost".into(),
                        port: PortRule::Any,
                    },
                ]),
                require_upstream_mtls: true,
                models,
                unlisted_allowed: false,
                unlisted_fs_access_mode: PolicyScalar::Locked {
                    value: FsAccessMode::ReadOnly,
                },
            },
            audit: AuditPolicy {
                on_task_proposed: PolicyToggle::Locked { value: true },
                on_worker_tool: PolicyToggle::Default { value: true },
                reviewed_tools: PolicySet::SupersetOf {
                    default: BTreeSet::from([
                        ToolCategory::ShellExec,
                        ToolCategory::FileWrite,
                        ToolCategory::FileDelete,
                    ]),
                    required: BTreeSet::from([ToolCategory::ShellExec, ToolCategory::FileDelete]),
                },
                fail_closed_on_error: true,
            },
            rlimits: RLimitPolicy {
                max_memory_bytes: PolicyScalar::Bounded {
                    default: 4 * 1024 * 1024 * 1024,
                    min: Some(512 * 1024 * 1024),
                    max: Some(8 * 1024 * 1024 * 1024),
                },
                max_cpu_secs: PolicyScalar::Bounded {
                    default: 300,
                    min: Some(30),
                    max: Some(600),
                },
                max_open_files: PolicyScalar::Default { value: 1024 },
                max_processes: PolicyScalar::Locked { value: 256 },
            },
            problems: ProblemPolicy {
                max_planner_turns: PolicyScalar::Bounded {
                    default: 25,
                    min: Some(1),
                    max: Some(50),
                },
                max_parallel_workers: PolicyScalar::Bounded {
                    default: 4,
                    min: Some(1),
                    max: Some(8),
                },
                task_timeout_secs: PolicyScalar::Bounded {
                    default: 600,
                    min: Some(30),
                    max: Some(1800),
                },
            },
            mcp: crate::config::policy::McpPolicy {
                allowed_upstreams: BTreeSet::from([AllowedUpstream {
                    scheme: AllowedScheme::HttpsOnly,
                    host: "mcp.official.corporate.com".into(),
                    port: PortRule::Exact { port: 443 },
                }]),
                require_upstream_mtls: true,
                allow_stdio_servers: true,
                unlisted_allowed: false,
                unlisted_access_tier: McpAccessMode::Mutating,
                unlisted_allowed_roles: BTreeSet::from([AgentRole::Worker]),
                servers: BTreeMap::from([
                    (
                        McpServerId("docs-ro".into()),
                        crate::config::policy::McpServerPolicy {
                            enabled: true,
                            allowed_roles: BTreeSet::from([AgentRole::Planner, AgentRole::Worker]),
                            access_tier: McpAccessMode::ReadOnly,
                            url: Some("https://mcp.official.corporate.com/docs".into()),
                            auth_scheme: Some(McpAuthScheme::Bearer),
                            allowed_tools: None,
                            api_key_ref: None,
                        },
                    ),
                    (
                        McpServerId("jira-rw".into()),
                        crate::config::policy::McpServerPolicy {
                            enabled: true,
                            allowed_roles: BTreeSet::from([AgentRole::Worker]),
                            access_tier: McpAccessMode::Mutating,
                            url: Some("https://mcp.official.corporate.com/jira".into()),
                            auth_scheme: Some(McpAuthScheme::RawHeader {
                                name: "X-Jira-Token".into(),
                            }),
                            allowed_tools: Some(BTreeSet::from(["create_issue".into()])),
                            api_key_ref: None,
                        },
                    ),
                ]),
            },
            access: AccessPolicy {
                allowed_users: PolicySet::SupersetOf {
                    default: BTreeSet::from(["admin@localhost".into()]),
                    required: BTreeSet::new(),
                },
                admin_users: PolicySet::SupersetOf {
                    default: BTreeSet::from(["admin@localhost".into()]),
                    required: BTreeSet::new(),
                },
            },
        }
    }

    fn sample_host() -> HostProfile {
        let mut harnesses = BTreeMap::new();
        harnesses.insert(
            HarnessKind::Claude,
            HarnessHostConfig {
                bin: PathBuf::from("/usr/local/bin/claude"),
                runtime_ro_dirs: vec![PathBuf::from("/opt/nvm/versions/node/v22")],
            },
        );
        harnesses.insert(
            HarnessKind::Codex,
            HarnessHostConfig {
                bin: PathBuf::from("/usr/local/bin/codex"),
                runtime_ro_dirs: vec![],
            },
        );

        let mut models = BTreeMap::new();
        models.insert(
            ModelId("claude-opus".into()),
            HostModelConfig {
                description: None,
                max_context_size: None,
                max_fs_access_mode: None,
                base_url: None,
                tls_server_name: None,
                has_local_api_key: false,
            },
        );
        models.insert(
            ModelId("fast-ro-model".into()),
            HostModelConfig {
                description: None,
                max_context_size: None,
                max_fs_access_mode: None,
                base_url: Some("http://127.0.0.1:11434/v1".into()),
                tls_server_name: None,
                has_local_api_key: true,
            },
        );

        HostProfile {
            username: "analyst".into(),
            hostname: "workstation-01".into(),
            identity: IdentityProfile {
                ca_bundle_path: PathBuf::from("/etc/ssl/corp-ca.pem"),
                pfx_path: PathBuf::from("/home/analyst/.swarm/client.pfx"),
            },
            harnesses,
            planner: SingleModelAgentConfig {
                model: Some(ModelId("claude-opus".into())),
                harness: HarnessKind::Claude,
            },
            worker: MultiModelAgentConfig {
                models: BTreeSet::from([
                    ModelId("claude-opus".into()),
                    ModelId("fast-ro-model".into()),
                ]),
                harness: HarnessKind::Codex,
                inherit_policy_models: false,
            },
            auditor: SingleModelAgentConfig {
                model: Some(ModelId("claude-opus".into())),
                harness: HarnessKind::Claude,
            },
            sandbox: SandboxProfile {
                bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
                bwrap_version_raw: "bubblewrap 0.8.0".into(),
                pasta_bin: PathBuf::from("/usr/bin/pasta"),
                pasta_version_raw: "pasta 2024_12_11.09478d5".into(),
                capabilities: SandboxCapabilities {
                    bwrap_clearenv: true,
                    bwrap_die_with_parent: true,
                    user_namespaces_enabled: true,
                },
                default_scratch_dir: PathBuf::from("/var/tmp/swarm-scratch"),
            },
            models,
            local_rlimits_cap: None,
            mcps: BTreeMap::new(),
        }
    }

    fn sample_problem() -> ProblemSpec {
        ProblemSpec {
            statement: "Audit parser edge cases".into(),
            problem_dir: PathBuf::from("/home/analyst/repos/target-app"),
            agent_root_directory: None,
            scratch_directory: None,
            additional_mounts: vec![],
            planner: None,
            worker: None,
            auditor: None,
            max_planner_turns: None,
            max_parallel_workers: None,
            task_timeout_secs: None,
            rlimits: RLimitOverride::default(),
            env: BTreeMap::new(),
            mcp_servers: BTreeSet::new(),
        }
    }

    fn hash() -> HostProfileHash {
        HostProfileHash("sha256:deadbeef".into())
    }

    #[test]
    fn planner_sets_harness_agnostic_capabilities_and_inherits_runtime_dirs() {
        let policy = sample_policy();
        let host = sample_host();
        let problem = sample_problem();

        let eff = resolve_planner_config(&policy, &host, hash(), &problem).unwrap();
        assert_eq!(
            eff.capabilities(),
            PlannerCapabilities {
                read_workspace: true,
                spawn_subagents: true,
                emit_tasks: true,
                message_user: true,
            }
        );
        assert_eq!(
            eff.sandbox().runtime_ro_dirs,
            vec![PathBuf::from("/opt/nvm/versions/node/v22")]
        );
        assert_eq!(eff.available_worker_models().len(), 2);
    }

    #[test]
    fn extra_mounts_clamp_monotonically_by_role_and_task_access() {
        let policy = sample_policy();
        let host = sample_host();
        let mut problem = sample_problem();
        problem.additional_mounts = vec![
            ExtraMount {
                path: PathBuf::from("/home/analyst/repos/shared-lib"),
                access: FsAccessMode::ReadWrite,
            },
            ExtraMount {
                path: PathBuf::from("/mnt/nfs/specs/rfc-docs"),
                access: FsAccessMode::ReadOnly,
            },
        ];

        // Planner & Auditor clamp every ExtraMount to ReadOnly
        let planner = resolve_planner_config(&policy, &host, hash(), &problem).unwrap();
        assert!(
            planner
                .sandbox()
                .additional_mounts
                .iter()
                .all(|m| m.access == FsAccessMode::ReadOnly)
        );

        let auditor = resolve_auditor_config(&policy, &host, hash(), &problem).unwrap();
        assert!(
            auditor
                .sandbox()
                .additional_mounts
                .iter()
                .all(|m| m.access == FsAccessMode::ReadOnly)
        );

        // ReadOnly Worker task also clamps the ReadWrite mount down to ReadOnly
        let ro_task = TaskSpec {
            role: "analyze".into(),
            instructions: "Inspect shared-lib".into(),
            model: ModelId("fast-ro-model".into()),
            requested_fs_access_mode: FsAccessMode::ReadOnly,
            timeout_secs: None,
            mcps: None,
        };
        let ro_worker = resolve_worker_config(&policy, &host, hash(), &problem, &ro_task).unwrap();
        assert!(
            ro_worker
                .sandbox()
                .additional_mounts
                .iter()
                .all(|m| m.access == FsAccessMode::ReadOnly)
        );

        // ReadWrite Worker task preserves ReadWrite on shared-lib AND keeps rfc-docs ReadOnly
        let rw_task = TaskSpec {
            role: "patch".into(),
            instructions: "Update shared-lib".into(),
            model: ModelId("claude-opus".into()),
            requested_fs_access_mode: FsAccessMode::ReadWrite,
            timeout_secs: None,
            mcps: None,
        };
        let rw_worker = resolve_worker_config(&policy, &host, hash(), &problem, &rw_task).unwrap();
        assert_eq!(
            rw_worker.sandbox().additional_mounts,
            vec![
                ExtraMount {
                    path: PathBuf::from("/home/analyst/repos/shared-lib"),
                    access: FsAccessMode::ReadWrite,
                },
                ExtraMount {
                    path: PathBuf::from("/mnt/nfs/specs/rfc-docs"),
                    access: FsAccessMode::ReadOnly,
                },
            ]
        );
    }

    #[test]
    fn extra_mounts_reject_forbidden_and_duplicate_paths() {
        let policy = sample_policy();
        let host = sample_host();

        // Rejects mounting analyst home directory via additional_mounts
        let mut bad_home = sample_problem();
        bad_home.additional_mounts = vec![ExtraMount {
            path: PathBuf::from("/home/analyst"),
            access: FsAccessMode::ReadOnly,
        }];
        assert!(matches!(
            resolve_planner_config(&policy, &host, hash(), &bad_home),
            Err(ConfigError::ForbiddenMountDir { .. })
        ));

        // Rejects colliding with problem_dir
        let mut collides = sample_problem();
        collides.additional_mounts = vec![ExtraMount {
            path: PathBuf::from("/home/analyst/repos/target-app"),
            access: FsAccessMode::ReadOnly,
        }];
        assert_eq!(
            resolve_planner_config(&policy, &host, hash(), &collides),
            Err(ConfigError::DuplicateMountPath {
                path: PathBuf::from("/home/analyst/repos/target-app"),
            })
        );

        // Rejects duplicate entries inside additional_mounts
        let mut dup = sample_problem();
        dup.additional_mounts = vec![
            ExtraMount {
                path: PathBuf::from("/home/analyst/repos/lib"),
                access: FsAccessMode::ReadOnly,
            },
            ExtraMount {
                path: PathBuf::from("/home/analyst/repos/lib"),
                access: FsAccessMode::ReadWrite,
            },
        ];
        assert_eq!(
            resolve_planner_config(&policy, &host, hash(), &dup),
            Err(ConfigError::DuplicateMountPath {
                path: PathBuf::from("/home/analyst/repos/lib"),
            })
        );
    }

    #[test]
    fn runtime_ro_dirs_rejects_root_and_relative_paths() {
        let policy = sample_policy();
        let mut host = sample_host();
        host.harnesses
            .get_mut(&HarnessKind::Claude)
            .unwrap()
            .runtime_ro_dirs = vec![PathBuf::from("/")];

        let err = resolve_planner_config(&policy, &host, hash(), &sample_problem()).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidRuntimeDir { .. }));
    }

    #[test]
    fn worker_and_auditor_resolve_typed_tool_categories() {
        let policy = sample_policy();
        let host = sample_host();
        let problem = sample_problem();

        let auditor = resolve_auditor_config(&policy, &host, hash(), &problem).unwrap();
        assert_eq!(
            auditor.reviewed_tools(),
            &BTreeSet::from([
                ToolCategory::ShellExec,
                ToolCategory::FileWrite,
                ToolCategory::FileDelete,
            ])
        );

        let task = TaskSpec {
            role: "patch".into(),
            instructions: "Fix bug".into(),
            model: ModelId("claude-opus".into()),
            requested_fs_access_mode: FsAccessMode::ReadWrite,
            timeout_secs: Some(300),
            mcps: None,
        };
        let worker = resolve_worker_config(&policy, &host, hash(), &problem, &task).unwrap();
        assert!(
            worker
                .runtime_audit()
                .reviewed_tools
                .contains(&ToolCategory::ShellExec)
        );
        assert!(worker.runtime_audit().fail_closed_on_error);
    }

    #[test]
    fn mid_flight_policy_tightening_rejects_excessive_problem_override() {
        let mut policy = sample_policy();
        let host = sample_host();
        let mut problem = sample_problem();
        problem.rlimits.max_memory_bytes = Some(8 * 1024 * 1024 * 1024);

        assert!(resolve_planner_config(&policy, &host, hash(), &problem).is_ok());

        policy.version = PolicyVersion(11);
        policy.rlimits.max_memory_bytes = PolicyScalar::Bounded {
            default: 2 * 1024 * 1024 * 1024,
            min: Some(512 * 1024 * 1024),
            max: Some(4 * 1024 * 1024 * 1024),
        };

        let err = resolve_planner_config(&policy, &host, hash(), &problem).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::ExceedsMax {
                field: "rlimits.max_memory_bytes",
                policy_version: 11,
                ..
            }
        ));
    }

    #[test]
    fn worker_rejects_read_write_on_read_only_model() {
        let policy = sample_policy();
        let host = sample_host();
        let problem = sample_problem();
        let task = TaskSpec {
            role: "refactor".into(),
            instructions: "Edit main.rs".into(),
            model: ModelId("fast-ro-model".into()),
            requested_fs_access_mode: FsAccessMode::ReadWrite,
            timeout_secs: None,
            mcps: None,
        };

        let err = resolve_worker_config(&policy, &host, hash(), &problem, &task).unwrap_err();
        assert_eq!(
            err,
            ConfigError::FsAccessExceedsLimit {
                model: ModelId("fast-ro-model".into()),
                requested: FsAccessMode::ReadWrite,
                max_allowed: FsAccessMode::ReadOnly,
                policy_version: 10,
            }
        );
    }

    #[test]
    fn upstream_url_validation_enforces_scheme_host_port_and_ipv4() {
        let policy = sample_policy();
        let allowed = &policy.models.allowed_upstreams;
        let model = ModelId("m".into());

        assert!(
            validate_upstream_url(
                &model,
                "https://api.official.corporate.com/v1/messages",
                allowed,
                policy.version
            )
            .is_ok()
        );
        assert!(
            validate_upstream_url(&model, "http://127.0.0.1:9999/v1", allowed, policy.version)
                .is_ok()
        );

        for rejected in [
            "http://api.official.corporate.com/v1",
            "https://api.official.corporate.com:8443/v1",
            "https://api.official.corporate.com.attacker.test/v1",
            "http://[::1]:8080/v1",
            "https://user:pass@api.official.corporate.com/v1",
        ] {
            assert!(
                validate_upstream_url(&model, rejected, allowed, policy.version).is_err(),
                "expected {rejected} to fail"
            );
        }
    }

    #[test]
    fn reserved_env_vars_are_rejected_case_insensitively() {
        for bad in ["SSL_CERT_FILE", "http_proxy", "LD_PRELOAD", "SWARM_TOKEN"] {
            let mut env = BTreeMap::new();
            env.insert(bad.into(), "evil".into());
            assert_eq!(
                validate_env(&env),
                Err(ConfigError::ReservedEnvVar { key: bad.into() })
            );
        }
    }

    #[test]
    fn disabled_worker_model_is_filtered_from_host_defaults_but_fails_when_explicit() {
        let mut policy = sample_policy();
        policy
            .models
            .models
            .get_mut(&ModelId("fast-ro-model".into()))
            .unwrap()
            .enabled = false;

        let host = sample_host();
        let eff = resolve_planner_config(&policy, &host, hash(), &sample_problem()).unwrap();
        assert_eq!(eff.available_worker_models().len(), 1);

        let mut explicit = sample_problem();
        explicit.worker = Some(WorkerSpec {
            models: Some(BTreeSet::from([ModelId("fast-ro-model".into())])),
            harness: None,
        });
        assert_eq!(
            resolve_planner_config(&policy, &host, hash(), &explicit),
            Err(ConfigError::ModelDisabled {
                model: ModelId("fast-ro-model".into()),
                policy_version: 10,
            })
        );
    }

    #[test]
    fn problem_can_override_planner_and_auditor_harnesses() {
        let policy = sample_policy();
        let host = sample_host();
        let mut problem = sample_problem();
        problem.planner = Some(PlannerSpec {
            model: Some(ModelId("claude-opus".into())),
            harness: Some(HarnessKind::Codex),
        });
        problem.auditor = Some(AuditorSpec {
            model: Some(ModelId("claude-opus".into())),
            harness: Some(HarnessKind::Claude),
        });

        let planner = resolve_planner_config(&policy, &host, hash(), &problem).unwrap();
        assert_eq!(planner.harness().kind, HarnessKind::Codex);
        assert!(planner.sandbox().runtime_ro_dirs.is_empty());

        let auditor = resolve_auditor_config(&policy, &host, hash(), &problem).unwrap();
        assert_eq!(auditor.harness().kind, HarnessKind::Claude);
    }

    #[test]
    fn mcp_servers_filter_for_planner_and_enforce_worker_tier_limits() {
        let policy = sample_policy();
        let host = sample_host();
        let mut problem = sample_problem();
        problem.mcp_servers =
            BTreeSet::from([McpServerId("docs-ro".into()), McpServerId("jira-rw".into())]);

        // Planner inherits only docs-ro (skips Worker-only Mutating jira-rw)
        let planner = resolve_planner_config(&policy, &host, hash(), &problem).unwrap();
        assert_eq!(planner.sandbox().mcp_servers.len(), 1);
        assert_eq!(
            planner.sandbox().mcp_servers[0].id,
            McpServerId("docs-ro".into())
        );

        // ReadWrite Worker gets both centrally published HTTP MCP servers
        let rw_task = TaskSpec {
            role: "engineer".into(),
            instructions: "Update ticket".into(),
            model: ModelId("claude-opus".into()),
            requested_fs_access_mode: FsAccessMode::ReadWrite,
            timeout_secs: None,
            mcps: None,
        };
        let rw_worker = resolve_worker_config(&policy, &host, hash(), &problem, &rw_task).unwrap();
        assert_eq!(rw_worker.sandbox().mcp_servers.len(), 2);

        // ReadOnly Worker explicitly requesting jira-rw fails loudly
        let bad_ro_task = TaskSpec {
            role: "analyst".into(),
            instructions: "Read only".into(),
            model: ModelId("fast-ro-model".into()),
            requested_fs_access_mode: FsAccessMode::ReadOnly,
            timeout_secs: None,
            mcps: Some(BTreeSet::from([McpServerId("jira-rw".into())])),
        };
        let err =
            resolve_worker_config(&policy, &host, hash(), &problem, &bad_ro_task).unwrap_err();
        assert_eq!(
            err,
            ConfigError::McpAccessModeDisallowed {
                server: McpServerId("jira-rw".into()),
                server_tier: McpAccessMode::Mutating,
                max_tier: McpAccessMode::ReadOnly,
            }
        );
    }
}
