use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::{Component, Path, PathBuf},
};

use thiserror::Error;
use url::{Host, Url};

use crate::config::{
    effective::{
        ApiKeySource, AvailableWorkerModel, ConfigProvenance, EffectiveAuditorConfig,
        EffectivePlannerConfig, EffectiveWorkerConfig, PlannerCapabilities, ResolvedHarness,
        ResolvedRLimits, ResolvedSandbox, ResolvedUpstream, ResolvedWorkerAudit,
    },
    host::{HarnessHostConfig, HostModelConfig, HostProfile},
    jobs::{ProblemSpec, TaskSpec},
    policy::{AdminPolicy, ModelSpec, RLimitPolicy},
    primitives::{
        AgentRole, AllowedScheme, AllowedUpstream, ExtraMount, FsAccessMode, HarnessKind,
        HostProfileHash, ModelId, PolicyVersion, PortRule, RLimitOverride, ScalarPolicy, SetPolicy,
        TogglePolicy,
    },
};

/// Environment variable names blocked from `ProblemSpec.env` so user jobs cannot
/// bypass the loopback TLS proxy, hijack dynamic linking, or override harness auth.
const RESERVED_ENV_KEYS: &[&str] = &[
    // TLS trust roots & HTTP proxies
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    // Dynamic linker & loader hijacking
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_DEBUG",
    "GCONV_PATH",
    "IFS",
    // Harness upstream endpoints & credentials
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "OPENAI_BASE_URL",
    "OPENAI_API_KEY",
    "CODEX_API_KEY",
];

const RESERVED_ENV_PREFIXES: &[&str] = &["SWARM_"];

/// System paths rejected as workspace mount targets (`project_directory` or `additional_mounts`).
const FORBIDDEN_SYSTEM_DIRS: &[&str] = &[
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/opt", "/proc", "/root",
    "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var",
];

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

    #[error("duplicate mount path '{}' in additional_mounts (or collides with project_directory)", path.display())]
    DuplicateMountPath { path: PathBuf },

    #[error("harness runtime_ro_dir '{}' is invalid: {reason}", path.display())]
    InvalidRuntimeDir { path: PathBuf, reason: &'static str },
}

// ---------------------------------------------------------------------------
// Public Resolution Entrypoints
// ---------------------------------------------------------------------------

/// Resolves an immutable Planner configuration on problem launch or Planner wake-up.
/// Planners are structurally ReadOnly: both `project_dir` and any `additional_mounts`
/// are clamped to `FsAccessMode::ReadOnly`.
pub fn resolve_planner_config(
    policy: &AdminPolicy,
    host: &HostProfile,
    host_hash: HostProfileHash,
    problem: &ProblemSpec,
) -> Result<EffectivePlannerConfig, ConfigError> {
    validate_mount_dir(&problem.project_directory, &host.username)?;

    let model = problem
        .planner
        .as_ref()
        .and_then(|p| p.model.clone())
        .or_else(|| host.planner.model.clone())
        .ok_or(ConfigError::MissingModelSelection {
            role: AgentRole::Planner,
        })?;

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
        FsAccessMode::ReadOnly,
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
        project_dir: problem.project_directory.clone(),
        model,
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
    validate_mount_dir(&problem.project_directory, &host.username)?;

    let allowed_pool = allowed_worker_model_pool(host, problem)?;
    if !allowed_pool.contains(&task.model) {
        return Err(ConfigError::WorkerModelNotInProblemSet {
            model: task.model.clone(),
        });
    }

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

    let sandbox = resolve_sandbox(
        policy,
        host,
        problem,
        &harness_cfg.runtime_ro_dirs,
        fs_access_mode,
    )?;

    let requested_timeout = task.timeout_secs.or(problem.task_timeout_secs);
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
        project_dir: problem.project_directory.clone(),
        fs_access_mode,
        model: task.model.clone(),
        harness,
        upstream: resolved_model.upstream,
        sandbox,
        timeout_secs,
        runtime_audit,
    })
}

/// Resolves an immutable Auditor configuration for pre-task or runtime Worker audits.
/// Auditors are structurally ReadOnly: `project_dir` and all `additional_mounts`
/// are clamped to `FsAccessMode::ReadOnly`.
pub fn resolve_auditor_config(
    policy: &AdminPolicy,
    host: &HostProfile,
    host_hash: HostProfileHash,
    problem: &ProblemSpec,
) -> Result<EffectiveAuditorConfig, ConfigError> {
    validate_mount_dir(&problem.project_directory, &host.username)?;

    let model = problem
        .auditor
        .as_ref()
        .and_then(|a| a.model.clone())
        .or_else(|| host.auditor.model.clone())
        .ok_or(ConfigError::MissingModelSelection {
            role: AgentRole::Auditor,
        })?;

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
        FsAccessMode::ReadOnly,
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
        project_dir: problem.project_directory.clone(),
        model,
        harness,
        upstream: resolved_model.upstream,
        sandbox,
        timeout_secs,
        reviewed_tools,
        fail_closed_on_error: policy.audit.fail_closed_on_error,
    })
}

// ---------------------------------------------------------------------------
// Policy Evaluators (Option-Preserving)
// ---------------------------------------------------------------------------

pub fn resolve_scalar<T: Copy + Ord + fmt::Debug>(
    field: &'static str,
    policy_version: PolicyVersion,
    rule: &ScalarPolicy<T>,
    requested: Option<T>,
) -> Result<T, ConfigError> {
    match rule {
        ScalarPolicy::Locked { value } => match requested {
            None => Ok(*value),
            Some(req) if req == *value => Ok(*value),
            Some(_) => Err(ConfigError::FieldLocked {
                field,
                policy_version: policy_version.0,
            }),
        },
        ScalarPolicy::Bounded { default, min, max } => {
            if let (Some(lo), Some(hi)) = (min, max)
                && lo > hi {
                    return Err(ConfigError::InvalidPolicyBounds {
                        field,
                        policy_version: policy_version.0,
                    });
                }
            if let Some(lo) = min
                && default < lo {
                    return Err(ConfigError::InvalidPolicyBounds {
                        field,
                        policy_version: policy_version.0,
                    });
                }
            if let Some(hi) = max
                && default > hi {
                    return Err(ConfigError::InvalidPolicyBounds {
                        field,
                        policy_version: policy_version.0,
                    });
                }

            let val = requested.unwrap_or(*default);
            if let Some(lo) = min
                && val < *lo {
                    return Err(ConfigError::BelowMin {
                        field,
                        requested: format!("{val:?}"),
                        min: format!("{lo:?}"),
                        policy_version: policy_version.0,
                    });
                }
            if let Some(hi) = max
                && val > *hi {
                    return Err(ConfigError::ExceedsMax {
                        field,
                        requested: format!("{val:?}"),
                        max: format!("{hi:?}"),
                        policy_version: policy_version.0,
                    });
                }
            Ok(val)
        }
        ScalarPolicy::Default { value } => Ok(requested.unwrap_or(*value)),
    }
}

pub fn resolve_toggle(
    field: &'static str,
    policy_version: PolicyVersion,
    rule: TogglePolicy,
    requested: Option<bool>,
) -> Result<bool, ConfigError> {
    match (rule, requested) {
        (TogglePolicy::Locked { value }, None) => Ok(value),
        (TogglePolicy::Locked { value }, Some(req)) if req == value => Ok(value),
        (TogglePolicy::Locked { .. }, Some(_)) => Err(ConfigError::FieldLocked {
            field,
            policy_version: policy_version.0,
        }),
        (TogglePolicy::Default { value }, None) => Ok(value),
        (TogglePolicy::Default { .. }, Some(req)) => Ok(req),
    }
}

pub fn resolve_set<T: Clone + Ord>(
    field: &'static str,
    policy_version: PolicyVersion,
    rule: &SetPolicy<T>,
    requested: Option<&BTreeSet<T>>,
) -> Result<BTreeSet<T>, ConfigError> {
    match rule {
        SetPolicy::Locked { values } => match requested {
            None => Ok(values.clone()),
            Some(req) if req == values => Ok(values.clone()),
            Some(_) => Err(ConfigError::FieldLocked {
                field,
                policy_version: policy_version.0,
            }),
        },
        SetPolicy::SubsetOf { default, allowed } => {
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
        SetPolicy::SupersetOf { default, required } => {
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

    Ok(raw_url.to_string())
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

// ---------------------------------------------------------------------------
// Internal Helpers: Sandbox, Mounts, RLimits, Models, Guardrails
// ---------------------------------------------------------------------------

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

fn resolve_sandbox(
    policy: &AdminPolicy,
    host: &HostProfile,
    problem: &ProblemSpec,
    harness_runtime_ro_dirs: &[PathBuf],
    max_fs_access: FsAccessMode,
) -> Result<ResolvedSandbox, ConfigError> {
    validate_env(&problem.env)?;

    let runtime_ro_dirs = validate_runtime_ro_dirs(harness_runtime_ro_dirs)?;
    let additional_mounts = resolve_additional_mounts(
        &problem.project_directory,
        &host.username,
        &problem.additional_mounts,
        max_fs_access,
    )?;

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

    Ok(ResolvedSandbox {
        bwrap_bin: host.sandbox.bwrap_bin.clone(),
        pasta_bin: host.sandbox.pasta_bin.clone(),
        capabilities: host.sandbox.capabilities,
        scratch_dir,
        agent_root_dir: problem.agent_root_directory.clone(),
        runtime_ro_dirs,
        additional_mounts,
        rlimits,
        env: problem.env.clone(),
    })
}

fn validate_runtime_ro_dirs(dirs: &[PathBuf]) -> Result<Vec<PathBuf>, ConfigError> {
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
        if dir == Path::new("/") {
            return Err(ConfigError::InvalidRuntimeDir {
                path: dir.clone(),
                reason: "mounting filesystem root '/' as a runtime dir is forbidden",
            });
        }
        if seen.insert(dir.clone()) {
            out.push(dir.clone());
        }
    }

    Ok(out)
}

/// Validates every extra mount against workspace guardrails, rejects duplicate paths
/// (including collisions with `project_directory`), and monotonically caps each mount's
/// access mode by `max_fs_access` so Planners, Auditors, and ReadOnly Workers never
/// inherit a writable bind mount.
fn resolve_additional_mounts(
    project_dir: &Path,
    username: &str,
    requested: &[ExtraMount],
    max_fs_access: FsAccessMode,
) -> Result<Vec<ExtraMount>, ConfigError> {
    let mut seen = BTreeSet::from([project_dir.to_path_buf()]);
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
    rule: &ScalarPolicy<u64>,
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
        ScalarPolicy::Locked { value } => Err(ConfigError::HostCapConflictsWithPolicy {
            field,
            host_cap: cap.to_string(),
            policy_floor: value.to_string(),
            policy_version: policy_version.0,
        }),
        ScalarPolicy::Bounded { min: Some(lo), .. } if cap < *lo => {
            Err(ConfigError::HostCapConflictsWithPolicy {
                field,
                host_cap: cap.to_string(),
                policy_floor: lo.to_string(),
                policy_version: policy_version.0,
            })
        }
        ScalarPolicy::Bounded { .. } | ScalarPolicy::Default { .. } => Ok(cap),
    }
}

struct ResolvedModelMeta<'a> {
    upstream: ResolvedUpstream,
    description: String,
    fs_policy: &'a ScalarPolicy<FsAccessMode>,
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

    let (fs_policy, policy_base_url, policy_desc, api_key_ref) = match policy_model {
        Some(spec) => {
            if !spec.enabled {
                return Err(ConfigError::ModelDisabled {
                    model: model.clone(),
                    policy_version: policy.version.0,
                });
            }
            let permitted_roles = resolve_set(
                "models.allowed_roles",
                policy.version,
                &spec.allowed_roles,
                None,
            )?;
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
            (&policy.models.unlisted_fs_access_mode, None, "", None)
        }
    };

    let raw_url = host_model
        .and_then(|m| m.base_url.as_deref())
        .or(policy_base_url)
        .unwrap_or(policy.models.default_base_url.as_str());

    let base_url = validate_upstream_url(
        model,
        raw_url,
        &policy.models.allowed_upstream_hosts,
        policy.version,
    )?;

    let api_key_source = if host_model.is_some_and(|m| m.has_local_api_key) {
        ApiKeySource::HostLocal
    } else if let Some(key_ref) = api_key_ref {
        ApiKeySource::AdminSecretRef { key_ref }
    } else {
        ApiKeySource::None
    };

    let identity = if policy.models.require_upstream_mtls {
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
            require_mtls: policy.models.require_upstream_mtls,
            identity,
            api_key_source,
        },
        description,
        fs_policy,
        host_fs_cap: host_model.and_then(|m| m.max_fs_access_mode),
    })
}

fn worker_fs_bounds(
    policy_version: PolicyVersion,
    rule: &ScalarPolicy<FsAccessMode>,
    host_cap: Option<FsAccessMode>,
) -> Result<(FsAccessMode, FsAccessMode), ConfigError> {
    let (policy_min, policy_max) = match rule {
        ScalarPolicy::Locked { value } => (*value, *value),
        ScalarPolicy::Bounded { default, min, max } => {
            let lo = min.unwrap_or(FsAccessMode::ReadOnly);
            let hi = max.unwrap_or(FsAccessMode::ReadWrite);
            if lo > hi || *default < lo || *default > hi {
                return Err(ConfigError::InvalidPolicyBounds {
                    field: "models.fs_access_mode",
                    policy_version: policy_version.0,
                });
            }
            (lo, hi)
        }
        ScalarPolicy::Default { .. } => (FsAccessMode::ReadOnly, FsAccessMode::ReadWrite),
    };

    let effective_max = match host_cap {
        Some(cap) => policy_max.min(cap),
        None => policy_max,
    };

    if effective_max < policy_min {
        return Err(ConfigError::HostCapConflictsWithPolicy {
            field: "models.fs_access_mode",
            host_cap: format!("{effective_max:?}"),
            policy_floor: format!("{policy_min:?}"),
            policy_version: policy_version.0,
        });
    }

    Ok((policy_min, effective_max))
}

fn resolve_worker_fs_access(
    model: &ModelId,
    policy_version: PolicyVersion,
    rule: &ScalarPolicy<FsAccessMode>,
    host_cap: Option<FsAccessMode>,
    requested: FsAccessMode,
) -> Result<FsAccessMode, ConfigError> {
    let (min_allowed, max_allowed) = worker_fs_bounds(policy_version, rule, host_cap)?;

    if requested > max_allowed {
        return Err(ConfigError::FsAccessExceedsLimit {
            model: model.clone(),
            requested,
            max_allowed,
            policy_version: policy_version.0,
        });
    }
    if requested < min_allowed {
        return Err(ConfigError::FieldLocked {
            field: "models.fs_access_mode",
            policy_version: policy_version.0,
        });
    }

    Ok(requested)
}

fn allowed_worker_model_pool(
    host: &HostProfile,
    problem: &ProblemSpec,
) -> Result<BTreeSet<ModelId>, ConfigError> {
    match problem.worker.as_ref().and_then(|w| w.models.as_ref()) {
        Some(requested) => {
            for model in requested {
                if !host.worker.models.contains(model) {
                    return Err(ConfigError::WorkerModelNotOnHost {
                        model: model.clone(),
                    });
                }
            }
            Ok(requested.clone())
        }
        None => Ok(host.worker.models.clone()),
    }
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
    let pool = allowed_worker_model_pool(host, problem)?;

    let mut available = Vec::new();
    for model in pool {
        match resolve_model_for_role(policy, host, &model, AgentRole::Worker) {
            Ok(meta) => {
                let (_, max_fs) =
                    worker_fs_bounds(policy.version, meta.fs_policy, meta.host_fs_cap)?;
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

pub fn validate_env(env: &BTreeMap<String, String>) -> Result<(), ConfigError> {
    for key in env.keys() {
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

/// Pure path guardrail (no filesystem I/O). Callers should canonicalize on disk before
/// calling `resolve_*` so symlinks and `..` segments are already resolved.
pub fn validate_mount_dir(path: &Path, username: &str) -> Result<(), ConfigError> {
    if !path.is_absolute() {
        return Err(ConfigError::ForbiddenMountDir {
            path: path.to_path_buf(),
            reason: "path must be absolute",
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

    if FORBIDDEN_SYSTEM_DIRS
        .iter()
        .any(|&sys| Path::new(sys) == path)
    {
        return Err(ConfigError::ForbiddenMountDir {
            path: path.to_path_buf(),
            reason: "mounting a system root directory is forbidden",
        });
    }

    let user_home = PathBuf::from("/home").join(username);
    if path == user_home {
        return Err(ConfigError::ForbiddenMountDir {
            path: path.to_path_buf(),
            reason: "mounting the user's home directory directly is forbidden; select a project subdirectory",
        });
    }

    Ok(())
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
    use crate::config::jobs::{AuditorSpec, PlannerSpec, WorkerSpec};
    use crate::config::policy::{AuditPolicy, ModelsPolicy, ProblemPolicy};
    use crate::config::primitives::{SecretRef, ToolCategory};

    fn sample_policy() -> AdminPolicy {
        let mut models = BTreeMap::new();
        models.insert(
            ModelId("claude-opus".into()),
            ModelSpec {
                enabled: true,
                allowed_roles: SetPolicy::Locked {
                    values: BTreeSet::from([
                        AgentRole::Planner,
                        AgentRole::Worker,
                        AgentRole::Auditor,
                    ]),
                },
                description: "Primary reasoning model".into(),
                fs_access_mode: ScalarPolicy::Bounded {
                    default: FsAccessMode::ReadOnly,
                    min: None,
                    max: Some(FsAccessMode::ReadWrite),
                },
                base_url: None,
                api_key_ref: Some(SecretRef("CORP_CLAUDE_KEY".into())),
            },
        );
        models.insert(
            ModelId("fast-ro-model".into()),
            ModelSpec {
                enabled: true,
                allowed_roles: SetPolicy::Locked {
                    values: BTreeSet::from([AgentRole::Worker]),
                },
                description: "Fast read-only analysis model".into(),
                fs_access_mode: ScalarPolicy::Locked {
                    value: FsAccessMode::ReadOnly,
                },
                base_url: None,
                api_key_ref: None,
            },
        );

        AdminPolicy {
            version: PolicyVersion(10),
            models: ModelsPolicy {
                default_base_url: "https://api.official.corporate.com/v1".into(),
                allowed_upstream_hosts: BTreeSet::from([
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
                unlisted_fs_access_mode: ScalarPolicy::Locked {
                    value: FsAccessMode::ReadOnly,
                },
            },
            audit: AuditPolicy {
                on_task_proposed: TogglePolicy::Locked { value: true },
                on_worker_tool: TogglePolicy::Default { value: true },
                reviewed_tools: SetPolicy::SupersetOf {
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
                max_memory_bytes: ScalarPolicy::Bounded {
                    default: 4 * 1024 * 1024 * 1024,
                    min: Some(512 * 1024 * 1024),
                    max: Some(8 * 1024 * 1024 * 1024),
                },
                max_cpu_secs: ScalarPolicy::Bounded {
                    default: 300,
                    min: Some(30),
                    max: Some(600),
                },
                max_open_files: ScalarPolicy::Default { value: 1024 },
                max_processes: ScalarPolicy::Locked { value: 256 },
            },
            problems: ProblemPolicy {
                max_planner_turns: ScalarPolicy::Bounded {
                    default: 25,
                    min: Some(1),
                    max: Some(50),
                },
                max_parallel_workers: ScalarPolicy::Bounded {
                    default: 4,
                    min: Some(1),
                    max: Some(8),
                },
                task_timeout_secs: ScalarPolicy::Bounded {
                    default: 600,
                    min: Some(30),
                    max: Some(1800),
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
                max_fs_access_mode: None,
                base_url: None,
                has_local_api_key: false,
            },
        );
        models.insert(
            ModelId("fast-ro-model".into()),
            HostModelConfig {
                description: None,
                max_fs_access_mode: None,
                base_url: Some("http://127.0.0.1:11434/v1".into()),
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
        }
    }

    fn sample_problem() -> ProblemSpec {
        ProblemSpec {
            statement: "Audit parser edge cases".into(),
            project_directory: PathBuf::from("/home/analyst/repos/target-app"),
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

        // Rejects colliding with project_directory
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
        policy.rlimits.max_memory_bytes = ScalarPolicy::Bounded {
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
        let allowed = &policy.models.allowed_upstream_hosts;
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
}

// use std::{
//     collections::{BTreeMap, BTreeSet},
//     fmt,
//     path::{Component, Path, PathBuf},
// };
//
// use thiserror::Error;
// use url::{Host, Url};
//
// use crate::config::{
//     effective::{
//         ApiKeySource, AvailableWorkerModel, ConfigProvenance, EffectiveAuditorConfig,
//         EffectivePlannerConfig, EffectiveWorkerConfig, PlannerTool, ResolvedHarness,
//         ResolvedRLimits, ResolvedSandbox, ResolvedUpstream, ResolvedWorkerAudit,
//     },
//     host::{HostModelConfig, HostProfile},
//     jobs::{ProblemSpec, TaskSpec},
//     policy::{AdminPolicy, ModelSpec, RLimitPolicy},
//     primitives::{
//         AgentRole, AllowedScheme, AllowedUpstream, FsAccessMode, HarnessKind, HostProfileHash,
//         ModelId, PolicyVersion, PortRule, RLimitOverride, ScalarPolicy, SetPolicy, TogglePolicy,
//     },
// };
//
// /// Environment variable names blocked from `ProblemSpec.env` so user jobs cannot
// /// bypass the loopback TLS proxy, hijack dynamic linking, or override harness auth.
// const RESERVED_ENV_KEYS: &[&str] = &[
//     // TLS trust roots & HTTP proxies
//     "SSL_CERT_FILE",
//     "SSL_CERT_DIR",
//     "NODE_EXTRA_CA_CERTS",
//     "REQUESTS_CA_BUNDLE",
//     "CURL_CA_BUNDLE",
//     "HTTP_PROXY",
//     "HTTPS_PROXY",
//     "ALL_PROXY",
//     "NO_PROXY",
//     // Dynamic linker & loader hijacking
//     "LD_PRELOAD",
//     "LD_LIBRARY_PATH",
//     "LD_AUDIT",
//     "LD_DEBUG",
//     "GCONV_PATH",
//     "IFS",
//     // Harness upstream endpoints & credentials
//     "ANTHROPIC_BASE_URL",
//     "ANTHROPIC_API_KEY",
//     "ANTHROPIC_AUTH_TOKEN",
//     "OPENAI_BASE_URL",
//     "OPENAI_API_KEY",
//     "CODEX_API_KEY",
// ];
//
// const RESERVED_ENV_PREFIXES: &[&str] = &["SWARM_"];
//
// /// System paths rejected as `project_directory` targets to prevent accidental broad mounts.
// const FORBIDDEN_SYSTEM_DIRS: &[&str] = &[
//     "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/opt", "/proc", "/root",
//     "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var",
// ];
//
// #[derive(Debug, Error, PartialEq, Eq)]
// pub enum ConfigError {
//     #[error("field '{field}' is locked by admin policy v{policy_version}")]
//     FieldLocked {
//         field: &'static str,
//         policy_version: u64,
//     },
//
//     #[error(
//         "field '{field}' requested {requested}, below minimum {min} (admin policy v{policy_version})"
//     )]
//     BelowMin {
//         field: &'static str,
//         requested: String,
//         min: String,
//         policy_version: u64,
//     },
//
//     #[error(
//         "field '{field}' requested {requested}, exceeding maximum {max} (admin policy v{policy_version})"
//     )]
//     ExceedsMax {
//         field: &'static str,
//         requested: String,
//         max: String,
//         policy_version: u64,
//     },
//
//     #[error("field '{field}' requested {requested}, exceeding host local cap {host_cap}")]
//     ExceedsHostCap {
//         field: &'static str,
//         requested: u64,
//         host_cap: u64,
//     },
//
//     #[error(
//         "host local cap ({host_cap}) for '{field}' conflicts with admin policy v{policy_version} minimum/locked value ({policy_floor})"
//     )]
//     HostCapConflictsWithPolicy {
//         field: &'static str,
//         host_cap: String,
//         policy_floor: String,
//         policy_version: u64,
//     },
//
//     #[error("admin policy v{policy_version} has invalid bounds for '{field}'")]
//     InvalidPolicyBounds {
//         field: &'static str,
//         policy_version: u64,
//     },
//
//     #[error("field '{field}' includes disallowed set entries under admin policy v{policy_version}")]
//     SetContainsDisallowed {
//         field: &'static str,
//         policy_version: u64,
//     },
//
//     #[error("field '{field}' is missing required entries under admin policy v{policy_version}")]
//     SetMissingRequired {
//         field: &'static str,
//         policy_version: u64,
//     },
//
//     #[error("no model configured for {role:?} in problem spec or host profile")]
//     MissingModelSelection { role: AgentRole },
//
//     #[error("model '{model}' is disabled under admin policy v{policy_version}")]
//     ModelDisabled { model: ModelId, policy_version: u64 },
//
//     #[error("unlisted model '{model}' is not permitted under admin policy v{policy_version}")]
//     UnlistedModelDisallowed { model: ModelId, policy_version: u64 },
//
//     #[error(
//         "model '{model}' is not permitted for role {role:?} under admin policy v{policy_version}"
//     )]
//     ModelRoleDisallowed {
//         model: ModelId,
//         role: AgentRole,
//         policy_version: u64,
//     },
//
//     #[error("worker model '{model}' is not available in the host's configured worker models")]
//     WorkerModelNotOnHost { model: ModelId },
//
//     #[error("worker model '{model}' is not in the problem's allowed worker model set")]
//     WorkerModelNotInProblemSet { model: ModelId },
//
//     #[error("no permitted worker models remain after applying admin policy v{policy_version}")]
//     NoAvailableWorkerModels { policy_version: u64 },
//
//     #[error(
//         "model '{model}' requested {requested:?} access, exceeding effective ceiling {max_allowed:?} (policy v{policy_version})"
//     )]
//     FsAccessExceedsLimit {
//         model: ModelId,
//         requested: FsAccessMode,
//         max_allowed: FsAccessMode,
//         policy_version: u64,
//     },
//
//     #[error("harness {kind:?} is not configured on host '{hostname}'")]
//     HarnessNotConfigured { kind: HarnessKind, hostname: String },
//
//     #[error("upstream URL '{url}' for model '{model}' is invalid: {reason}")]
//     InvalidUpstreamUrl {
//         model: ModelId,
//         url: String,
//         reason: &'static str,
//     },
//
//     #[error(
//         "upstream URL '{url}' for model '{model}' does not match any allowed upstream in policy v{policy_version}"
//     )]
//     UpstreamNotAllowed {
//         model: ModelId,
//         url: String,
//         policy_version: u64,
//     },
//
//     #[error("environment variable '{key}' is reserved by the sandbox runtime")]
//     ReservedEnvVar { key: String },
//
//     #[error("project_directory '{}' is rejected: {reason}", path.display())]
//     ForbiddenProjectDir { path: PathBuf, reason: &'static str },
// }
//
// // ---------------------------------------------------------------------------
// // Public Resolution Entrypoints
// // ---------------------------------------------------------------------------
//
// /// Resolves an immutable Planner configuration on problem launch or Planner wake-up.
// /// Planners are structurally ReadOnly and restricted to the `PlannerTool` allowlist.
// pub fn resolve_planner_config(
//     policy: &AdminPolicy,
//     host: &HostProfile,
//     host_hash: HostProfileHash,
//     problem: &ProblemSpec,
// ) -> Result<EffectivePlannerConfig, ConfigError> {
//     validate_project_dir(&problem.project_directory, &host.username)?;
//
//     let model = problem
//         .planner
//         .as_ref()
//         .and_then(|p| p.model.clone())
//         .or_else(|| host.planner.model.clone())
//         .ok_or(ConfigError::MissingModelSelection {
//             role: AgentRole::Planner,
//         })?;
//
//     let harness_kind = problem
//         .planner
//         .as_ref()
//         .and_then(|p| p.harness)
//         .unwrap_or(host.planner.harness);
//
//     let harness = resolve_harness(host, harness_kind)?;
//     let resolved_model = resolve_model_for_role(policy, host, &model, AgentRole::Planner)?;
//     let sandbox = resolve_sandbox(policy, host, problem)?;
//
//     let max_turns = resolve_scalar(
//         "problems.max_planner_turns",
//         policy.version,
//         &policy.problems.max_planner_turns,
//         problem.max_planner_turns,
//     )?;
//     let max_parallel_workers = resolve_scalar(
//         "problems.max_parallel_workers",
//         policy.version,
//         &policy.problems.max_parallel_workers,
//         problem.max_parallel_workers,
//     )?;
//     let turn_timeout_secs = resolve_scalar(
//         "problems.task_timeout_secs",
//         policy.version,
//         &policy.problems.task_timeout_secs,
//         problem.task_timeout_secs,
//     )?;
//     let audit_proposed_tasks = resolve_toggle(
//         "audit.on_task_proposed",
//         policy.version,
//         policy.audit.on_task_proposed,
//         None,
//     )?;
//
//     let available_worker_models = resolve_available_worker_models(policy, host, problem)?;
//
//     let allowed_tools = BTreeSet::from([
//         PlannerTool::Read,
//         PlannerTool::Grep,
//         PlannerTool::Glob,
//         PlannerTool::Subagent,
//     ]);
//
//     Ok(EffectivePlannerConfig {
//         provenance: provenance(policy, host, host_hash),
//         project_dir: problem.project_directory.clone(),
//         model,
//         harness,
//         upstream: resolved_model.upstream,
//         sandbox,
//         max_turns,
//         max_parallel_workers,
//         turn_timeout_secs,
//         allowed_tools,
//         available_worker_models,
//         audit_proposed_tasks,
//     })
// }
//
// /// Resolves an immutable Worker configuration atomically at Task Claim.
// /// Enforces latest `AdminPolicy` ceilings, host model caps, and Planner task constraints.
// pub fn resolve_worker_config(
//     policy: &AdminPolicy,
//     host: &HostProfile,
//     host_hash: HostProfileHash,
//     problem: &ProblemSpec,
//     task: &TaskSpec,
// ) -> Result<EffectiveWorkerConfig, ConfigError> {
//     validate_project_dir(&problem.project_directory, &host.username)?;
//
//     // Ensure the Planner selected a model inside the allowed worker pool.
//     let allowed_pool = allowed_worker_model_pool(host, problem)?;
//     if !allowed_pool.contains(&task.model) {
//         return Err(ConfigError::WorkerModelNotInProblemSet {
//             model: task.model.clone(),
//         });
//     }
//
//     let harness_kind = problem
//         .worker
//         .as_ref()
//         .and_then(|w| w.harness)
//         .unwrap_or(host.worker.harness);
//     let harness = resolve_harness(host, harness_kind)?;
//
//     let resolved_model = resolve_model_for_role(policy, host, &task.model, AgentRole::Worker)?;
//     let fs_access_mode = resolve_worker_fs_access(
//         &task.model,
//         policy.version,
//         resolved_model.fs_policy,
//         resolved_model.host_fs_cap,
//         task.requested_fs_access_mode,
//     )?;
//
//     let sandbox = resolve_sandbox(policy, host, problem)?;
//
//     // Candidate selection: task -> problem -> policy
//     let requested_timeout = task.timeout_secs.or(problem.task_timeout_secs);
//     let timeout_secs = resolve_scalar(
//         "problems.task_timeout_secs",
//         policy.version,
//         &policy.problems.task_timeout_secs,
//         requested_timeout,
//     )?;
//
//     let runtime_audit = ResolvedWorkerAudit {
//         enabled: resolve_toggle(
//             "audit.on_worker_tool",
//             policy.version,
//             policy.audit.on_worker_tool,
//             None,
//         )?,
//         reviewed_tools: resolve_set(
//             "audit.reviewed_tools",
//             policy.version,
//             &policy.audit.reviewed_tools,
//             None,
//         )?,
//         fail_closed_on_error: policy.audit.fail_closed_on_error,
//     };
//
//     Ok(EffectiveWorkerConfig {
//         provenance: provenance(policy, host, host_hash),
//         project_dir: problem.project_directory.clone(),
//         fs_access_mode,
//         model: task.model.clone(),
//         harness,
//         upstream: resolved_model.upstream,
//         sandbox,
//         timeout_secs,
//         runtime_audit,
//     })
// }
//
// /// Resolves an immutable Auditor configuration for pre-task or runtime Worker audits.
// /// Auditors are structurally ReadOnly.
// pub fn resolve_auditor_config(
//     policy: &AdminPolicy,
//     host: &HostProfile,
//     host_hash: HostProfileHash,
//     problem: &ProblemSpec,
// ) -> Result<EffectiveAuditorConfig, ConfigError> {
//     validate_project_dir(&problem.project_directory, &host.username)?;
//
//     let model = problem
//         .auditor
//         .as_ref()
//         .and_then(|a| a.model.clone())
//         .or_else(|| host.auditor.model.clone())
//         .ok_or(ConfigError::MissingModelSelection {
//             role: AgentRole::Auditor,
//         })?;
//
//     let harness_kind = problem
//         .auditor
//         .as_ref()
//         .and_then(|a| a.harness)
//         .unwrap_or(host.auditor.harness);
//     let harness = resolve_harness(host, harness_kind)?;
//
//     let resolved_model = resolve_model_for_role(policy, host, &model, AgentRole::Auditor)?;
//     let sandbox = resolve_sandbox(policy, host, problem)?;
//
//     let timeout_secs = resolve_scalar(
//         "problems.task_timeout_secs",
//         policy.version,
//         &policy.problems.task_timeout_secs,
//         problem.task_timeout_secs,
//     )?;
//     let reviewed_tools = resolve_set(
//         "audit.reviewed_tools",
//         policy.version,
//         &policy.audit.reviewed_tools,
//         None,
//     )?;
//
//     Ok(EffectiveAuditorConfig {
//         provenance: provenance(policy, host, host_hash),
//         project_dir: problem.project_directory.clone(),
//         model,
//         harness,
//         upstream: resolved_model.upstream,
//         sandbox,
//         timeout_secs,
//         reviewed_tools,
//         fail_closed_on_error: policy.audit.fail_closed_on_error,
//     })
// }
//
// // ---------------------------------------------------------------------------
// // Policy Evaluators (Option-Preserving)
// // ---------------------------------------------------------------------------
//
// pub fn resolve_scalar<T: Copy + Ord + fmt::Debug>(
//     field: &'static str,
//     policy_version: PolicyVersion,
//     rule: &ScalarPolicy<T>,
//     requested: Option<T>,
// ) -> Result<T, ConfigError> {
//     match rule {
//         ScalarPolicy::Locked { value } => match requested {
//             None => Ok(*value),
//             Some(req) if req == *value => Ok(*value),
//             Some(_) => Err(ConfigError::FieldLocked {
//                 field,
//                 policy_version: policy_version.0,
//             }),
//         },
//         ScalarPolicy::Bounded { default, min, max } => {
//             if let (Some(lo), Some(hi)) = (min, max)
//                 && lo > hi
//             {
//                 return Err(ConfigError::InvalidPolicyBounds {
//                     field,
//                     policy_version: policy_version.0,
//                 });
//             }
//             if let Some(lo) = min
//                 && default < lo
//             {
//                 return Err(ConfigError::InvalidPolicyBounds {
//                     field,
//                     policy_version: policy_version.0,
//                 });
//             }
//             if let Some(hi) = max
//                 && default > hi
//             {
//                 return Err(ConfigError::InvalidPolicyBounds {
//                     field,
//                     policy_version: policy_version.0,
//                 });
//             }
//
//             let val = requested.unwrap_or(*default);
//             if let Some(lo) = min
//                 && val < *lo
//             {
//                 return Err(ConfigError::BelowMin {
//                     field,
//                     requested: format!("{val:?}"),
//                     min: format!("{lo:?}"),
//                     policy_version: policy_version.0,
//                 });
//             }
//             if let Some(hi) = max
//                 && val > *hi
//             {
//                 return Err(ConfigError::ExceedsMax {
//                     field,
//                     requested: format!("{val:?}"),
//                     max: format!("{hi:?}"),
//                     policy_version: policy_version.0,
//                 });
//             }
//             Ok(val)
//         }
//         ScalarPolicy::Default { value } => Ok(requested.unwrap_or(*value)),
//     }
// }
//
// pub fn resolve_toggle(
//     field: &'static str,
//     policy_version: PolicyVersion,
//     rule: TogglePolicy,
//     requested: Option<bool>,
// ) -> Result<bool, ConfigError> {
//     match (rule, requested) {
//         (TogglePolicy::Locked { value }, None) => Ok(value),
//         (TogglePolicy::Locked { value }, Some(req)) if req == value => Ok(value),
//         (TogglePolicy::Locked { .. }, Some(_)) => Err(ConfigError::FieldLocked {
//             field,
//             policy_version: policy_version.0,
//         }),
//         (TogglePolicy::Default { value }, None) => Ok(value),
//         (TogglePolicy::Default { .. }, Some(req)) => Ok(req),
//     }
// }
//
// pub fn resolve_set<T: Clone + Ord>(
//     field: &'static str,
//     policy_version: PolicyVersion,
//     rule: &SetPolicy<T>,
//     requested: Option<&BTreeSet<T>>,
// ) -> Result<BTreeSet<T>, ConfigError> {
//     match rule {
//         SetPolicy::Locked { values } => match requested {
//             None => Ok(values.clone()),
//             Some(req) if req == values => Ok(values.clone()),
//             Some(_) => Err(ConfigError::FieldLocked {
//                 field,
//                 policy_version: policy_version.0,
//             }),
//         },
//         SetPolicy::SubsetOf { default, allowed } => {
//             if !default.is_subset(allowed) {
//                 return Err(ConfigError::InvalidPolicyBounds {
//                     field,
//                     policy_version: policy_version.0,
//                 });
//             }
//             match requested {
//                 None => Ok(default.clone()),
//                 Some(req) if req.is_subset(allowed) => Ok(req.clone()),
//                 Some(_) => Err(ConfigError::SetContainsDisallowed {
//                     field,
//                     policy_version: policy_version.0,
//                 }),
//             }
//         }
//         SetPolicy::SupersetOf { default, required } => {
//             if !required.is_subset(default) {
//                 return Err(ConfigError::InvalidPolicyBounds {
//                     field,
//                     policy_version: policy_version.0,
//                 });
//             }
//             match requested {
//                 None => Ok(default.clone()),
//                 Some(req) if required.is_subset(req) => Ok(req.clone()),
//                 Some(_) => Err(ConfigError::SetMissingRequired {
//                     field,
//                     policy_version: policy_version.0,
//                 }),
//             }
//         }
//     }
// }
//
// // ---------------------------------------------------------------------------
// // Upstream URL Validation (IPv4-Only, Scheme + Host + Port)
// // ---------------------------------------------------------------------------
//
// pub fn validate_upstream_url(
//     model: &ModelId,
//     raw_url: &str,
//     allowed: &BTreeSet<AllowedUpstream>,
//     policy_version: PolicyVersion,
// ) -> Result<String, ConfigError> {
//     let parsed = Url::parse(raw_url).map_err(|_| ConfigError::InvalidUpstreamUrl {
//         model: model.clone(),
//         url: raw_url.to_string(),
//         reason: "malformed URL",
//     })?;
//
//     if !parsed.username().is_empty() || parsed.password().is_some() {
//         return Err(ConfigError::InvalidUpstreamUrl {
//             model: model.clone(),
//             url: raw_url.to_string(),
//             reason: "embedded credentials in URL are forbidden",
//         });
//     }
//
//     let scheme = parsed.scheme();
//     if scheme != "http" && scheme != "https" {
//         return Err(ConfigError::InvalidUpstreamUrl {
//             model: model.clone(),
//             url: raw_url.to_string(),
//             reason: "only http and https schemes are supported",
//         });
//     }
//
//     let host_str = match parsed.host() {
//         Some(Host::Domain(domain)) => domain.to_ascii_lowercase(),
//         Some(Host::Ipv4(ip)) => ip.to_string(),
//         Some(Host::Ipv6(_)) => {
//             return Err(ConfigError::InvalidUpstreamUrl {
//                 model: model.clone(),
//                 url: raw_url.to_string(),
//                 reason: "IPv6 upstreams are disallowed (IPv4-only policy)",
//             });
//         }
//         None => {
//             return Err(ConfigError::InvalidUpstreamUrl {
//                 model: model.clone(),
//                 url: raw_url.to_string(),
//                 reason: "URL is missing a host",
//             });
//         }
//     };
//
//     let port = parsed
//         .port_or_known_default()
//         .ok_or_else(|| ConfigError::InvalidUpstreamUrl {
//             model: model.clone(),
//             url: raw_url.to_string(),
//             reason: "URL is missing a port",
//         })?;
//
//     let matched = allowed
//         .iter()
//         .any(|rule| upstream_rule_matches(rule, scheme, &host_str, port));
//
//     if !matched {
//         return Err(ConfigError::UpstreamNotAllowed {
//             model: model.clone(),
//             url: raw_url.to_string(),
//             policy_version: policy_version.0,
//         });
//     }
//
//     Ok(raw_url.to_string())
// }
//
// fn upstream_rule_matches(rule: &AllowedUpstream, scheme: &str, host: &str, port: u16) -> bool {
//     let scheme_ok = match rule.scheme {
//         AllowedScheme::HttpsOnly => scheme == "https",
//         AllowedScheme::HttpOrHttps => scheme == "http" || scheme == "https",
//     };
//     if !scheme_ok {
//         return false;
//     }
//
//     if !rule.host.eq_ignore_ascii_case(host) {
//         return false;
//     }
//
//     match rule.port {
//         PortRule::Any => true,
//         PortRule::Exact { port: expected } => port == expected,
//         PortRule::Range { min, max } => port >= min && port <= max,
//     }
// }
//
// // ---------------------------------------------------------------------------
// // Internal Helpers: Sandbox, RLimits, Models, Guardrails
// // ---------------------------------------------------------------------------
//
// fn provenance(
//     policy: &AdminPolicy,
//     host: &HostProfile,
//     host_hash: HostProfileHash,
// ) -> ConfigProvenance {
//     ConfigProvenance {
//         policy_version: policy.version,
//         host_profile_hash: host_hash,
//         username: host.username.clone(),
//         hostname: host.hostname.clone(),
//     }
// }
//
// fn resolve_harness(host: &HostProfile, kind: HarnessKind) -> Result<ResolvedHarness, ConfigError> {
//     let cfg = host
//         .harnesses
//         .get(&kind)
//         .ok_or_else(|| ConfigError::HarnessNotConfigured {
//             kind,
//             hostname: host.hostname.clone(),
//         })?;
//
//     Ok(ResolvedHarness {
//         kind,
//         bin: cfg.bin.clone(),
//         extra_args: cfg.extra_args.clone(),
//     })
// }
//
// fn resolve_sandbox(
//     policy: &AdminPolicy,
//     host: &HostProfile,
//     problem: &ProblemSpec,
// ) -> Result<ResolvedSandbox, ConfigError> {
//     validate_env(&problem.env)?;
//
//     let rlimits = resolve_rlimits(
//         policy.version,
//         &policy.rlimits,
//         host.local_rlimits_cap.unwrap_or_default(),
//         problem.rlimits,
//     )?;
//
//     let scratch_dir = problem
//         .scratch_directory
//         .clone()
//         .unwrap_or_else(|| host.sandbox.default_scratch_dir.clone());
//
//     Ok(ResolvedSandbox {
//         bwrap_bin: host.sandbox.bwrap_bin.clone(),
//         pasta_bin: host.sandbox.pasta_bin.clone(),
//         capabilities: host.sandbox.capabilities,
//         scratch_dir,
//         agent_root_dir: problem.agent_root_directory.clone(),
//         rlimits,
//         env: problem.env.clone(),
//     })
// }
//
// fn resolve_rlimits(
//     policy_version: PolicyVersion,
//     policy: &RLimitPolicy,
//     host_cap: RLimitOverride,
//     problem_req: RLimitOverride,
// ) -> Result<ResolvedRLimits, ConfigError> {
//     Ok(ResolvedRLimits {
//         max_memory_bytes: resolve_rlimit_field(
//             "rlimits.max_memory_bytes",
//             policy_version,
//             &policy.max_memory_bytes,
//             problem_req.max_memory_bytes,
//             host_cap.max_memory_bytes,
//         )?,
//         max_cpu_secs: resolve_rlimit_field(
//             "rlimits.max_cpu_secs",
//             policy_version,
//             &policy.max_cpu_secs,
//             problem_req.max_cpu_secs,
//             host_cap.max_cpu_secs,
//         )?,
//         max_open_files: resolve_rlimit_field(
//             "rlimits.max_open_files",
//             policy_version,
//             &policy.max_open_files,
//             problem_req.max_open_files,
//             host_cap.max_open_files,
//         )?,
//         max_processes: resolve_rlimit_field(
//             "rlimits.max_processes",
//             policy_version,
//             &policy.max_processes,
//             problem_req.max_processes,
//             host_cap.max_processes,
//         )?,
//     })
// }
//
// /// Evaluates an rlimit against `AdminPolicy`, then enforces `HostProfile.local_rlimits_cap`:
// /// - Explicit problem request above `host_cap` fails loudly (`ExceedsHostCap`).
// /// - Inherited policy default above `host_cap` clamps down to `host_cap` unless it violates
// ///   a `Locked` value or `Bounded.min` floor (`HostCapConflictsWithPolicy`).
// fn resolve_rlimit_field(
//     field: &'static str,
//     policy_version: PolicyVersion,
//     rule: &ScalarPolicy<u64>,
//     problem_req: Option<u64>,
//     host_cap: Option<u64>,
// ) -> Result<u64, ConfigError> {
//     let resolved = resolve_scalar(field, policy_version, rule, problem_req)?;
//
//     let Some(cap) = host_cap else {
//         return Ok(resolved);
//     };
//
//     if resolved <= cap {
//         return Ok(resolved);
//     }
//
//     if problem_req.is_some() {
//         return Err(ConfigError::ExceedsHostCap {
//             field,
//             requested: resolved,
//             host_cap: cap,
//         });
//     }
//
//     // Inherited from policy default: verify clamping does not break a policy floor/lock.
//     match rule {
//         ScalarPolicy::Locked { value } => Err(ConfigError::HostCapConflictsWithPolicy {
//             field,
//             host_cap: cap.to_string(),
//             policy_floor: value.to_string(),
//             policy_version: policy_version.0,
//         }),
//         ScalarPolicy::Bounded { min: Some(lo), .. } if cap < *lo => {
//             Err(ConfigError::HostCapConflictsWithPolicy {
//                 field,
//                 host_cap: cap.to_string(),
//                 policy_floor: lo.to_string(),
//                 policy_version: policy_version.0,
//             })
//         }
//         ScalarPolicy::Bounded { .. } | ScalarPolicy::Default { .. } => Ok(cap),
//     }
// }
//
// struct ResolvedModelMeta<'a> {
//     upstream: ResolvedUpstream,
//     description: String,
//     fs_policy: &'a ScalarPolicy<FsAccessMode>,
//     host_fs_cap: Option<FsAccessMode>,
// }
//
// fn resolve_model_for_role<'a>(
//     policy: &'a AdminPolicy,
//     host: &HostProfile,
//     model: &ModelId,
//     role: AgentRole,
// ) -> Result<ResolvedModelMeta<'a>, ConfigError> {
//     let host_model: Option<&HostModelConfig> = host.models.get(model);
//     let policy_model: Option<&ModelSpec> = policy.models.models.get(model);
//
//     let (fs_policy, policy_base_url, policy_desc, api_key_ref) = match policy_model {
//         Some(spec) => {
//             if !spec.enabled {
//                 return Err(ConfigError::ModelDisabled {
//                     model: model.clone(),
//                     policy_version: policy.version.0,
//                 });
//             }
//             let permitted_roles = resolve_set(
//                 "models.allowed_roles",
//                 policy.version,
//                 &spec.allowed_roles,
//                 None,
//             )?;
//             if !permitted_roles.contains(&role) {
//                 return Err(ConfigError::ModelRoleDisallowed {
//                     model: model.clone(),
//                     role,
//                     policy_version: policy.version.0,
//                 });
//             }
//             (
//                 &spec.fs_access_mode,
//                 spec.base_url.as_deref(),
//                 spec.description.as_str(),
//                 spec.api_key_ref.clone(),
//             )
//         }
//         None => {
//             if !policy.models.unlisted_allowed {
//                 return Err(ConfigError::UnlistedModelDisallowed {
//                     model: model.clone(),
//                     policy_version: policy.version.0,
//                 });
//             }
//             (&policy.models.unlisted_fs_access_mode, None, "", None)
//         }
//     };
//
//     // URL precedence: host override -> model policy override -> org default
//     let raw_url = host_model
//         .and_then(|m| m.base_url.as_deref())
//         .or(policy_base_url)
//         .unwrap_or(policy.models.default_base_url.as_str());
//
//     let base_url = validate_upstream_url(
//         model,
//         raw_url,
//         &policy.models.allowed_upstream_hosts,
//         policy.version,
//     )?;
//
//     let api_key_source = if host_model.is_some_and(|m| m.has_local_api_key) {
//         ApiKeySource::HostLocal
//     } else if let Some(key_ref) = api_key_ref {
//         ApiKeySource::AdminSecretRef { key_ref }
//     } else {
//         ApiKeySource::None
//     };
//
//     let identity = if policy.models.require_upstream_mtls {
//         Some(host.identity.clone())
//     } else {
//         None
//     };
//
//     let description = host_model
//         .and_then(|m| m.description.clone())
//         .unwrap_or_else(|| policy_desc.to_string());
//
//     Ok(ResolvedModelMeta {
//         upstream: ResolvedUpstream {
//             base_url,
//             require_mtls: policy.models.require_upstream_mtls,
//             identity,
//             api_key_source,
//         },
//         description,
//         fs_policy,
//         host_fs_cap: host_model.and_then(|m| m.max_fs_access_mode),
//     })
// }
//
// /// Computes the `(min_allowed, max_allowed)` filesystem access bounds for a Worker model.
// /// Shared by both `EffectivePlannerConfig.available_worker_models` and `resolve_worker_config`
// /// so the Planner prompt and Worker claim gate can never disagree.
// fn worker_fs_bounds(
//     policy_version: PolicyVersion,
//     rule: &ScalarPolicy<FsAccessMode>,
//     host_cap: Option<FsAccessMode>,
// ) -> Result<(FsAccessMode, FsAccessMode), ConfigError> {
//     let (policy_min, policy_max) = match rule {
//         ScalarPolicy::Locked { value } => (*value, *value),
//         ScalarPolicy::Bounded { default, min, max } => {
//             let lo = min.unwrap_or(FsAccessMode::ReadOnly);
//             let hi = max.unwrap_or(FsAccessMode::ReadWrite);
//             if lo > hi || *default < lo || *default > hi {
//                 return Err(ConfigError::InvalidPolicyBounds {
//                     field: "models.fs_access_mode",
//                     policy_version: policy_version.0,
//                 });
//             }
//             (lo, hi)
//         }
//         ScalarPolicy::Default { .. } => (FsAccessMode::ReadOnly, FsAccessMode::ReadWrite),
//     };
//
//     let effective_max = match host_cap {
//         Some(cap) => policy_max.min(cap),
//         None => policy_max,
//     };
//
//     if effective_max < policy_min {
//         return Err(ConfigError::HostCapConflictsWithPolicy {
//             field: "models.fs_access_mode",
//             host_cap: format!("{effective_max:?}"),
//             policy_floor: format!("{policy_min:?}"),
//             policy_version: policy_version.0,
//         });
//     }
//
//     Ok((policy_min, effective_max))
// }
//
// fn resolve_worker_fs_access(
//     model: &ModelId,
//     policy_version: PolicyVersion,
//     rule: &ScalarPolicy<FsAccessMode>,
//     host_cap: Option<FsAccessMode>,
//     requested: FsAccessMode,
// ) -> Result<FsAccessMode, ConfigError> {
//     let (min_allowed, max_allowed) = worker_fs_bounds(policy_version, rule, host_cap)?;
//
//     if requested > max_allowed {
//         return Err(ConfigError::FsAccessExceedsLimit {
//             model: model.clone(),
//             requested,
//             max_allowed,
//             policy_version: policy_version.0,
//         });
//     }
//     if requested < min_allowed {
//         return Err(ConfigError::FieldLocked {
//             field: "models.fs_access_mode",
//             policy_version: policy_version.0,
//         });
//     }
//
//     Ok(requested)
// }
//
// fn allowed_worker_model_pool(
//     host: &HostProfile,
//     problem: &ProblemSpec,
// ) -> Result<BTreeSet<ModelId>, ConfigError> {
//     match problem.worker.as_ref().and_then(|w| w.models.as_ref()) {
//         Some(requested) => {
//             for model in requested {
//                 if !host.worker.models.contains(model) {
//                     return Err(ConfigError::WorkerModelNotOnHost {
//                         model: model.clone(),
//                     });
//                 }
//             }
//             Ok(requested.clone())
//         }
//         None => Ok(host.worker.models.clone()),
//     }
// }
//
// fn resolve_available_worker_models(
//     policy: &AdminPolicy,
//     host: &HostProfile,
//     problem: &ProblemSpec,
// ) -> Result<Vec<AvailableWorkerModel>, ConfigError> {
//     let explicitly_requested = problem
//         .worker
//         .as_ref()
//         .and_then(|w| w.models.as_ref())
//         .is_some();
//     let pool = allowed_worker_model_pool(host, problem)?;
//
//     let mut available = Vec::new();
//     for model in pool {
//         match resolve_model_for_role(policy, host, &model, AgentRole::Worker) {
//             Ok(meta) => {
//                 let (_, max_fs) =
//                     worker_fs_bounds(policy.version, meta.fs_policy, meta.host_fs_cap)?;
//                 available.push(AvailableWorkerModel {
//                     model,
//                     description: meta.description,
//                     max_fs_access_mode: max_fs,
//                 });
//             }
//             Err(err) if explicitly_requested => return Err(err),
//             // When inheriting the host's default pool, skip models an admin later disabled
//             // rather than breaking every problem on that host.
//             Err(
//                 ConfigError::ModelDisabled { .. }
//                 | ConfigError::UnlistedModelDisallowed { .. }
//                 | ConfigError::ModelRoleDisallowed { .. },
//             ) => continue,
//             Err(err) => return Err(err),
//         }
//     }
//
//     if available.is_empty() {
//         return Err(ConfigError::NoAvailableWorkerModels {
//             policy_version: policy.version.0,
//         });
//     }
//
//     Ok(available)
// }
//
// pub fn validate_env(env: &BTreeMap<String, String>) -> Result<(), ConfigError> {
//     for key in env.keys() {
//         let upper = key.to_ascii_uppercase();
//         if RESERVED_ENV_KEYS.contains(&upper.as_str())
//             || RESERVED_ENV_PREFIXES
//                 .iter()
//                 .any(|prefix| upper.starts_with(prefix))
//         {
//             return Err(ConfigError::ReservedEnvVar { key: key.clone() });
//         }
//     }
//     Ok(())
// }
//
// /// Pure path guardrail (no filesystem I/O). Callers should canonicalize the path on disk
// /// before submitting so symlinks and `..` segments are already resolved.
// pub fn validate_project_dir(path: &Path, username: &str) -> Result<(), ConfigError> {
//     if !path.is_absolute() {
//         return Err(ConfigError::ForbiddenProjectDir {
//             path: path.to_path_buf(),
//             reason: "path must be absolute",
//         });
//     }
//
//     if path
//         .components()
//         .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
//     {
//         return Err(ConfigError::ForbiddenProjectDir {
//             path: path.to_path_buf(),
//             reason: "path must be normalized without '.' or '..' segments",
//         });
//     }
//
//     if FORBIDDEN_SYSTEM_DIRS
//         .iter()
//         .any(|&sys| Path::new(sys) == path)
//     {
//         return Err(ConfigError::ForbiddenProjectDir {
//             path: path.to_path_buf(),
//             reason: "mounting a system root directory is forbidden",
//         });
//     }
//
//     let user_home = PathBuf::from("/home").join(username);
//     if path == user_home {
//         return Err(ConfigError::ForbiddenProjectDir {
//             path: path.to_path_buf(),
//             reason: "mounting the user's home directory directly is forbidden; select a project subdirectory",
//         });
//     }
//
//     Ok(())
// }
//
// // ---------------------------------------------------------------------------
// // Unit Tests
// // ---------------------------------------------------------------------------
//
// #[cfg(test)]
// mod tests {
//     use super::*;
//     use crate::config::host::{
//         HarnessHostConfig, IdentityProfile, MultiModelAgentConfig, SandboxCapabilities,
//         SandboxProfile, SingleModelAgentConfig,
//     };
//     use crate::config::jobs::{AuditorSpec, PlannerSpec, WorkerSpec};
//     use crate::config::policy::{AuditPolicy, ModelsPolicy, ProblemPolicy};
//     use crate::config::primitives::SecretRef;
//
//     fn sample_policy() -> AdminPolicy {
//         let mut models = BTreeMap::new();
//         models.insert(
//             ModelId("claude-opus".into()),
//             ModelSpec {
//                 enabled: true,
//                 allowed_roles: SetPolicy::Locked {
//                     values: BTreeSet::from([
//                         AgentRole::Planner,
//                         AgentRole::Worker,
//                         AgentRole::Auditor,
//                     ]),
//                 },
//                 description: "Primary reasoning model".into(),
//                 fs_access_mode: ScalarPolicy::Bounded {
//                     default: FsAccessMode::ReadOnly,
//                     min: None,
//                     max: Some(FsAccessMode::ReadWrite),
//                 },
//                 base_url: None,
//                 api_key_ref: Some(SecretRef("CORP_CLAUDE_KEY".into())),
//             },
//         );
//         models.insert(
//             ModelId("fast-ro-model".into()),
//             ModelSpec {
//                 enabled: true,
//                 allowed_roles: SetPolicy::Locked {
//                     values: BTreeSet::from([AgentRole::Worker]),
//                 },
//                 description: "Fast read-only analysis model".into(),
//                 fs_access_mode: ScalarPolicy::Locked {
//                     value: FsAccessMode::ReadOnly,
//                 },
//                 base_url: None,
//                 api_key_ref: None,
//             },
//         );
//
//         AdminPolicy {
//             version: PolicyVersion(10),
//             models: ModelsPolicy {
//                 default_base_url: "https://api.official.corporate.com/v1".into(),
//                 allowed_upstreams: BTreeSet::from([
//                     AllowedUpstream {
//                         scheme: AllowedScheme::HttpsOnly,
//                         host: "api.official.corporate.com".into(),
//                         port: PortRule::Exact { port: 443 },
//                     },
//                     AllowedUpstream {
//                         scheme: AllowedScheme::HttpOrHttps,
//                         host: "127.0.0.1".into(),
//                         port: PortRule::Any,
//                     },
//                     AllowedUpstream {
//                         scheme: AllowedScheme::HttpOrHttps,
//                         host: "localhost".into(),
//                         port: PortRule::Any,
//                     },
//                 ]),
//                 require_upstream_mtls: true,
//                 models,
//                 unlisted_allowed: false,
//                 unlisted_fs_access_mode: ScalarPolicy::Locked {
//                     value: FsAccessMode::ReadOnly,
//                 },
//             },
//             audit: AuditPolicy {
//                 on_task_proposed: TogglePolicy::Locked { value: true },
//                 on_worker_tool: TogglePolicy::Default { value: true },
//                 reviewed_tools: SetPolicy::SupersetOf {
//                     default: BTreeSet::from(["bash".into(), "write".into()]),
//                     required: BTreeSet::from(["bash".into()]),
//                 },
//                 fail_closed_on_error: true,
//             },
//             rlimits: RLimitPolicy {
//                 max_memory_bytes: ScalarPolicy::Bounded {
//                     default: 4 * 1024 * 1024 * 1024,
//                     min: Some(512 * 1024 * 1024),
//                     max: Some(8 * 1024 * 1024 * 1024),
//                 },
//                 max_cpu_secs: ScalarPolicy::Bounded {
//                     default: 300,
//                     min: Some(30),
//                     max: Some(600),
//                 },
//                 max_open_files: ScalarPolicy::Default { value: 1024 },
//                 max_processes: ScalarPolicy::Locked { value: 256 },
//             },
//             problems: ProblemPolicy {
//                 max_planner_turns: ScalarPolicy::Bounded {
//                     default: 25,
//                     min: Some(1),
//                     max: Some(50),
//                 },
//                 max_parallel_workers: ScalarPolicy::Bounded {
//                     default: 4,
//                     min: Some(1),
//                     max: Some(8),
//                 },
//                 task_timeout_secs: ScalarPolicy::Bounded {
//                     default: 600,
//                     min: Some(30),
//                     max: Some(1800),
//                 },
//             },
//         }
//     }
//
//     fn sample_host() -> HostProfile {
//         let mut harnesses = BTreeMap::new();
//         harnesses.insert(
//             HarnessKind::Claude,
//             HarnessHostConfig {
//                 bin: PathBuf::from("/usr/local/bin/claude"),
//                 extra_args: vec!["--no-telemetry".into()],
//             },
//         );
//         harnesses.insert(
//             HarnessKind::Codex,
//             HarnessHostConfig {
//                 bin: PathBuf::from("/usr/local/bin/codex"),
//                 extra_args: vec![],
//             },
//         );
//
//         let mut models = BTreeMap::new();
//         models.insert(
//             ModelId("claude-opus".into()),
//             HostModelConfig {
//                 description: None,
//                 max_fs_access_mode: None,
//                 base_url: None,
//                 has_local_api_key: false,
//             },
//         );
//         models.insert(
//             ModelId("fast-ro-model".into()),
//             HostModelConfig {
//                 description: None,
//                 max_fs_access_mode: None,
//                 base_url: Some("http://127.0.0.1:11434/v1".into()),
//                 has_local_api_key: true,
//             },
//         );
//
//         HostProfile {
//             username: "analyst".into(),
//             hostname: "workstation-01".into(),
//             identity: IdentityProfile {
//                 ca_bundle_path: PathBuf::from("/etc/ssl/corp-ca.pem"),
//                 pfx_path: PathBuf::from("/home/analyst/.swarm/client.pfx"),
//             },
//             harnesses,
//             planner: SingleModelAgentConfig {
//                 model: Some(ModelId("claude-opus".into())),
//                 harness: HarnessKind::Claude,
//             },
//             worker: MultiModelAgentConfig {
//                 models: BTreeSet::from([
//                     ModelId("claude-opus".into()),
//                     ModelId("fast-ro-model".into()),
//                 ]),
//                 harness: HarnessKind::Codex,
//             },
//             auditor: SingleModelAgentConfig {
//                 model: Some(ModelId("claude-opus".into())),
//                 harness: HarnessKind::Claude,
//             },
//             sandbox: SandboxProfile {
//                 bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
//                 bwrap_version_raw: "bubblewrap 0.8.0".into(),
//                 pasta_bin: PathBuf::from("/usr/bin/pasta"),
//                 pasta_version_raw: "pasta 2024_12_11.09478d5".into(),
//                 capabilities: SandboxCapabilities {
//                     bwrap_clearenv: true,
//                     bwrap_die_with_parent: true,
//                     user_namespaces_enabled: true,
//                 },
//                 default_scratch_dir: PathBuf::from("/var/tmp/swarm-scratch"),
//             },
//             models,
//             local_rlimits_cap: None,
//         }
//     }
//
//     fn sample_problem() -> ProblemSpec {
//         ProblemSpec {
//             statement: "Audit parser edge cases".into(),
//             project_directory: PathBuf::from("/home/analyst/repos/target-app"),
//             agent_root_directory: None,
//             scratch_directory: None,
//             planner: None,
//             worker: None,
//             auditor: None,
//             max_planner_turns: None,
//             max_parallel_workers: None,
//             task_timeout_secs: None,
//             rlimits: RLimitOverride::default(),
//             env: BTreeMap::new(),
//         }
//     }
//
//     fn hash() -> HostProfileHash {
//         HostProfileHash("sha256:deadbeef".into())
//     }
//
//     #[test]
//     fn planner_inherits_admin_defaults_when_problem_omits_values() {
//         let policy = sample_policy();
//         let host = sample_host();
//         let problem = sample_problem();
//
//         let eff = resolve_planner_config(&policy, &host, hash(), &problem).unwrap();
//         assert_eq!(eff.max_turns(), 25);
//         assert_eq!(eff.max_parallel_workers(), 4);
//         assert_eq!(
//             eff.sandbox().rlimits.max_memory_bytes,
//             4 * 1024 * 1024 * 1024
//         );
//         assert_eq!(eff.available_worker_models().len(), 2);
//         assert_eq!(
//             eff.upstream().api_key_source,
//             ApiKeySource::AdminSecretRef {
//                 key_ref: SecretRef("CORP_CLAUDE_KEY".into())
//             }
//         );
//     }
//
//     #[test]
//     fn mid_flight_policy_tightening_rejects_excessive_problem_override() {
//         let mut policy = sample_policy();
//         let host = sample_host();
//         let mut problem = sample_problem();
//         problem.rlimits.max_memory_bytes = Some(8 * 1024 * 1024 * 1024);
//
//         // Valid under v10 (max = 8 GiB)
//         assert!(resolve_planner_config(&policy, &host, hash(), &problem).is_ok());
//
//         // Admin publishes v11 lowering max to 4 GiB
//         policy.version = PolicyVersion(11);
//         policy.rlimits.max_memory_bytes = ScalarPolicy::Bounded {
//             default: 2 * 1024 * 1024 * 1024,
//             min: Some(512 * 1024 * 1024),
//             max: Some(4 * 1024 * 1024 * 1024),
//         };
//
//         let err = resolve_planner_config(&policy, &host, hash(), &problem).unwrap_err();
//         assert!(matches!(
//             err,
//             ConfigError::ExceedsMax {
//                 field: "rlimits.max_memory_bytes",
//                 policy_version: 11,
//                 ..
//             }
//         ));
//     }
//
//     #[test]
//     fn host_rlimit_cap_clamps_default_but_rejects_explicit_request() {
//         let policy = sample_policy(); // default memory = 4 GiB, min = 512 MiB
//         let mut host = sample_host();
//         host.local_rlimits_cap = Some(RLimitOverride {
//             max_memory_bytes: Some(2 * 1024 * 1024 * 1024),
//             ..Default::default()
//         });
//
//         // Omitted in problem -> clamps inherited 4 GiB default down to host's 2 GiB cap
//         let problem = sample_problem();
//         let eff = resolve_planner_config(&policy, &host, hash(), &problem).unwrap();
//         assert_eq!(
//             eff.sandbox().rlimits.max_memory_bytes,
//             2 * 1024 * 1024 * 1024
//         );
//
//         // Explicitly requesting 3 GiB (valid under policy, above host cap) -> fails loudly
//         let mut big_problem = sample_problem();
//         big_problem.rlimits.max_memory_bytes = Some(3 * 1024 * 1024 * 1024);
//         let err = resolve_planner_config(&policy, &host, hash(), &big_problem).unwrap_err();
//         assert_eq!(
//             err,
//             ConfigError::ExceedsHostCap {
//                 field: "rlimits.max_memory_bytes",
//                 requested: 3 * 1024 * 1024 * 1024,
//                 host_cap: 2 * 1024 * 1024 * 1024,
//             }
//         );
//     }
//
//     #[test]
//     fn worker_rejects_read_write_on_read_only_model() {
//         let policy = sample_policy();
//         let host = sample_host();
//         let problem = sample_problem();
//         let task = TaskSpec {
//             role: "refactor".into(),
//             instructions: "Edit main.rs".into(),
//             model: ModelId("fast-ro-model".into()),
//             requested_fs_access_mode: FsAccessMode::ReadWrite,
//             timeout_secs: None,
//         };
//
//         let err = resolve_worker_config(&policy, &host, hash(), &problem, &task).unwrap_err();
//         assert_eq!(
//             err,
//             ConfigError::FsAccessExceedsLimit {
//                 model: ModelId("fast-ro-model".into()),
//                 requested: FsAccessMode::ReadWrite,
//                 max_allowed: FsAccessMode::ReadOnly,
//                 policy_version: 10,
//             }
//         );
//
//         // ReadOnly on the same model succeeds and picks up host's local API key + localhost URL
//         let ro_task = TaskSpec {
//             requested_fs_access_mode: FsAccessMode::ReadOnly,
//             ..task
//         };
//         let eff = resolve_worker_config(&policy, &host, hash(), &problem, &ro_task).unwrap();
//         assert_eq!(eff.fs_access_mode(), FsAccessMode::ReadOnly);
//         assert_eq!(eff.upstream().base_url, "http://127.0.0.1:11434/v1");
//         assert_eq!(eff.upstream().api_key_source, ApiKeySource::HostLocal);
//     }
//
//     #[test]
//     fn unlisted_model_behavior_tracks_admin_toggle_and_ro_ceiling() {
//         let mut policy = sample_policy();
//         let mut host = sample_host();
//         let unlisted = ModelId("local-qwen-32b".into());
//         host.worker.models.insert(unlisted.clone());
//         host.models.insert(
//             unlisted.clone(),
//             HostModelConfig {
//                 description: Some("Local test model".into()),
//                 max_fs_access_mode: None,
//                 base_url: Some("http://127.0.0.1:8080/v1".into()),
//                 has_local_api_key: false,
//             },
//         );
//         let problem = sample_problem();
//         let task = TaskSpec {
//             role: "inspect".into(),
//             instructions: "Read files".into(),
//             model: unlisted.clone(),
//             requested_fs_access_mode: FsAccessMode::ReadOnly,
//             timeout_secs: Some(120),
//         };
//
//         // Denied when unlisted_allowed = false
//         let err = resolve_worker_config(&policy, &host, hash(), &problem, &task).unwrap_err();
//         assert_eq!(
//             err,
//             ConfigError::UnlistedModelDisallowed {
//                 model: unlisted.clone(),
//                 policy_version: 10,
//             }
//         );
//
//         // Allowed as ReadOnly when unlisted_allowed = true, still blocked for ReadWrite
//         policy.models.unlisted_allowed = true;
//         let eff = resolve_worker_config(&policy, &host, hash(), &problem, &task).unwrap();
//         assert_eq!(eff.timeout_secs(), 120);
//
//         let rw_task = TaskSpec {
//             requested_fs_access_mode: FsAccessMode::ReadWrite,
//             ..task
//         };
//         let err = resolve_worker_config(&policy, &host, hash(), &problem, &rw_task).unwrap_err();
//         assert!(matches!(err, ConfigError::FsAccessExceedsLimit { .. }));
//     }
//
//     #[test]
//     fn upstream_url_validation_enforces_scheme_host_port_and_ipv4() {
//         let policy = sample_policy();
//         let allowed = &policy.models.allowed_upstreams;
//         let model = ModelId("m".into());
//
//         // Allowed: corporate HTTPS default 443 and local IPv4 arbitrary port
//         assert!(
//             validate_upstream_url(
//                 &model,
//                 "https://api.official.corporate.com/v1/messages",
//                 allowed,
//                 policy.version
//             )
//             .is_ok()
//         );
//         assert!(
//             validate_upstream_url(&model, "http://127.0.0.1:9999/v1", allowed, policy.version)
//                 .is_ok()
//         );
//
//         // Rejected: plaintext HTTP to corporate API
//         assert!(matches!(
//             validate_upstream_url(
//                 &model,
//                 "http://api.official.corporate.com/v1",
//                 allowed,
//                 policy.version
//             ),
//             Err(ConfigError::UpstreamNotAllowed { .. })
//         ));
//
//         // Rejected: wrong port on corporate API
//         assert!(matches!(
//             validate_upstream_url(
//                 &model,
//                 "https://api.official.corporate.com:8443/v1",
//                 allowed,
//                 policy.version
//             ),
//             Err(ConfigError::UpstreamNotAllowed { .. })
//         ));
//
//         // Rejected: hostname prefix spoof
//         assert!(matches!(
//             validate_upstream_url(
//                 &model,
//                 "https://api.official.corporate.com.attacker.test/v1",
//                 allowed,
//                 policy.version
//             ),
//             Err(ConfigError::UpstreamNotAllowed { .. })
//         ));
//
//         // Rejected: IPv6 loopback
//         assert!(matches!(
//             validate_upstream_url(&model, "http://[::1]:8080/v1", allowed, policy.version),
//             Err(ConfigError::InvalidUpstreamUrl { .. })
//         ));
//
//         // Rejected: embedded credentials
//         assert!(matches!(
//             validate_upstream_url(
//                 &model,
//                 "https://user:pass@api.official.corporate.com/v1",
//                 allowed,
//                 policy.version
//             ),
//             Err(ConfigError::InvalidUpstreamUrl { .. })
//         ));
//     }
//
//     #[test]
//     fn reserved_env_vars_are_rejected_case_insensitively() {
//         for bad in [
//             "SSL_CERT_FILE",
//             "http_proxy",
//             "LD_PRELOAD",
//             "ANTHROPIC_BASE_URL",
//             "SWARM_INTERNAL_TOKEN",
//         ] {
//             let mut env = BTreeMap::new();
//             env.insert(bad.into(), "evil".into());
//             assert_eq!(
//                 validate_env(&env),
//                 Err(ConfigError::ReservedEnvVar { key: bad.into() })
//             );
//         }
//
//         let mut ok_env = BTreeMap::new();
//         ok_env.insert("RUST_LOG".into(), "debug".into());
//         assert!(validate_env(&ok_env).is_ok());
//     }
//
//     #[test]
//     fn project_directory_guardrail_blocks_system_and_home_roots() {
//         for bad in [
//             "/",
//             "/etc",
//             "/home",
//             "/home/analyst",
//             "relative/dir",
//             "/home/analyst/../etc",
//         ] {
//             assert!(
//                 validate_project_dir(Path::new(bad), "analyst").is_err(),
//                 "expected {bad} to be rejected"
//             );
//         }
//
//         assert!(validate_project_dir(Path::new("/home/analyst/repos/app"), "analyst").is_ok());
//         assert!(validate_project_dir(Path::new("/mnt/nfs/team/project"), "analyst").is_ok());
//     }
//
//     #[test]
//     fn disabled_worker_model_is_filtered_from_host_defaults_but_fails_when_explicit() {
//         let mut policy = sample_policy();
//         policy
//             .models
//             .models
//             .get_mut(&ModelId("fast-ro-model".into()))
//             .unwrap()
//             .enabled = false;
//
//         let host = sample_host();
//
//         // Inherited from host pool -> silently filters out disabled model, keeps claude-opus
//         let default_problem = sample_problem();
//         let eff = resolve_planner_config(&policy, &host, hash(), &default_problem).unwrap();
//         assert_eq!(eff.available_worker_models().len(), 1);
//         assert_eq!(
//             eff.available_worker_models()[0].model,
//             ModelId("claude-opus".into())
//         );
//
//         // Explicitly requested in ProblemSpec -> fails loudly
//         let mut explicit_problem = sample_problem();
//         explicit_problem.worker = Some(WorkerSpec {
//             models: Some(BTreeSet::from([ModelId("fast-ro-model".into())])),
//             harness: None,
//         });
//         let err = resolve_planner_config(&policy, &host, hash(), &explicit_problem).unwrap_err();
//         assert_eq!(
//             err,
//             ConfigError::ModelDisabled {
//                 model: ModelId("fast-ro-model".into()),
//                 policy_version: 10,
//             }
//         );
//     }
//
//     #[test]
//     fn auditor_and_planner_honor_problem_overrides() {
//         let policy = sample_policy();
//         let host = sample_host();
//         let mut problem = sample_problem();
//         problem.planner = Some(PlannerSpec {
//             model: Some(ModelId("claude-opus".into())),
//             harness: Some(HarnessKind::Codex),
//         });
//         problem.auditor = Some(AuditorSpec {
//             model: Some(ModelId("claude-opus".into())),
//             harness: Some(HarnessKind::Claude),
//         });
//
//         let planner = resolve_planner_config(&policy, &host, hash(), &problem).unwrap();
//         assert_eq!(planner.harness().kind, HarnessKind::Codex);
//
//         let auditor = resolve_auditor_config(&policy, &host, hash(), &problem).unwrap();
//         assert_eq!(auditor.harness().kind, HarnessKind::Claude);
//         assert!(auditor.fail_closed_on_error());
//         assert!(auditor.reviewed_tools().contains("bash"));
//     }
// }
