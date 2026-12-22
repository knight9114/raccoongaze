use std::collections::{BTreeMap, BTreeSet};

use crate::config::{
    policy::{
        AccessPolicy, AdminPolicy, AuditPolicy, McpPolicy, ModelsPolicy, ProblemPolicy,
        RLimitPolicy,
    },
    primitives::{
        AgentRole, AllowedScheme, AllowedUpstream, FsAccessMode, McpAccessMode, PolicyVersion,
        PortRule, PolicyScalar, PolicySet, PolicyToggle, ToolCategory,
    },
};

// ------------------------------------------------------------------------
//  Constants
// ------------------------------------------------------------------------

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;

pub const DEFAULT_MAX_MEMORY_BYTES: u64 = 64 * GIB;
pub const MIN_MAX_MEMORY_BYTES: u64 = 512 * MIB;
pub const MAX_MAX_MEMORY_BYTES: u64 = 128 * GIB;

pub const DEFAULT_MAX_CPU_SECS: u64 = 4 * HOUR;
pub const MIN_MAX_CPU_SECS: u64 = 30;
pub const MAX_MAX_CPU_SECS: u64 = 10 * HOUR;

pub const DEFAULT_MAX_OPEN_FILES: u64 = 2048;
pub const MIN_MAX_OPEN_FILES: u64 = 128;
pub const MAX_MAX_OPEN_FILES: u64 = 8192;

pub const DEFAULT_MAX_PROCESSES: u64 = 2048;
pub const MIN_MAX_PROCESSES: u64 = 64;
pub const MAX_MAX_PROCESSES: u64 = 8192;

pub const DEFAULT_MAX_PLANNER_TURNS: u64 = 20;
pub const MIN_MAX_PLANNER_TURNS: u64 = 1;
pub const MAX_MAX_PLANNER_TURNS: u64 = 50;

pub const DEFAULT_MAX_PARALLEL_WORKERS: u64 = 4;
pub const MIN_MAX_PARALLEL_WORKERS: u64 = 1;
pub const MAX_MAX_PARALLEL_WORKERS: u64 = 8;

pub const DEFAULT_TASK_TIMEOUT_SECS: u64 = 2 * HOUR;
pub const MIN_TASK_TIMEOUT_SECS: u64 = 1 * MINUTE;
pub const MAX_TASK_TIMEOUT_SECS: u64 = 12 * HOUR;

pub const DEFAULT_PLANNER_TIMEOUT_SECS: u64 = 2 * HOUR;
pub const MIN_PLANNER_TIMEOUT_SECS: u64 = 1 * MINUTE;
pub const MAX_PLANNER_TIMEOUT_SECS: u64 = 12 * HOUR;

pub const DEFAULT_MAX_CONTEXT_SIZE: u64 = 128_000;

// ------------------------------------------------------------------------
//  Bootstrap
// ------------------------------------------------------------------------

/// Generates a fail-closed seed `AdminPolicy` v1 for bootstrapping an empty database.
/// Admins should add their organization's models and corporate upstream host via the UI/CLI.
pub fn bootstrap_admin_policy(default_base_url: impl Into<String>) -> AdminPolicy {
    let default_base_url = default_base_url.into();
    let mut allowed_upstreams = BTreeSet::from([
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
    ]);

    if let Ok(parsed) = url::Url::parse(&default_base_url)
        && let Some(port) = parsed.port_or_known_default()
    {
        let scheme = match parsed.scheme() {
            "https" => Some(AllowedScheme::HttpsOnly),
            "http" => Some(AllowedScheme::HttpOrHttps),
            _ => None,
        };
        let host = match parsed.host() {
            Some(url::Host::Domain(d)) => Some(d.to_ascii_lowercase()),
            Some(url::Host::Ipv4(ip)) => Some(ip.to_string()),
            _ => None,
        };
        if let (Some(scheme), Some(host)) = (scheme, host)
            && host != "127.0.0.1"
            && host != "localhost"
        {
            allowed_upstreams.insert(AllowedUpstream {
                scheme,
                host,
                port: PortRule::Exact { port },
            });
        }
    }

    AdminPolicy {
        version: PolicyVersion(1),
        models: ModelsPolicy {
            default_base_url,
            default_tls_server_name: None,
            allowed_upstreams,
            require_upstream_mtls: true,
            models: BTreeMap::new(),
            unlisted_allowed: false,
            unlisted_fs_access_mode: PolicyScalar::Locked {
                value: FsAccessMode::ReadOnly,
            },
        },
        audit: AuditPolicy {
            on_task_proposed: PolicyToggle::Locked { value: true },
            on_worker_tool: PolicyToggle::Locked { value: true },
            reviewed_tools: PolicySet::SupersetOf {
                default: BTreeSet::from([
                    ToolCategory::ShellExec,
                    ToolCategory::FileWrite,
                    ToolCategory::FileDelete,
                    ToolCategory::Network,
                    ToolCategory::McpTool,
                    ToolCategory::Subagent,
                ]),
                required: BTreeSet::from([
                    ToolCategory::ShellExec,
                    ToolCategory::FileDelete,
                    ToolCategory::Network,
                ]),
            },
            fail_closed_on_error: true,
        },
        rlimits: RLimitPolicy {
            max_memory_bytes: PolicyScalar::Bounded {
                default: DEFAULT_MAX_MEMORY_BYTES,
                min: Some(MIN_MAX_MEMORY_BYTES),
                max: Some(MAX_MAX_MEMORY_BYTES),
            },
            max_cpu_secs: PolicyScalar::Bounded {
                default: DEFAULT_MAX_CPU_SECS,
                min: Some(MIN_MAX_CPU_SECS),
                max: Some(MAX_MAX_CPU_SECS),
            },
            max_open_files: PolicyScalar::Bounded {
                default: DEFAULT_MAX_OPEN_FILES,
                min: Some(MIN_MAX_OPEN_FILES),
                max: Some(MAX_MAX_OPEN_FILES),
            },
            max_processes: PolicyScalar::Bounded {
                default: DEFAULT_MAX_PROCESSES,
                min: Some(MIN_MAX_PROCESSES),
                max: Some(MAX_MAX_PROCESSES),
            },
        },
        problems: ProblemPolicy {
            max_planner_turns: PolicyScalar::Bounded {
                default: DEFAULT_MAX_PLANNER_TURNS,
                min: Some(MIN_MAX_PLANNER_TURNS),
                max: Some(MAX_MAX_PLANNER_TURNS),
            },
            max_parallel_workers: PolicyScalar::Bounded {
                default: DEFAULT_MAX_PARALLEL_WORKERS,
                min: Some(MIN_MAX_PARALLEL_WORKERS),
                max: Some(MAX_MAX_PARALLEL_WORKERS),
            },
            task_timeout_secs: PolicyScalar::Bounded {
                default: DEFAULT_TASK_TIMEOUT_SECS,
                min: Some(MIN_TASK_TIMEOUT_SECS),
                max: Some(MAX_TASK_TIMEOUT_SECS),
            },
        },
        mcp: McpPolicy {
            allowed_upstreams: BTreeSet::new(),
            require_upstream_mtls: true,
            allow_stdio_servers: false,
            unlisted_allowed: false,
            unlisted_access_tier: McpAccessMode::Mutating,
            unlisted_allowed_roles: BTreeSet::from([AgentRole::Worker]),
            servers: BTreeMap::new(),
        },
        access: AccessPolicy {
            allowed_users: PolicySet::SupersetOf {
                default: BTreeSet::new(),
                required: BTreeSet::new(),
            },
            admin_users: PolicySet::SupersetOf {
                // TODO: update with actual admin creds
                default: BTreeSet::new(),
                required: BTreeSet::new(),
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::resolver::{resolve_scalar, resolve_set};

    #[test]
    fn bootstrap_policy_has_self_consistent_bounds() {
        let p = bootstrap_admin_policy("http://127.0.0.1:8080/v1");

        assert!(resolve_scalar("mem", p.version, &p.rlimits.max_memory_bytes, None).is_ok());
        assert!(resolve_scalar("cpu", p.version, &p.rlimits.max_cpu_secs, None).is_ok());
        assert!(resolve_scalar("fd", p.version, &p.rlimits.max_open_files, None).is_ok());
        assert!(resolve_scalar("procs", p.version, &p.rlimits.max_processes, None).is_ok());
        assert!(resolve_scalar("turns", p.version, &p.problems.max_planner_turns, None).is_ok());
        assert!(
            resolve_scalar("workers", p.version, &p.problems.max_parallel_workers, None).is_ok()
        );
        assert!(resolve_scalar("timeout", p.version, &p.problems.task_timeout_secs, None).is_ok());
        assert!(resolve_set("tools", p.version, &p.audit.reviewed_tools, None).is_ok());
    }
}
