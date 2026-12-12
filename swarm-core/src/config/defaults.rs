use std::collections::{BTreeMap, BTreeSet};

use crate::config::{
    policy::{
        AccessPolicy, AdminPolicy, AuditPolicy, McpPolicy, ModelsPolicy, ProblemPolicy,
        RLimitPolicy,
    },
    primitives::{
        AgentRole, AllowedScheme, AllowedUpstream, FsAccessMode, McpAccessTier, PolicyVersion,
        PortRule, ScalarPolicy, SetPolicy, TogglePolicy, ToolCategory,
    },
};

const GIB: u64 = 1024 * 1024 * 1024;

// Virtual address space (RLIMIT_AS), not physical RAM.
// Node 24's undici/llhttp reserves ~10 GiB of PROT_NONE Wasm guard pages
// on top of V8's 4 GiB pointer-compression cage.
pub const DEFAULT_MAX_MEMORY_BYTES: u64 = 64 * GIB;
pub const MIN_MAX_MEMORY_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
pub const MAX_MAX_MEMORY_BYTES: u64 = 128 * GIB;

// Multi-hour timeout bounds for large models and deep tasks.
pub const DEFAULT_TASK_TIMEOUT_SECS: u64 = 30 * 60; // 30 minutes
pub const MIN_TASK_TIMEOUT_SECS: u64 = 60; // 1 minute
pub const MAX_TASK_TIMEOUT_SECS: u64 = 6 * 60 * 60; // 6 hours

pub const DEFAULT_PLANNER_TIMEOUT_SECS: u64 = 15 * 60; // 15 minutes
pub const MIN_PLANNER_TIMEOUT_SECS: u64 = 60; // 1 minute
pub const MAX_PLANNER_TIMEOUT_SECS: u64 = 2 * 60 * 60; // 2 hours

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
            allowed_upstreams: BTreeSet::from([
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
            models: BTreeMap::new(),
            unlisted_allowed: false,
            unlisted_fs_access_mode: ScalarPolicy::Locked {
                value: FsAccessMode::ReadOnly,
            },
        },
        audit: AuditPolicy {
            on_task_proposed: TogglePolicy::Locked { value: true },
            on_worker_tool: TogglePolicy::Locked { value: true },
            reviewed_tools: SetPolicy::SupersetOf {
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
            max_memory_bytes: ScalarPolicy::Bounded {
                default: DEFAULT_MAX_MEMORY_BYTES,
                min: Some(MIN_MAX_MEMORY_BYTES),
                max: Some(MAX_MAX_MEMORY_BYTES),
            },
            max_cpu_secs: ScalarPolicy::Bounded {
                default: 14400,
                min: Some(30),
                max: Some(36000),
            },
            max_open_files: ScalarPolicy::Bounded {
                default: 4096,
                min: Some(128),
                max: Some(8192),
            },
            max_processes: ScalarPolicy::Bounded {
                default: 2048,
                min: Some(64),
                max: Some(8192),
            },
        },
        problems: ProblemPolicy {
            max_planner_turns: ScalarPolicy::Bounded {
                default: 20,
                min: Some(1),
                max: Some(50),
            },
            max_parallel_workers: ScalarPolicy::Bounded {
                default: 4,
                min: Some(1),
                max: Some(8),
            },
            task_timeout_secs: ScalarPolicy::Bounded {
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
            unlisted_access_tier: McpAccessTier::Mutating,
            unlisted_allowed_roles: BTreeSet::from([AgentRole::Worker]),
            servers: BTreeMap::new(),
        },
        access: AccessPolicy {
            allowed_users: SetPolicy::SupersetOf {
                default: BTreeSet::from(["admin@localhost".to_string()]),
                required: BTreeSet::new(),
            },
            admin_users: SetPolicy::SupersetOf {
                // TODO: update with actual admin creds
                default: BTreeSet::from(["admin@localhost".to_string()]),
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
