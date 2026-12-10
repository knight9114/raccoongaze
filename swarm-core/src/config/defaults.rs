use std::collections::{BTreeMap, BTreeSet};

use crate::config::{
    policy::{AdminPolicy, AuditPolicy, McpPolicy, ModelsPolicy, ProblemPolicy, RLimitPolicy},
    primitives::{
        AgentRole, AllowedScheme, AllowedUpstream, FsAccessMode, McpAccessTier, PolicyVersion,
        PortRule, ScalarPolicy, SetPolicy, TogglePolicy, ToolCategory,
    },
};

/// Generates a fail-closed seed `AdminPolicy` v1 for bootstrapping an empty database.
/// Admins should add their organization's models and corporate upstream host via the UI/CLI.
pub fn bootstrap_admin_policy(default_base_url: impl Into<String>) -> AdminPolicy {
    AdminPolicy {
        version: PolicyVersion(1),
        models: ModelsPolicy {
            default_base_url: default_base_url.into(),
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
                default: 8 * 1024 * 1024 * 1024, // 4 GiB
                min: Some(512 * 1024 * 1024),    // 512 MiB
                max: Some(64 * 1024 * 1024 * 1024),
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
                default: 600,
                min: Some(30),
                max: Some(3600),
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
