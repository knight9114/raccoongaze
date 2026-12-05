use std::collections::BTreeMap;

use crate::config::primitives::{AgentRole, FsAccessMode, ModelId, PolicyVersion};

pub struct AdminPolicy {
    pub version: PolicyVersion,
    pub models: ModelsPolicy,
    pub audit: AuditPolicy,
}

pub struct ModelsPolicy {
    base_url: String,
    models: BTreeMap<ModelId, ModelSpec>,
    unlisted_allowed: bool,
    unlisted_fs_access_mode: FsAccessMode,
}

pub struct ModelSpec {
    enabled: bool,
    allowed_roles: Vec<AgentRole>,
    description: String,
    fs_access_mode: FsAccessMode,
    base_url: Option<String>,
    api_key: Option<String>,
}

pub struct AuditPolicy {
    on_task_proposed: bool,
    on_worker_tool: bool,
    reviewed_tools: Vec<String>,
    fail_closed_on_error: bool,
}
