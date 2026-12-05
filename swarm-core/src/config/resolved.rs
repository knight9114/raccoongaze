use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConfigError {}

pub struct ResolvedPlannerConfig {}

pub struct ResolvedWorkerConfig {}
