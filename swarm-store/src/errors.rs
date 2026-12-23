use std::path::PathBuf;

use thiserror::Error;

use swarm_core::{config::resolver::ConfigError, protocol::ProblemId, state::TransitionError};

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),

    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("configuration policy error: {0}")]
    Config(#[from] ConfigError),

    #[error("state transition error: {0}")]
    Transition(#[from] TransitionError),

    #[error(
        "optimistic lock conflict on problem '{problem_id}' (expected revision {expected_revision})"
    )]
    OptimisticLockConflict {
        problem_id: ProblemId,
        expected_revision: u64,
    },

    #[error(
        "planner turn mismatch on problem '{problem_id}' (expected turn {expected_turn}, got {actual_turn})"
    )]
    TurnMismatch {
        problem_id: ProblemId,
        expected_turn: u64,
        actual_turn: u64,
    },

    #[error("record not found: {0}")]
    NotFound(String),

    #[error("SQLite database cannot be placed on NFS: {}", .0.display())]
    NfsDatabaseUnsupported(PathBuf),

    #[error("invalid database path: {}", .0.display())]
    InvalidDbPath(PathBuf),

    #[error("invalid planner output: {0}")]
    InvalidPlannerOutput(String),

    #[error("policy version conflict (expected v{expected_version}, current v{current_version})")]
    PolicyVersionConflict {
        expected_version: u64,
        current_version: u64,
    },

    #[error("node '{node_id}' is already owned by a different user")]
    NodeOwnershipConflict { node_id: String },
}
