use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;

use swarm_core::state::TransitionError;
use swarm_store::StoreError;

#[derive(Debug)]
pub enum ApiError {
    BadRequest(String),
    Forbidden(String),
    Store(StoreError),
}

impl From<StoreError> for ApiError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = match &self {
            Self::Forbidden(msg) => (StatusCode::FORBIDDEN, "forbidden", msg.clone()),
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, "bad_request", msg.clone()),
            Self::Store(err) => match err {
                StoreError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found", err.to_string()),
                StoreError::Config(_) => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "policy_rejected",
                    err.to_string(),
                ),
                StoreError::OptimisticLockConflict { .. } => {
                    (StatusCode::CONFLICT, "revision_conflict", err.to_string())
                }
                StoreError::TurnMismatch { .. } => {
                    (StatusCode::CONFLICT, "turn_mismatch", err.to_string())
                }
                StoreError::InvalidPlannerOutput(msg) => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_planner_output",
                    msg.clone(),
                ),
                StoreError::Transition(
                    TransitionError::UnknownTaskId(_) | TransitionError::DuplicateTaskId(_),
                ) => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_planner_output",
                    err.to_string(),
                ),
                StoreError::Transition(_) => {
                    (StatusCode::CONFLICT, "invalid_transition", err.to_string())
                }
                StoreError::NfsDatabaseUnsupported(_) | StoreError::InvalidDbPath(_) => {
                    tracing::error!(error = %err, "storage config error");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "storage_config_error",
                        "internal storage configuration error".to_string(),
                    )
                }
                StoreError::Sqlx(_) | StoreError::Migrate(_) | StoreError::Json(_) => {
                    tracing::error!(error = %err, "internal store error");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "internal server error".to_string(),
                    )
                }
                StoreError::PolicyVersionConflict { .. } => (
                    StatusCode::CONFLICT,
                    "policy_version_conflict",
                    err.to_string(),
                ),
                StoreError::NodeOwnershipConflict { .. } => (
                    StatusCode::FORBIDDEN,
                    "node_ownership_conflict",
                    err.to_string(),
                ),
            },
        };

        let body = json!({
            "error": code,
            "message": message,
        });
        (status, Json(body)).into_response()
    }
}
