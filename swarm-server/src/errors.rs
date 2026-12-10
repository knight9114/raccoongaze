use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use swarm_store::StoreError;

pub struct ApiError(pub StoreError);

impl From<StoreError> for ApiError {
    fn from(err: StoreError) -> Self {
        Self(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = match &self.0 {
            StoreError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found", self.0.to_string()),
            StoreError::Config(_) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "policy_rejected",
                self.0.to_string(),
            ),
            StoreError::OptimisticLockConflict { .. } => {
                (StatusCode::CONFLICT, "revision_conflict", self.0.to_string())
            }
            StoreError::TurnMismatch { .. } => {
                (StatusCode::CONFLICT, "turn_mismatch", self.0.to_string())
            }
            StoreError::Transition(_) => (
                StatusCode::CONFLICT,
                "invalid_transition",
                self.0.to_string(),
            ),
            StoreError::NfsDatabaseUnsupported(_) | StoreError::InvalidDbPath(_) => {
                tracing::error!(error = %self.0, "storage config error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "storage_config_error",
                    "internal storage configuration error".to_string(),
                )
            }
            StoreError::Sqlx(_) | StoreError::Migrate(_) | StoreError::Json(_) => {
                tracing::error!(error = %self.0, "internal store error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "internal server error".to_string(),
                )
            }
        };

        let body = json!({
            "error": code,
            "message": message,
        });
        (status, Json(body)).into_response()
    }
}
