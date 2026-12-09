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
        let (status, code) = match &self.0 {
            StoreError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            StoreError::Config(_) => (StatusCode::UNPROCESSABLE_ENTITY, "policy_rejected"),
            StoreError::OptimisticLockConflict { .. } => (StatusCode::CONFLICT, "revision_conflict"),
            StoreError::TurnMismatch { .. } => (StatusCode::CONFLICT, "turn_mismatch"),
            StoreError::Transition(_) => (StatusCode::CONFLICT, "invalid_transition"),
            StoreError::NfsDatabaseUnsupported(_) | StoreError::InvalidDbPath(_) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "storage_config_error")
            }
            StoreError::Sqlx(_) | StoreError::Migrate(_) | StoreError::Json(_) => {
                tracing::error!(error = %self.0, "internal store error");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
            }
        };

        let body = json!({
            "error": code,
            "message": self.0.to_string(),
        });
        (status, Json(body)).into_response()
    }
}
