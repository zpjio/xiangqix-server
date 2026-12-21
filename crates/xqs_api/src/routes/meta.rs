//! Liveness, readiness, capability discovery, and OpenAPI schema endpoints.

use std::time::Duration;

use axum::extract::State;
use axum::Json;
use chrono::Utc;
use xq_sync_proto::{HealthResponse, MetaResponse, ProblemDetails, PROTOCOL_VERSION};

use crate::error::ApiError;
use crate::services::ai_gateway::resolve_task_route;
use crate::state::AppState;

/// Process liveness probe.
#[utoipa::path(
    get,
    path = "/healthz",
    tag = "Meta",
    responses(
        (status = 200, description = "Service process is alive", body = HealthResponse)
    )
)]
pub async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        ok: true,
        service: "xiangqix-server".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        timestamp_ms: Utc::now().timestamp_millis(),
    })
}

/// Dependency readiness probe (`SELECT 1` on PostgreSQL + ephemeral/Redis ping).
#[utoipa::path(
    get,
    path = "/readyz",
    tag = "Meta",
    responses(
        (status = 200, description = "Dependencies ready", body = HealthResponse),
        (status = 503, description = "Database or Redis unavailable", body = ProblemDetails)
    )
)]
pub async fn readyz(State(state): State<AppState>) -> Result<Json<HealthResponse>, ApiError> {
    let probe = tokio::time::timeout(Duration::from_secs(2), async {
        sqlx::query("SELECT 1")
            .execute(&state.db)
            .await
            .map_err(|e| format!("database probe failed: {e}"))?;
        state
            .ephemeral
            .ping()
            .await
            .map_err(|e| format!("ephemeral store probe failed: {e}"))?;
        Ok::<(), String>(())
    })
    .await;

    match probe {
        Ok(Ok(())) => Ok(Json(HealthResponse {
            ok: true,
            service: "xiangqix-server".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            timestamp_ms: Utc::now().timestamp_millis(),
        })),
        Ok(Err(msg)) => Err(ApiError::service_unavailable("dependency_unavailable", msg)),
        Err(_) => Err(ApiError::service_unavailable(
            "readiness_timeout",
            "dependency readiness probe timed out",
        )),
    }
}

/// Client capability discovery, feature flags, and minimum supported versions.
#[utoipa::path(
    get,
    path = "/v1/meta",
    tag = "Meta",
    responses(
        (status = 200, description = "Runtime capabilities and feature flags", body = MetaResponse)
    )
)]
pub async fn v1_meta(State(state): State<AppState>) -> Json<MetaResponse> {
    let mut features = state.config.features.clone();
    if !features.vision_enabled {
        let route = resolve_task_route(&state, "vision_fallback").await;
        if route.enabled
            && (state.local_vision.is_ready()
                || route.primary.is_some()
                || route.fallback.is_some())
        {
            features.vision_enabled = true;
        }
    }
    Json(MetaResponse {
        service: "xiangqix-server".to_string(),
        api_version: "v1".to_string(),
        protocol_version: PROTOCOL_VERSION,
        login_methods: state.config.login_methods(),
        min_client_versions: state.config.min_client_versions.clone(),
        features,
        server_time_ms: Utc::now().timestamp_millis(),
    })
}

/// Serves the compiled OpenAPI 3.1 contract document (gated by `XQS_EXPOSE_OPENAPI`).
pub async fn openapi_json(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !state.config.expose_openapi {
        return Err(ApiError::not_found("not_found", "resource not found"));
    }
    Ok(Json(state.openapi_json.clone()))
}
