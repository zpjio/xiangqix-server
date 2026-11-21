//! Multi-device delta sync HTTP routes.

use axum::extract::{Path, Query, State};
use axum::Json;
use serde::Deserialize;
use utoipa::IntoParams;
use xq_sync_proto::{
    EntityType, ProblemDetails, PullMode, PullResponse, PushRequest, PushResponse, SyncRecord,
};

use crate::error::ApiError;
use crate::extractors::AuthUser;
use crate::services::sync as sync_svc;
use crate::state::AppState;

#[derive(Debug, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct PullQueryParams {
    pub cursor: Option<i64>,
    pub limit: Option<u32>,
    pub mode: Option<PullMode>,
}

#[utoipa::path(
    post,
    path = "/v1/sync/push",
    tag = "Sync",
    request_body = PushRequest,
    responses(
        (status = 200, description = "Batch mutation outcomes", body = PushResponse),
        (status = 400, description = "Invalid batch or deviceId", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 503, description = "Sync temporarily disabled", body = ProblemDetails)
    )
)]
pub async fn push_mutations(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<PushRequest>,
) -> Result<Json<PushResponse>, ApiError> {
    if !state.config.features.sync_enabled {
        return Err(ApiError::service_unavailable(
            "sync_disabled",
            "cloud sync is currently disabled",
        ));
    }
    let resp = sync_svc::push_mutations(&state.db, auth.user_id, req).await?;
    Ok(Json(resp))
}

#[utoipa::path(
    get,
    path = "/v1/sync/pull",
    tag = "Sync",
    params(PullQueryParams),
    responses(
        (status = 200, description = "Incremental sync records", body = PullResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 503, description = "Sync temporarily disabled", body = ProblemDetails)
    )
)]
pub async fn pull_records(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(query): Query<PullQueryParams>,
) -> Result<Json<PullResponse>, ApiError> {
    if !state.config.features.sync_enabled {
        return Err(ApiError::service_unavailable(
            "sync_disabled",
            "cloud sync is currently disabled",
        ));
    }
    let resp = sync_svc::pull_records(
        &state.db,
        auth.user_id,
        query.cursor.unwrap_or(0),
        query.limit,
        query.mode.unwrap_or_default(),
    )
    .await?;
    Ok(Json(resp))
}

#[utoipa::path(
    get,
    path = "/v1/sync/records/{entity_type}/{entity_id}",
    tag = "Sync",
    params(
        ("entity_type" = EntityType, Path, description = "Entity type"),
        ("entity_id" = String, Path, description = "Entity ID")
    ),
    responses(
        (status = 200, description = "Full single sync record", body = SyncRecord),
        (status = 400, description = "Invalid entityId", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Record not found", body = ProblemDetails),
        (status = 503, description = "Sync temporarily disabled", body = ProblemDetails)
    )
)]
pub async fn get_record(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((entity_type, entity_id)): Path<(EntityType, String)>,
) -> Result<Json<SyncRecord>, ApiError> {
    if !state.config.features.sync_enabled {
        return Err(ApiError::service_unavailable(
            "sync_disabled",
            "cloud sync is currently disabled",
        ));
    }
    let rec = sync_svc::get_record(&state.db, auth.user_id, entity_type, &entity_id).await?;
    Ok(Json(rec))
}
