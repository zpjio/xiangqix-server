//! Account profile, device session management, and entitlement inspection routes.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::Utc;
use uuid::Uuid;
use xq_sync_proto::{
    DevicesResponse, EntitlementsResponse, PlanFeaturesDto, ProblemDetails, RedeemRequest,
    RedeemResponse, UpdateProfileRequest, UsageDto, UserProfile,
};

use crate::error::ApiError;
use crate::extractors::AuthUser;
use crate::services::auth as auth_svc;
use crate::services::entitlements::{
    count_active_devices, count_active_games, load_effective_entitlement_pool,
};
use crate::state::AppState;

#[utoipa::path(
    get,
    path = "/v1/me",
    tag = "Account",
    responses(
        (status = 200, description = "Authenticated user profile", body = UserProfile),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn get_me(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<UserProfile>, ApiError> {
    let profile = auth_svc::load_user_profile_pool(&state.db, auth.user_id).await?;
    Ok(Json(profile))
}

#[utoipa::path(
    patch,
    path = "/v1/me",
    tag = "Account",
    request_body = UpdateProfileRequest,
    responses(
        (status = 200, description = "Updated user profile", body = UserProfile),
        (status = 400, description = "Invalid profile update", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn patch_me(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<UpdateProfileRequest>,
) -> Result<Json<UserProfile>, ApiError> {
    let profile = auth_svc::update_profile(&state.db, auth.user_id, req).await?;
    Ok(Json(profile))
}

#[utoipa::path(
    get,
    path = "/v1/me/devices",
    tag = "Account",
    responses(
        (status = 200, description = "Active logged-in devices", body = DevicesResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn get_devices(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<DevicesResponse>, ApiError> {
    let devices = auth_svc::list_devices(&state.db, auth.user_id, auth.session_id).await?;
    Ok(Json(DevicesResponse { devices }))
}

#[utoipa::path(
    delete,
    path = "/v1/me/devices/{session_id}",
    tag = "Account",
    params(
        ("session_id" = Uuid, Path, description = "Device session UUID to revoke")
    ),
    responses(
        (status = 204, description = "Device session revoked"),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Session not found", body = ProblemDetails)
    )
)]
pub async fn delete_device(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(session_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    auth_svc::revoke_device(&state.db, auth.user_id, session_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/v1/me/entitlements",
    tag = "Entitlements",
    responses(
        (status = 200, description = "Effective plan limits and usage counters", body = EntitlementsResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn get_entitlements(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<EntitlementsResponse>, ApiError> {
    let now = Utc::now();
    let eff = load_effective_entitlement_pool(&state.db, auth.user_id, now).await?;
    let synced_games = count_active_games(&state.db, auth.user_id).await?;
    let active_devices = count_active_devices(&state.db, auth.user_id, now).await?;

    let vision_key = format!("vision:day:{}:{}", auth.user_id, now.format("%Y%m%d"));
    let vision_used_today = state
        .ephemeral
        .get(&vision_key)
        .await
        .ok()
        .flatten()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);

    Ok(Json(EntitlementsResponse {
        plan_code: eff.plan_code,
        plan_name: eff.plan_name,
        expires_at: eff.expires_at.map(|dt| dt.timestamp_millis()),
        features: PlanFeaturesDto::from(&eff.features),
        usage: UsageDto {
            synced_games,
            active_devices,
            vision_used_today,
        },
    }))
}

#[utoipa::path(
    post,
    path = "/v1/redeem",
    tag = "Entitlements",
    request_body = RedeemRequest,
    responses(
        (status = 200, description = "Code redeemed", body = RedeemResponse),
        (status = 501, description = "Code redemption is scheduled for Phase 2", body = ProblemDetails)
    )
)]
pub async fn redeem_code() -> Result<Json<RedeemResponse>, ApiError> {
    Err(ApiError::not_implemented(
        "code redemption is scheduled for Phase 2",
    ))
}
