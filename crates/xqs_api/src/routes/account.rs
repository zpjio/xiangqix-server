//! Account profile, device session management, and entitlement inspection routes.

use axum::extract::{Path, State};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::Row;
use utoipa::ToSchema;
use uuid::Uuid;
use xq_sync_proto::{
    DevicesResponse, EntitlementsResponse, PlanFeaturesDto, ProblemDetails, RedeemRequest,
    RedeemResponse, UpdateProfileRequest, UsageDto, UserProfile,
};

use crate::error::ApiError;
use crate::extractors::AuthUser;
use crate::routes::auth::{extract_client_ip, ClientPeer};
use crate::services::auth as auth_svc;
use crate::services::entitlements::{
    count_active_devices, count_active_games, load_effective_entitlement_pool,
};
use crate::state::AppState;

const REDEEM_RL_WINDOW_SEC: u64 = 600;
const REDEEM_RL_PER_USER: i64 = 10;
const REDEEM_RL_PER_IP: i64 = 30;

pub const ENTITLEMENT_TOKEN_HEADER: HeaderName =
    HeaderName::from_static("x-xiangqix-entitlement-token");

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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeleteAccountResponse {
    pub deleted: bool,
    pub deleted_at: i64,
}

#[utoipa::path(
    delete,
    path = "/v1/me",
    tag = "Account",
    responses(
        (status = 200, description = "Account permanently deleted and identities released", body = DeleteAccountResponse),
        (status = 401, description = "Unauthorized or session revoked", body = ProblemDetails),
        (status = 403, description = "Account disabled", body = ProblemDetails),
        (status = 429, description = "Rate limited", body = ProblemDetails)
    )
)]
pub async fn delete_me(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<DeleteAccountResponse>, ApiError> {
    let deleted_at = auth_svc::delete_account(&state, auth.user_id).await?;
    Ok(Json(DeleteAccountResponse {
        deleted: true,
        deleted_at,
    }))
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
) -> Result<(HeaderMap, Json<EntitlementsResponse>), ApiError> {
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

    let expires_at_ms = eff.expires_at.map(|dt| dt.timestamp_millis());
    let mut headers = HeaderMap::new();
    if let Ok(lease) = state.jwt.sign_entitlement_lease(
        auth.user_id,
        auth.session_id,
        &eff.plan_code,
        expires_at_ms,
        eff.features.link_auto_play,
        now.timestamp(),
    ) {
        if let Ok(hv) = HeaderValue::from_str(&lease) {
            headers.insert(ENTITLEMENT_TOKEN_HEADER, hv);
        }
    }

    Ok((
        headers,
        Json(EntitlementsResponse {
            plan_code: eff.plan_code,
            plan_name: eff.plan_name,
            expires_at: expires_at_ms,
            features: PlanFeaturesDto::from(&eff.features),
            usage: UsageDto {
                synced_games,
                active_devices,
                vision_used_today,
            },
        }),
    ))
}

pub fn normalize_redeem_code(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .flat_map(char::to_uppercase)
        .collect()
}

pub fn hash_redeem_code(raw: &str) -> Vec<u8> {
    let norm = normalize_redeem_code(raw);
    Sha256::digest(norm.as_bytes()).to_vec()
}

#[utoipa::path(
    post,
    path = "/v1/redeem",
    tag = "Entitlements",
    request_body = RedeemRequest,
    responses(
        (status = 200, description = "Code redeemed", body = RedeemResponse),
        (status = 400, description = "Invalid or expired code", body = ProblemDetails),
        (status = 409, description = "Code already redeemed", body = ProblemDetails)
    )
)]
pub async fn redeem_code(
    State(state): State<AppState>,
    auth: AuthUser,
    headers: HeaderMap,
    ClientPeer(peer): ClientPeer,
    Json(req): Json<RedeemRequest>,
) -> Result<Json<RedeemResponse>, ApiError> {
    let client_ip = extract_client_ip(&headers, state.config.trust_proxy, peer);
    let user_rl_key = format!("redeem:rl:u:{}", auth.user_id);
    if let Ok(cnt) = state
        .ephemeral
        .incr_with_ttl(&user_rl_key, REDEEM_RL_WINDOW_SEC)
        .await
    {
        if cnt > REDEEM_RL_PER_USER {
            return Err(ApiError::too_many_requests(
                "redeem_rate_limited",
                "兑换操作过于频繁，请 10 分钟后再试",
            ));
        }
    }
    let ip_rl_key = format!("redeem:rl:ip:{client_ip}");
    if let Ok(cnt) = state
        .ephemeral
        .incr_with_ttl(&ip_rl_key, REDEEM_RL_WINDOW_SEC)
        .await
    {
        if cnt > REDEEM_RL_PER_IP {
            return Err(ApiError::too_many_requests(
                "redeem_rate_limited",
                "当前网络兑换请求过于频繁，请稍后再试",
            ));
        }
    }

    let normalized = normalize_redeem_code(&req.code);
    if normalized.len() < 6 || normalized.len() > 64 {
        return Err(ApiError::bad_request(
            "invalid_redeem_code",
            "兑换码格式无效",
        ));
    }
    let code_hash = Sha256::digest(normalized.as_bytes()).to_vec();
    let now = Utc::now();

    let mut tx = state.db.begin().await?;
    let row = sqlx::query(
        r#"
        SELECT id, batch, plan_code, duration_days, max_uses, used_count, expires_at
        FROM redeem_codes
        WHERE code_hash = $1
        FOR UPDATE
        "#,
    )
    .bind(&code_hash)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = row else {
        return Err(ApiError::bad_request(
            "invalid_redeem_code",
            "兑换码不存在或输入有误",
        ));
    };

    let code_id: Uuid = row.get("id");
    let batch: String = row.get("batch");
    let plan_code: String = row.get("plan_code");
    let duration_days: i32 = row.get("duration_days");
    let max_uses: i32 = row.get("max_uses");
    let used_count: i32 = row.get("used_count");
    let expires_at: Option<DateTime<Utc>> = row.get("expires_at");

    if let Some(exp) = expires_at {
        if exp <= now {
            return Err(ApiError::bad_request(
                "redeem_code_expired",
                "该兑换码已过期",
            ));
        }
    }
    if used_count >= max_uses {
        return Err(ApiError::conflict(
            "redeem_code_exhausted",
            "该兑换码已被领完或已达使用次数上限",
        ));
    }

    let dup: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM redemptions WHERE code_id = $1 AND user_id = $2 LIMIT 1")
            .bind(code_id)
            .bind(auth.user_id)
            .fetch_optional(&mut *tx)
            .await?;
    if dup.is_some() {
        return Err(ApiError::conflict(
            "already_redeemed",
            "您的账号已使用过该兑换码",
        ));
    }

    let current_max_end: Option<DateTime<Utc>> = sqlx::query_scalar(
        r#"
        SELECT MAX(ends_at)
        FROM entitlements
        WHERE user_id = $1 AND plan_code = $2 AND ends_at > $3
        "#,
    )
    .bind(auth.user_id)
    .bind(&plan_code)
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;

    let base_start = current_max_end.unwrap_or(now);
    let ends_at = base_start + Duration::days(i64::from(duration_days.max(1)));

    let entitlement_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO entitlements (user_id, plan_code, source, source_ref, starts_at, ends_at)
        VALUES ($1, $2, 'redeem', $3, $4, $5)
        RETURNING id
        "#,
    )
    .bind(auth.user_id)
    .bind(&plan_code)
    .bind(format!("batch:{batch}:{code_id}"))
    .bind(now)
    .bind(ends_at)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query("UPDATE redeem_codes SET used_count = used_count + 1 WHERE id = $1")
        .bind(code_id)
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        r#"
        INSERT INTO redemptions (code_id, user_id, entitlement_id, redeemed_at)
        VALUES ($1, $2, $3, $4)
        "#,
    )
    .bind(code_id)
    .bind(auth.user_id)
    .bind(entitlement_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO audit_log (user_id, actor, action, detail)
        VALUES ($1, 'user', 'redeem_code', $2)
        "#,
    )
    .bind(auth.user_id)
    .bind(json!({
        "codeId": code_id,
        "batch": batch,
        "planCode": plan_code,
        "durationDays": duration_days,
        "endsAt": ends_at.timestamp_millis(),
    }))
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    let dedupe = format!("activated:redeem:{entitlement_id}");
    crate::services::messages::notify_membership_activated(
        &state.db,
        auth.user_id,
        &plan_code,
        Some(ends_at),
        "兑换码激活",
        Some(&dedupe),
    )
    .await;

    Ok(Json(RedeemResponse {
        redeemed: true,
        plan_code,
        expires_at: Some(ends_at.timestamp_millis()),
    }))
}
