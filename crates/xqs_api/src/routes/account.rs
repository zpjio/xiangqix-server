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
    BindReferralRequest, BindReferralResponse, CreditLedgerEntryDto, CreditWalletResponse,
    DevicesResponse, EntitlementsResponse, PlanFeaturesDto, ProblemDetails, RedeemRequest,
    RedeemResponse, ReferralRecordDto, ReferralSummaryResponse, UpdateProfileRequest, UsageDto,
    UserProfile,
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
const REFERRAL_REWARD_DAYS: i32 = 7;
const REFERRAL_BONUS_CREDITS: i64 = 20;
const REFERRAL_MAX_WEEKLY_REWARDS: i64 = 2;
const REFERRAL_MAX_ANNUAL_REWARDS: i64 = 6;
const REFERRAL_NEW_ACCOUNT_WINDOW_DAYS: i64 = 7;
const REFERRAL_TRY_RL_WINDOW_SEC: u64 = 600;
const REFERRAL_TRY_RL_PER_IP: i64 = 15;
const REFERRAL_IP_DAILY_CAP: i64 = 2;
const REFERRAL_IP_DAILY_TTL_SEC: u64 = 86_400;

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
        &eff.features,
        now.timestamp(),
    ) {
        if let Ok(hv) = HeaderValue::from_str(&lease) {
            headers.insert(ENTITLEMENT_TOKEN_HEADER, hv);
        }
    }

    let referral_code = ensure_user_referral_code(&state.db, auth.user_id)
        .await
        .ok();
    let referred_by_bound: bool =
        sqlx::query_scalar("SELECT referred_by_user_id IS NOT NULL FROM users WHERE id = $1")
            .bind(auth.user_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
            .unwrap_or(false);
    let (referral_count, referral_reward_days): (u32, u32) = sqlx::query(
        r#"
        SELECT COUNT(*)::BIGINT AS cnt, COALESCE(SUM(inviter_days), 0)::BIGINT AS days
        FROM referral_rewards
        WHERE inviter_user_id = $1
        "#,
    )
    .bind(auth.user_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .map(|r| {
        (
            r.get::<i64, _>("cnt").max(0) as u32,
            r.get::<i64, _>("days").max(0) as u32,
        )
    })
    .unwrap_or((0, 0));
    let ai_credits_balance: i64 =
        sqlx::query_scalar("SELECT balance FROM user_credit_wallets WHERE user_id = $1")
            .bind(auth.user_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
            .unwrap_or(0);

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
            referral_code,
            referred_by_bound,
            referral_count,
            referral_reward_days,
            ai_credits_balance,
        }),
    ))
}

pub fn normalize_redeem_code(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '-' | '－' | '–' | '—'))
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
    // Seamlessly route `REF-...` friend referral codes through the bilateral referral engine.
    if normalized.starts_with("REF") && normalized.len() >= 11 {
        let bound = bind_referral_internal(&state, auth.user_id, &req.code, &client_ip).await?;
        return Ok(Json(RedeemResponse {
            redeemed: bound.bound,
            plan_code: "member".to_string(),
            expires_at: bound.expires_at,
        }));
    }
    let code_hash = Sha256::digest(normalized.as_bytes()).to_vec();
    let now = Utc::now();

    let mut tx = state.db.begin().await?;
    let row = sqlx::query(
        r#"
        SELECT id, batch, plan_code, duration_days, max_uses, used_count, expires_at, revoked_at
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
    let revoked_at: Option<DateTime<Utc>> = row.get("revoked_at");

    if revoked_at.is_some() {
        return Err(ApiError::bad_request(
            "redeem_code_revoked",
            "该兑换码已作废",
        ));
    }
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

    let has_lifetime: Option<i32> = sqlx::query_scalar(
        r#"
        SELECT 1
        FROM entitlements
        WHERE user_id = $1
          AND ends_at IS NULL
          AND (plan_code = 'member_yearly' OR plan_code = $2)
        LIMIT 1
        "#,
    )
    .bind(auth.user_id)
    .bind(&plan_code)
    .fetch_optional(&mut *tx)
    .await?;
    if has_lifetime.is_some() {
        return Err(ApiError::conflict(
            "already_lifetime_member",
            "您已是终身版会员，永久享有全部权益，无需重复兑换",
        ));
    }

    let current_max_end: Option<DateTime<Utc>> = if plan_code == "member" {
        sqlx::query_scalar(
            r#"
            SELECT MAX(ends_at)
            FROM entitlements
            WHERE user_id = $1 AND plan_code IN ('member', 'member_yearly') AND ends_at > $2
            "#,
        )
        .bind(auth.user_id)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?
    } else {
        sqlx::query_scalar(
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
        .await?
    };

    let base_start = current_max_end.unwrap_or(now);
    // Cross-tier upgrade carryover: when upgrading from paid `member` to `member_yearly`,
    // convert remaining un-overlapped `member` days (50% fair upgrade ratio, min 1 day)
    // onto the new `member_yearly` period and cap superseded `member` grants, matching billing.rs.
    let mut upgrade_bonus_days: i64 = 0;
    if plan_code == "member_yearly" {
        let prev_member_max_end: Option<DateTime<Utc>> = sqlx::query_scalar(
            r#"
            SELECT MAX(ends_at)
            FROM entitlements
            WHERE user_id = $1 AND plan_code = 'member' AND source != 'trial' AND ends_at > $2
            "#,
        )
        .bind(auth.user_id)
        .bind(base_start)
        .fetch_one(&mut *tx)
        .await?;
        if let Some(prev_end) = prev_member_max_end {
            let rem_hours = (prev_end - base_start).num_hours();
            if rem_hours > 0 {
                let rem_days = (rem_hours + 23) / 24;
                upgrade_bonus_days = ((rem_days + 1) / 2).max(1);
                sqlx::query(
                    r#"
                    UPDATE entitlements
                    SET ends_at = $2
                    WHERE user_id = $1 AND plan_code = 'member' AND ends_at > $2
                    "#,
                )
                .bind(auth.user_id)
                .bind(now)
                .execute(&mut *tx)
                .await?;
            }
        }
    }
    let ends_at = base_start + Duration::days(i64::from(duration_days.max(1)) + upgrade_bonus_days);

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
        "upgradeBonusDays": upgrade_bonus_days,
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

fn format_referral_code(raw: &str) -> String {
    let norm = normalize_redeem_code(raw);
    let body = norm.strip_prefix("REF").unwrap_or(&norm);
    format!("REF-{body}")
}

fn mask_nickname(raw: &str) -> String {
    let chars: Vec<char> = raw.trim().chars().collect();
    match chars.len() {
        0 => "棋友".to_string(),
        1 => format!("{}*", chars[0]),
        2 => format!("{}*", chars[0]),
        _ => format!("{}***{}", chars[0], chars[chars.len() - 1]),
    }
}

async fn ensure_user_referral_code(pool: &sqlx::PgPool, user_id: Uuid) -> Result<String, ApiError> {
    if let Some(existing) =
        sqlx::query_scalar::<_, Option<String>>("SELECT referral_code FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(pool)
            .await?
            .flatten()
    {
        return Ok(existing);
    }

    // Deterministic 8-char uppercase code derived from SHA-256(user_id), retrying with salt on rare collision.
    for attempt in 0u32..4 {
        let digest = Sha256::digest(format!("xq-ref:{user_id}:{attempt}").as_bytes());
        let suffix: String = digest[..4].iter().map(|b| format!("{b:02X}")).collect();
        let candidate = format!("REF-{suffix}");
        let res = sqlx::query(
            r#"
            UPDATE users
            SET referral_code = COALESCE(referral_code, $2), updated_at = now()
            WHERE id = $1
            RETURNING referral_code
            "#,
        )
        .bind(user_id)
        .bind(&candidate)
        .fetch_optional(pool)
        .await;
        match res {
            Ok(Some(row)) => {
                if let Some(code) = row.get::<Option<String>, _>("referral_code") {
                    return Ok(code);
                }
            }
            Ok(None) => break,
            Err(_) => continue,
        }
    }

    Err(ApiError::internal("无法生成专属邀请码"))
}

async fn grant_referral_bonus_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    days: i32,
    credits: i64,
    ref_id: &str,
    now: DateTime<Utc>,
) -> Result<DateTime<Utc>, ApiError> {
    let current_max_end: Option<DateTime<Utc>> = sqlx::query_scalar(
        r#"
        SELECT MAX(ends_at)
        FROM entitlements
        WHERE user_id = $1 AND plan_code = 'member' AND ends_at > $2
        "#,
    )
    .bind(user_id)
    .bind(now)
    .fetch_one(&mut **tx)
    .await?;

    let start_base = current_max_end.unwrap_or(now);
    let ends_at = start_base + Duration::days(i64::from(days));

    sqlx::query(
        r#"
        INSERT INTO entitlements (user_id, plan_code, source, source_ref, starts_at, ends_at)
        VALUES ($1, 'member', 'referral', $4, $2, $3)
        "#,
    )
    .bind(user_id)
    .bind(now)
    .bind(ends_at)
    .bind(ref_id)
    .execute(&mut **tx)
    .await?;

    if credits > 0 {
        let new_balance: i64 = sqlx::query_scalar(
            r#"
            INSERT INTO user_credit_wallets (user_id, balance, updated_at)
            VALUES ($1, $2, $3)
            ON CONFLICT (user_id) DO UPDATE
            SET balance = user_credit_wallets.balance + EXCLUDED.balance,
                updated_at = EXCLUDED.updated_at
            RETURNING balance
            "#,
        )
        .bind(user_id)
        .bind(credits)
        .bind(now)
        .fetch_one(&mut **tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO credit_ledger (user_id, delta, balance_after, reason, ref_id)
            VALUES ($1, $2, $3, 'referral_bonus', $4)
            ON CONFLICT (user_id, ref_id) WHERE ref_id IS NOT NULL DO NOTHING
            "#,
        )
        .bind(user_id)
        .bind(credits)
        .bind(new_balance)
        .bind(ref_id)
        .execute(&mut **tx)
        .await?;
    }

    Ok(ends_at)
}

async fn bind_referral_internal(
    state: &AppState,
    invitee_user_id: Uuid,
    raw_code: &str,
    client_ip: &str,
) -> Result<BindReferralResponse, ApiError> {
    let ip_hash = crate::jwt::sha256_hex(client_ip);
    let try_rl_key = format!("rl:ref:try:ip:{ip_hash}");
    if let Ok(cnt) = state
        .ephemeral
        .incr_with_ttl(&try_rl_key, REFERRAL_TRY_RL_WINDOW_SEC)
        .await
    {
        if cnt > REFERRAL_TRY_RL_PER_IP {
            return Err(ApiError::too_many_requests(
                "referral_rate_limited",
                "邀请码验证过于频繁，请 10 分钟后再试",
            ));
        }
    }

    let ip_day_key = format!("rl:ref:ip:{ip_hash}");
    if let Ok(Some(raw_cnt)) = state.ephemeral.get(&ip_day_key).await {
        if raw_cnt.parse::<i64>().unwrap_or(0) >= REFERRAL_IP_DAILY_CAP {
            return Err(ApiError::too_many_requests(
                "referral_ip_rate_limited",
                "当前网络今日邀请奖励领取次数已达上限，请明天再试",
            ));
        }
    }

    let formatted = format_referral_code(raw_code);
    if formatted.len() < 10 || formatted.len() > 32 {
        return Err(ApiError::bad_request(
            "invalid_referral_code",
            "邀请码格式无效",
        ));
    }

    let now = Utc::now();
    let mut tx = state.db.begin().await?;

    // Serialize concurrent referral claims from the same IP to prevent race-condition bypass.
    let ip_lock_key = i64::from_be_bytes(
        Sha256::digest(format!("ref-ip-lock:{ip_hash}").as_bytes())[..8]
            .try_into()
            .unwrap_or([0u8; 8]),
    );
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(ip_lock_key)
        .execute(&mut *tx)
        .await?;
    if let Ok(Some(raw_cnt)) = state.ephemeral.get(&ip_day_key).await {
        if raw_cnt.parse::<i64>().unwrap_or(0) >= REFERRAL_IP_DAILY_CAP {
            return Err(ApiError::too_many_requests(
                "referral_ip_rate_limited",
                "当前网络今日邀请奖励领取次数已达上限，请明天再试",
            ));
        }
    }

    let inviter_id: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM users WHERE referral_code = $1 AND status = 'active'")
            .bind(&formatted)
            .fetch_optional(&mut *tx)
            .await?;

    let Some(inviter_user_id) = inviter_id else {
        return Err(ApiError::bad_request(
            "referral_code_not_found",
            "邀请码不存在或已失效",
        ));
    };
    if inviter_user_id == invitee_user_id {
        return Err(ApiError::bad_request(
            "self_referral_not_allowed",
            "不能绑定自己的邀请码",
        ));
    }

    let invitee_row =
        sqlx::query("SELECT referred_by_user_id, created_at FROM users WHERE id = $1 FOR UPDATE")
            .bind(invitee_user_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(invitee_row) = invitee_row else {
        return Err(ApiError::not_found("user_not_found", "账号不存在"));
    };
    let already_bound: Option<Uuid> = invitee_row.get("referred_by_user_id");
    if already_bound.is_some() {
        return Err(ApiError::conflict(
            "referral_already_bound",
            "该账号已绑定过棋友邀请码",
        ));
    }
    let invitee_created_at: DateTime<Utc> = invitee_row.get("created_at");
    if now - invitee_created_at > Duration::days(REFERRAL_NEW_ACCOUNT_WINDOW_DAYS) {
        return Err(ApiError::bad_request(
            "referral_window_expired",
            "仅支持注册 7 天内的新账号绑定邀请码",
        ));
    }

    // Prevent same-device alt-account farming across historical sessions.
    let shared_device: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS(
            SELECT 1
            FROM sessions s1
            JOIN sessions s2 ON s1.device_id = s2.device_id
            WHERE s1.user_id = $1 AND s2.user_id = $2
        )
        "#,
    )
    .bind(inviter_user_id)
    .bind(invitee_user_id)
    .fetch_one(&mut *tx)
    .await?;
    if shared_device {
        return Err(ApiError::bad_request(
            "same_device_referral_not_allowed",
            "检测到同一设备切换账号，无法领取邀请奖励",
        ));
    }

    // Prevent mutual referral loops (A invites B while B already invited A).
    let inviter_referred_by: Option<Uuid> =
        sqlx::query_scalar("SELECT referred_by_user_id FROM users WHERE id = $1")
            .bind(inviter_user_id)
            .fetch_optional(&mut *tx)
            .await?
            .flatten();
    if inviter_referred_by == Some(invitee_user_id) {
        return Err(ApiError::bad_request(
            "mutual_referral_not_allowed",
            "不能互相绑定邀请码",
        ));
    }

    // Weekly and annual caps per inviter to prevent farming.
    let weekly_count: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)::BIGINT
        FROM referral_rewards
        WHERE inviter_user_id = $1 AND created_at > $2
        "#,
    )
    .bind(inviter_user_id)
    .bind(now - Duration::days(7))
    .fetch_one(&mut *tx)
    .await?;
    let annual_count: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)::BIGINT
        FROM referral_rewards
        WHERE inviter_user_id = $1 AND created_at > $2
        "#,
    )
    .bind(inviter_user_id)
    .bind(now - Duration::days(365))
    .fetch_one(&mut *tx)
    .await?;

    let inviter_days = if weekly_count < REFERRAL_MAX_WEEKLY_REWARDS
        && annual_count < REFERRAL_MAX_ANNUAL_REWARDS
    {
        REFERRAL_REWARD_DAYS
    } else {
        0
    };
    let invitee_days = REFERRAL_REWARD_DAYS;

    sqlx::query("UPDATE users SET referred_by_user_id = $2, updated_at = $3 WHERE id = $1")
        .bind(invitee_user_id)
        .bind(inviter_user_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        r#"
        INSERT INTO referral_rewards (inviter_user_id, invitee_user_id, referral_code, inviter_days, invitee_days, status)
        VALUES ($1, $2, $3, $4, $5, 'rewarded')
        "#,
    )
    .bind(inviter_user_id)
    .bind(invitee_user_id)
    .bind(&formatted)
    .bind(inviter_days)
    .bind(invitee_days)
    .execute(&mut *tx)
    .await?;

    let ref_key = format!("ref:{inviter_user_id}:{invitee_user_id}");
    let invitee_ends_at = grant_referral_bonus_tx(
        &mut tx,
        invitee_user_id,
        invitee_days,
        REFERRAL_BONUS_CREDITS,
        &format!("{ref_key}:invitee"),
        now,
    )
    .await?;

    if inviter_days > 0 {
        let _ = grant_referral_bonus_tx(
            &mut tx,
            inviter_user_id,
            inviter_days,
            REFERRAL_BONUS_CREDITS,
            &format!("{ref_key}:inviter"),
            now,
        )
        .await?;
    }

    sqlx::query(
        r#"
        INSERT INTO audit_log (user_id, actor, action, detail)
        VALUES ($1, 'user', 'referral_bound', $2)
        "#,
    )
    .bind(invitee_user_id)
    .bind(json!({
        "inviterUserId": inviter_user_id,
        "referralCode": formatted,
        "inviterDays": inviter_days,
        "inviteeDays": invitee_days,
        "clientIp": client_ip,
    }))
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    let _ = state
        .ephemeral
        .incr_with_ttl(&ip_day_key, REFERRAL_IP_DAILY_TTL_SEC)
        .await;

    Ok(BindReferralResponse {
        bound: true,
        inviter_days: inviter_days.max(0) as u32,
        invitee_days: invitee_days.max(0) as u32,
        expires_at: Some(invitee_ends_at.timestamp_millis()),
    })
}

#[utoipa::path(
    get,
    path = "/v1/me/referral",
    tag = "Account",
    responses(
        (status = 200, description = "User referral summary", body = ReferralSummaryResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn get_referral(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<ReferralSummaryResponse>, ApiError> {
    let referral_code = ensure_user_referral_code(&state.db, auth.user_id).await?;
    let referred_by_bound: bool =
        sqlx::query_scalar("SELECT referred_by_user_id IS NOT NULL FROM users WHERE id = $1")
            .bind(auth.user_id)
            .fetch_optional(&state.db)
            .await?
            .unwrap_or(false);

    let rows = sqlx::query(
        r#"
        SELECT r.inviter_days, r.created_at, COALESCE(u.nickname, '棋友') AS nickname
        FROM referral_rewards r
        JOIN users u ON u.id = r.invitee_user_id
        WHERE r.inviter_user_id = $1
        ORDER BY r.created_at DESC
        LIMIT 30
        "#,
    )
    .bind(auth.user_id)
    .fetch_all(&state.db)
    .await?;

    let mut records = Vec::with_capacity(rows.len());
    let mut total_days: u32 = 0;
    for r in &rows {
        let d = r.get::<i32, _>("inviter_days").max(0) as u32;
        total_days = total_days.saturating_add(d);
        let created_at: DateTime<Utc> = r.get("created_at");
        let nick: String = r.get("nickname");
        records.push(ReferralRecordDto {
            invitee_nickname_masked: mask_nickname(&nick),
            reward_days: d,
            created_at: created_at.timestamp_millis(),
        });
    }

    Ok(Json(ReferralSummaryResponse {
        referral_code,
        referred_by_bound,
        referral_count: records.len() as u32,
        referral_reward_days: total_days,
        max_annual_referrals: REFERRAL_MAX_ANNUAL_REWARDS as u32,
        reward_days_per_referral: REFERRAL_REWARD_DAYS as u32,
        records,
    }))
}

#[utoipa::path(
    post,
    path = "/v1/me/referral/bind",
    tag = "Account",
    request_body = BindReferralRequest,
    responses(
        (status = 200, description = "Referral code bound", body = BindReferralResponse),
        (status = 400, description = "Invalid referral code", body = ProblemDetails),
        (status = 409, description = "Referral already bound", body = ProblemDetails)
    )
)]
pub async fn bind_referral(
    State(state): State<AppState>,
    auth: AuthUser,
    headers: HeaderMap,
    ClientPeer(peer): ClientPeer,
    Json(req): Json<BindReferralRequest>,
) -> Result<Json<BindReferralResponse>, ApiError> {
    let client_ip = extract_client_ip(&headers, state.config.trust_proxy, peer);
    let res = bind_referral_internal(&state, auth.user_id, &req.code, &client_ip).await?;
    Ok(Json(res))
}

#[utoipa::path(
    get,
    path = "/v1/me/credits",
    tag = "Account",
    responses(
        (status = 200, description = "AI compute credit wallet and ledger", body = CreditWalletResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn get_credits(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<CreditWalletResponse>, ApiError> {
    let balance: i64 =
        sqlx::query_scalar("SELECT balance FROM user_credit_wallets WHERE user_id = $1")
            .bind(auth.user_id)
            .fetch_optional(&state.db)
            .await?
            .unwrap_or(0);

    let rows = sqlx::query(
        r#"
        SELECT id, delta, balance_after, reason, ref_id, created_at
        FROM credit_ledger
        WHERE user_id = $1
        ORDER BY created_at DESC
        LIMIT 20
        "#,
    )
    .bind(auth.user_id)
    .fetch_all(&state.db)
    .await?;

    let entries = rows
        .into_iter()
        .map(|r| {
            let id: Uuid = r.get("id");
            let created_at: DateTime<Utc> = r.get("created_at");
            CreditLedgerEntryDto {
                id: id.to_string(),
                delta: r.get("delta"),
                balance_after: r.get("balance_after"),
                reason: r.get("reason"),
                ref_id: r.get("ref_id"),
                created_at: created_at.timestamp_millis(),
            }
        })
        .collect();

    Ok(Json(CreditWalletResponse { balance, entries }))
}
