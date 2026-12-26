//! Authentication, token rotation with reuse detection, QR Mini Program login, and Email OTP.

use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgConnection, PgPool, Postgres, Row, Transaction};
use uuid::Uuid;
use xq_sync_proto::{
    validate_entity_id, AppleBindRequest, AppleLoginRequest, AuthResponse, DeviceInfo,
    EmailOtpPurpose, EmailVerifyRequest, LogoutRequest, OtpSendResponse, Platform,
    QrTicketConfirmRequest, QrTicketCreateRequest, QrTicketCreateResponse, QrTicketPollResponse,
    QrTicketPreviewResponse, QrTicketStatus, RefreshRequest, TokenPair, UpdateProfileRequest,
    UserProfile, WeappLoginRequest,
};

use crate::config::Config;
use crate::error::ApiError;
use crate::jwt::{generate_refresh_token, hash_refresh_token, sha256_hex, JwtKeys};
use crate::providers::apple::AppleIdentityClaims;
use crate::services::entitlements::{count_active_devices, load_effective_entitlement};
use crate::state::AppState;

const QR_TICKET_TTL_SEC: u64 = 120;
const QR_POLL_WAIT_SEC: u64 = 25;
const REFRESH_ROTATE_GRACE_TTL_SEC: u64 = 20;
const EMAIL_OTP_TTL_SEC: u64 = 600;
const EMAIL_COOLDOWN_SEC: u64 = 60;
const EMAIL_MAX_ATTEMPTS: u32 = 5;
const EMAIL_VERIFY_FAIL_LIMIT: i64 = 30;
const EMAIL_VERIFY_FAIL_TTL_SEC: u64 = 3600;
const REG_IP_DAILY_CAP: i64 = 5;
const REG_DEVICE_DAILY_CAP: i64 = 3;
const REG_RL_TTL_SEC: u64 = 86_400;

const DISPOSABLE_EMAIL_DOMAINS: &[&str] = &[
    "10minutemail.com",
    "10minutemail.net",
    "guerrillamail.com",
    "guerrillamail.org",
    "guerrillamailblock.com",
    "sharklasers.com",
    "mailinator.com",
    "yopmail.com",
    "yopmail.fr",
    "tempmail.com",
    "temp-mail.org",
    "temp-mail.io",
    "tempmail.plus",
    "trashmail.com",
    "trashmail.net",
    "dispostable.com",
    "maildrop.cc",
    "getnada.com",
    "nada.email",
    "mohmal.com",
    "throwawaymail.com",
    "fakeinbox.com",
    "mailnesia.com",
    "mintemail.com",
    "mytemp.email",
    "emailondeck.com",
    "linshi-email.com",
    "linshiyouxiang.net",
    "bccto.me",
    "chacuo.net",
    "24mail.chacuo.net",
    "027168.com",
    "snapmail.cc",
    "moakt.com",
    "dropmail.me",
    "mail.tm",
    "mail.gw",
];

fn is_disposable_email_domain(domain: &str) -> bool {
    DISPOSABLE_EMAIL_DOMAINS
        .iter()
        .any(|d| domain == *d || domain.ends_with(&format!(".{d}")))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct QrTicketRecord {
    ticket_id: Uuid,
    poll_secret_hash: String,
    device_id: String,
    device_name: String,
    platform: Platform,
    app_version: String,
    status: QrTicketStatus,
    expires_at: i64,
    auth: Option<AuthResponse>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredEmailOtp {
    code_hash: String,
    attempts: u32,
    /// Redundant with the Redis key so a mismatched key cannot be reused across purposes.
    #[serde(default)]
    purpose: Option<String>,
}

fn email_otp_key(purpose: EmailOtpPurpose, email_hash: &str) -> String {
    format!("otp:email:{}:{email_hash}", purpose.as_str())
}

fn legacy_email_otp_key(email_hash: &str) -> String {
    format!("otp:email:{email_hash}")
}

fn qr_ticket_key(ticket_id: Uuid) -> String {
    format!("qr:ticket:{ticket_id}")
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RefreshGraceEntry {
    device_id: String,
    pair: TokenPair,
}

fn refresh_grace_key(token_hash: &[u8]) -> String {
    format!("auth:refresh_grace:{}", hex::encode(token_hash))
}

fn sanitize_device_id(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    validate_entity_id(trimmed).map_err(|msg| ApiError::bad_request("invalid_device_id", msg))?;
    Ok(trimmed.to_string())
}

fn normalize_email(raw: &str) -> Result<String, ApiError> {
    let email = raw.trim().to_ascii_lowercase();
    if email.len() < 3 || email.len() > 254 || email.chars().any(char::is_whitespace) {
        return Err(ApiError::bad_request(
            "invalid_email",
            "email address format is invalid",
        ));
    }
    let mut parts = email.split('@');
    let local = parts.next().unwrap_or("");
    let domain = parts.next().unwrap_or("");
    if local.is_empty()
        || domain.is_empty()
        || parts.next().is_some()
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return Err(ApiError::bad_request(
            "invalid_email",
            "email address format is invalid",
        ));
    }
    Ok(email)
}

/// Rate-limit bucket for OTP cooldown and the per-address daily cap.
///
/// The local part drops everything from the first `+`. `gmail.com` and
/// `googlemail.com` also drop dots. The digest is not the account identity:
/// `find_or_create_email_user` still keys on the full normalized address.
fn email_rate_bucket(normalized_email: &str) -> String {
    let (local, domain) = normalized_email
        .split_once('@')
        .unwrap_or((normalized_email, ""));
    let local = match local.split_once('+') {
        Some((head, _)) => head,
        None => local,
    };
    let canonical = if domain == "gmail.com" || domain == "googlemail.com" {
        format!("{}@{domain}", local.replace('.', ""))
    } else {
        format!("{local}@{domain}")
    };
    sha256_hex(&canonical)
}

fn verify_ip_key(client_ip: &str) -> String {
    format!("rl:email:verify:ip:{}", sha256_hex(client_ip))
}

fn otp_verify_rate_limited() -> ApiError {
    ApiError::too_many_requests(
        "otp_verify_rate_limited",
        "too many failed verification attempts from this IP address",
    )
}

async fn verify_failures_blocked(state: &AppState, client_ip: &str) -> Result<bool, ApiError> {
    let raw = state
        .ephemeral
        .get(&verify_ip_key(client_ip))
        .await
        .map_err(ApiError::internal)?;
    let count = raw.and_then(|value| value.parse::<i64>().ok()).unwrap_or(0);
    Ok(count >= EMAIL_VERIFY_FAIL_LIMIT)
}

/// Counts a failed verify. Once the window is already past the cap, return 429
/// instead of the underlying OTP error so further probes are not distinguished.
async fn record_verify_failure(state: &AppState, client_ip: &str) -> Result<(), ApiError> {
    let count = state
        .ephemeral
        .incr_with_ttl(&verify_ip_key(client_ip), EMAIL_VERIFY_FAIL_TTL_SEC)
        .await
        .map_err(ApiError::internal)?;
    if count > EMAIL_VERIFY_FAIL_LIMIT {
        Err(otp_verify_rate_limited())
    } else {
        Ok(())
    }
}

fn default_nickname_for_seed(seed: &str) -> String {
    let tag = &sha256_hex(seed)[..4].to_ascii_uppercase();
    format!("棋友{tag}")
}

async fn device_already_claimed_trial_tx(
    tx: &mut Transaction<'_, Postgres>,
    device_id: &str,
) -> Result<bool, ApiError> {
    let claimed: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS(
            SELECT 1
            FROM sessions s
            JOIN entitlements e ON e.user_id = s.user_id
            WHERE s.device_id = $1 AND e.source = 'trial'
        )
        "#,
    )
    .bind(device_id)
    .fetch_one(&mut **tx)
    .await?;
    Ok(claimed)
}

async fn grant_welcome_trial_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    trial_days: u32,
) -> Result<Option<DateTime<Utc>>, ApiError> {
    if trial_days == 0 {
        return Ok(None);
    }
    let now = Utc::now();
    let ends_at = now + ChronoDuration::days(i64::from(trial_days));
    let inserted: Option<Uuid> = sqlx::query_scalar(
        r#"
        INSERT INTO entitlements (user_id, plan_code, source, source_ref, starts_at, ends_at)
        VALUES ($1, 'member', 'trial', 'welcome_trial', $2, $3)
        ON CONFLICT DO NOTHING
        RETURNING id
        "#,
    )
    .bind(user_id)
    .bind(now)
    .bind(ends_at)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(inserted.map(|_| ends_at))
}

async fn find_existing_weapp_user(
    tx: &mut Transaction<'_, Postgres>,
    appid: &str,
    openid: &str,
    unionid: Option<&str>,
) -> Result<Option<Uuid>, ApiError> {
    let weapp_uid = format!("{appid}:{openid}");

    if let Some(row) = sqlx::query(
        "SELECT user_id FROM identities WHERE provider = 'wechat_weapp' AND provider_uid = $1 FOR UPDATE",
    )
    .bind(&weapp_uid)
    .fetch_optional(&mut **tx)
    .await?
    {
        let user_id: Uuid = row.get("user_id");
        sqlx::query(
            "UPDATE identities SET last_used_at = now() WHERE provider = 'wechat_weapp' AND provider_uid = $1",
        )
        .bind(&weapp_uid)
        .execute(&mut **tx)
        .await?;
        return Ok(Some(user_id));
    }

    if let Some(uid) = unionid {
        if let Some(row) = sqlx::query(
            "SELECT user_id FROM identities WHERE provider = 'wechat_union' AND provider_uid = $1 FOR UPDATE",
        )
        .bind(uid)
        .fetch_optional(&mut **tx)
        .await?
        {
            let user_id: Uuid = row.get("user_id");
            sqlx::query(
                r#"
                INSERT INTO identities (user_id, provider, provider_uid, provider_meta, last_used_at)
                VALUES ($1, 'wechat_weapp', $2, $3, now())
                ON CONFLICT (provider, provider_uid) DO UPDATE SET last_used_at = now()
                "#,
            )
            .bind(user_id)
            .bind(&weapp_uid)
            .bind(json!({ "appid": appid }))
            .execute(&mut **tx)
            .await?;
            return Ok(Some(user_id));
        }
    }

    Ok(None)
}

async fn find_or_create_weapp_user(
    tx: &mut Transaction<'_, Postgres>,
    appid: &str,
    openid: &str,
    unionid: Option<&str>,
    requested_nickname: Option<&str>,
) -> Result<(Uuid, bool), ApiError> {
    let weapp_uid = format!("{appid}:{openid}");

    if let Some(row) = sqlx::query(
        "SELECT user_id FROM identities WHERE provider = 'wechat_weapp' AND provider_uid = $1 FOR UPDATE",
    )
    .bind(&weapp_uid)
    .fetch_optional(&mut **tx)
    .await?
    {
        let user_id: Uuid = row.get("user_id");
        sqlx::query(
            "UPDATE identities SET last_used_at = now() WHERE provider = 'wechat_weapp' AND provider_uid = $1",
        )
        .bind(&weapp_uid)
        .execute(&mut **tx)
        .await?;

        if let Some(uid) = unionid {
            sqlx::query(
                r#"
                INSERT INTO identities (user_id, provider, provider_uid, provider_meta, last_used_at)
                VALUES ($1, 'wechat_union', $2, $3, now())
                ON CONFLICT (provider, provider_uid) DO UPDATE SET last_used_at = now()
                "#,
            )
            .bind(user_id)
            .bind(uid)
            .bind(json!({ "appid": appid }))
            .execute(&mut **tx)
            .await?;
        }

        return Ok((user_id, false));
    }

    if let Some(uid) = unionid {
        if let Some(row) = sqlx::query(
            "SELECT user_id FROM identities WHERE provider = 'wechat_union' AND provider_uid = $1 FOR UPDATE",
        )
        .bind(uid)
        .fetch_optional(&mut **tx)
        .await?
        {
            let user_id: Uuid = row.get("user_id");
            sqlx::query(
                r#"
                INSERT INTO identities (user_id, provider, provider_uid, provider_meta, last_used_at)
                VALUES ($1, 'wechat_weapp', $2, $3, now())
                ON CONFLICT (provider, provider_uid) DO UPDATE SET last_used_at = now()
                "#,
            )
            .bind(user_id)
            .bind(&weapp_uid)
            .bind(json!({ "appid": appid }))
            .execute(&mut **tx)
            .await?;
            return Ok((user_id, false));
        }
    }

    let nickname = requested_nickname
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(32).collect::<String>())
        .unwrap_or_else(|| default_nickname_for_seed(&weapp_uid));

    let user_id: Uuid = sqlx::query_scalar("INSERT INTO users (nickname) VALUES ($1) RETURNING id")
        .bind(&nickname)
        .fetch_one(&mut **tx)
        .await?;

    sqlx::query(
        r#"
        INSERT INTO identities (user_id, provider, provider_uid, provider_meta, last_used_at)
        VALUES ($1, 'wechat_weapp', $2, $3, now())
        "#,
    )
    .bind(user_id)
    .bind(&weapp_uid)
    .bind(json!({ "appid": appid }))
    .execute(&mut **tx)
    .await?;

    if let Some(uid) = unionid {
        sqlx::query(
            r#"
            INSERT INTO identities (user_id, provider, provider_uid, provider_meta, last_used_at)
            VALUES ($1, 'wechat_union', $2, $3, now())
            ON CONFLICT (provider, provider_uid) DO NOTHING
            "#,
        )
        .bind(user_id)
        .bind(uid)
        .bind(json!({ "appid": appid }))
        .execute(&mut **tx)
        .await?;
    }

    Ok((user_id, true))
}

async fn find_or_create_email_user(
    tx: &mut Transaction<'_, Postgres>,
    email: &str,
) -> Result<(Uuid, bool), ApiError> {
    let email_uid = sha256_hex(email);
    if let Some(row) = sqlx::query(
        "SELECT user_id FROM identities WHERE provider = 'email' AND provider_uid = $1 FOR UPDATE",
    )
    .bind(&email_uid)
    .fetch_optional(&mut **tx)
    .await?
    {
        let user_id: Uuid = row.get("user_id");
        sqlx::query(
            "UPDATE identities SET last_used_at = now() WHERE provider = 'email' AND provider_uid = $1",
        )
        .bind(&email_uid)
        .execute(&mut **tx)
        .await?;
        return Ok((user_id, false));
    }

    if let Some((local, domain)) = email.split_once('@') {
        if local.contains('+') {
            return Err(ApiError::bad_request(
                "email_alias_not_allowed",
                "新注册账号不支持包含 + 号的邮箱别名",
            ));
        }
        if is_disposable_email_domain(domain) {
            return Err(ApiError::bad_request(
                "disposable_email_not_allowed",
                "暂不支持临时/一次性邮箱注册，请使用常用邮箱",
            ));
        }
    }

    let domain_mask = mask_email(email);
    let nickname = default_nickname_for_seed(&email_uid);
    let user_id: Uuid = sqlx::query_scalar("INSERT INTO users (nickname) VALUES ($1) RETURNING id")
        .bind(&nickname)
        .fetch_one(&mut **tx)
        .await?;

    sqlx::query(
        r#"
        INSERT INTO identities (user_id, provider, provider_uid, provider_meta, last_used_at)
        VALUES ($1, 'email', $2, $3, now())
        "#,
    )
    .bind(user_id)
    .bind(&email_uid)
    .bind(json!({ "mask": domain_mask }))
    .execute(&mut **tx)
    .await?;

    Ok((user_id, true))
}

fn mask_email(email: &str) -> String {
    let mut parts = email.split('@');
    let local = parts.next().unwrap_or("");
    let domain = parts.next().unwrap_or("");
    let prefix: String = local.chars().take(2).collect();
    format!("{prefix}***@{domain}")
}

pub async fn load_user_profile_pool(pool: &PgPool, user_id: Uuid) -> Result<UserProfile, ApiError> {
    let mut conn = pool.acquire().await?;
    load_user_profile(&mut conn, user_id).await
}

pub async fn load_user_profile(
    conn: &mut PgConnection,
    user_id: Uuid,
) -> Result<UserProfile, ApiError> {
    let user_row = sqlx::query(
        "SELECT id, nickname, avatar_url, sync_seq, created_at FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| ApiError::not_found("user_not_found", "user does not exist"))?;

    let providers: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT provider FROM identities WHERE user_id = $1 ORDER BY provider ASC",
    )
    .bind(user_id)
    .fetch_all(&mut *conn)
    .await?;

    // Disclose the bound mailbox's masked form (stored in provider_meta at bind /
    // login time) so clients can always show which email is bound, even after a
    // QR login where no email was entered on that device.
    let masked_email: Option<String> = sqlx::query_scalar(
        "SELECT provider_meta FROM identities WHERE user_id = $1 AND provider = 'email' LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(&mut *conn)
    .await?
    .and_then(|meta: serde_json::Value| {
        meta.get("mask")
            .and_then(|m| m.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
    });

    let created_at: DateTime<Utc> = user_row.get("created_at");
    Ok(UserProfile {
        user_id: user_row.get("id"),
        nickname: user_row.get("nickname"),
        avatar_url: user_row.get("avatar_url"),
        providers,
        masked_email,
        sync_seq: user_row.get("sync_seq"),
        created_at: created_at.timestamp_millis(),
    })
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceEvictLoginRequest {
    pub eviction_token: String,
    #[serde(default)]
    pub evict_session_ids: Vec<Uuid>,
    #[serde(default)]
    pub evict_all: bool,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub device_name: String,
    #[serde(default)]
    pub app_version: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredEvictionTicket {
    user_id: Uuid,
    device_id: String,
    device_name: String,
    platform: Platform,
    app_version: String,
    login_provider: String,
}

const EVICTION_TOKEN_TTL_SEC: u64 = 300;

fn eviction_ticket_key(token: &str) -> String {
    format!("device_evict:{token}")
}

async fn load_active_devices_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> Result<Vec<DeviceInfo>, ApiError> {
    let rows = sqlx::query(
        r#"
        SELECT id, device_id, device_name, platform, app_version, last_seen_at
        FROM sessions
        WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2
        ORDER BY last_seen_at ASC
        "#,
    )
    .bind(user_id)
    .bind(now)
    .fetch_all(&mut **tx)
    .await?;

    let mut devices = Vec::with_capacity(rows.len());
    for row in rows {
        let sid: Uuid = row.get("id");
        let platform_str: String = row.get("platform");
        let platform: Platform = serde_json::from_value(json!(platform_str)).map_err(|e| {
            ApiError::internal(format!("invalid stored platform '{platform_str}': {e}"))
        })?;
        let last_seen: DateTime<Utc> = row.get("last_seen_at");
        devices.push(DeviceInfo {
            session_id: Some(sid),
            device_id: row.get("device_id"),
            device_name: row.get("device_name"),
            platform,
            app_version: row.get("app_version"),
            last_seen_at: Some(last_seen.timestamp_millis()),
            is_current: false,
        });
    }
    Ok(devices)
}

const WEAPP_GENERIC_DEVICE_NAMES: &[&str] = &["微信小程序端", "微信小程序", "微信客户端", "微信"];

/// 微信小程序在切换开发版/体验版/正式版或清理缓存后会丢失本地 Storage 中的随机 `device_id`。
/// 仅当平台为 `weapp` 且客户端上报了具体机型名（排除泛化兜底名）时，允许按 `(platform='weapp', device_name)`
/// 兜底合并同一手机的旧会话，避免误踢多台 iOS/Android/H5/桌面端设备。
fn is_weapp_dedupe_name(platform: Platform, clean_device_name: &str) -> bool {
    platform == Platform::Weapp
        && !clean_device_name.is_empty()
        && !WEAPP_GENERIC_DEVICE_NAMES.contains(&clean_device_name)
}

#[allow(clippy::too_many_arguments)]
async fn issue_session(
    tx: &mut Transaction<'_, Postgres>,
    ephemeral: &dyn crate::ephemeral::EphemeralStore,
    jwt: &JwtKeys,
    config: &Config,
    user_id: Uuid,
    device_id: &str,
    device_name: &str,
    platform: Platform,
    app_version: &str,
    login_provider: &str,
) -> Result<AuthResponse, ApiError> {
    let now = Utc::now();
    let status: String = sqlx::query_scalar("SELECT status FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .fetch_one(&mut **tx)
        .await?;

    if status != "active" {
        return Err(ApiError::forbidden(
            "account_disabled",
            format!("account is in '{status}' state"),
        ));
    }

    let clean_device_name: String = device_name.trim().chars().take(64).collect();
    let clean_app_version: String = app_version.trim().chars().take(32).collect();
    let dedupe_weapp_by_name = is_weapp_dedupe_name(platform, &clean_device_name);

    let existing_for_device: Option<Uuid> = if dedupe_weapp_by_name {
        sqlx::query_scalar(
            "SELECT id FROM sessions WHERE user_id = $1 AND (device_id = $2 OR (platform = 'weapp' AND device_name = $4)) AND revoked_at IS NULL AND expires_at > $3 LIMIT 1",
        )
        .bind(user_id)
        .bind(device_id)
        .bind(now)
        .bind(&clean_device_name)
        .fetch_optional(&mut **tx)
        .await?
    } else {
        sqlx::query_scalar(
            "SELECT id FROM sessions WHERE user_id = $1 AND device_id = $2 AND revoked_at IS NULL AND expires_at > $3 LIMIT 1",
        )
        .bind(user_id)
        .bind(device_id)
        .bind(now)
        .fetch_optional(&mut **tx)
        .await?
    };

    let active_devices = count_active_devices(&mut **tx, user_id, now).await?;
    let ent = load_effective_entitlement(tx, user_id, now).await?;
    if let Err(quota_err) =
        xqs_domain::check_device_quota(active_devices, existing_for_device.is_some(), &ent.features)
    {
        let devices = load_active_devices_in_tx(tx, user_id, now).await?;
        let mut extra = serde_json::Map::new();
        extra.insert("limit".to_string(), json!(ent.features.max_devices));
        extra.insert("currentActive".to_string(), json!(active_devices));
        extra.insert("devices".to_string(), json!(devices));
        // 仅对直连登录（weapp / email）签发一次性预认证踢人凭证；扫码确认由已登录端在设备管理中移除后重扫
        if login_provider != "qr_weapp" {
            let eviction_token =
                format!("xqe_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
            let ticket = StoredEvictionTicket {
                user_id,
                device_id: device_id.to_string(),
                device_name: device_name.to_string(),
                platform,
                app_version: app_version.to_string(),
                login_provider: login_provider.to_string(),
            };
            if let Ok(serialized) = serde_json::to_string(&ticket) {
                match ephemeral
                    .set_ex(
                        &eviction_ticket_key(&eviction_token),
                        &serialized,
                        EVICTION_TOKEN_TTL_SEC,
                    )
                    .await
                {
                    Ok(()) => {
                        extra.insert("evictionToken".to_string(), json!(eviction_token));
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to store device eviction ticket");
                    }
                }
            }
        }
        return Err(ApiError::conflict(quota_err.code(), quota_err.to_string()).with_extra(extra));
    }

    if dedupe_weapp_by_name {
        sqlx::query(
            "UPDATE sessions SET revoked_at = $3, revoke_reason = 'relogin' WHERE user_id = $1 AND (device_id = $2 OR (platform = 'weapp' AND device_name = $4)) AND revoked_at IS NULL",
        )
        .bind(user_id)
        .bind(device_id)
        .bind(now)
        .bind(&clean_device_name)
        .execute(&mut **tx)
        .await?;
    } else {
        sqlx::query(
            "UPDATE sessions SET revoked_at = $3, revoke_reason = 'relogin' WHERE user_id = $1 AND device_id = $2 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .bind(device_id)
        .bind(now)
        .execute(&mut **tx)
        .await?;
    }

    let session_id = Uuid::new_v4();
    let family_id = Uuid::new_v4();
    let (refresh_token, refresh_hash) = generate_refresh_token();
    let refresh_expires_at = now + ChronoDuration::days(config.refresh_ttl_days);

    sqlx::query(
        r#"
        INSERT INTO sessions (id, user_id, family_id, device_id, device_name, platform, app_version, refresh_token_hash, expires_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        "#,
    )
    .bind(session_id)
    .bind(user_id)
    .bind(family_id)
    .bind(device_id)
    .bind(&clean_device_name)
    .bind(platform.as_str())
    .bind(&clean_app_version)
    .bind(refresh_hash.as_slice())
    .bind(refresh_expires_at)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO audit_log (user_id, actor, action, detail) VALUES ($1, $2, 'login', $3)",
    )
    .bind(user_id)
    .bind(format!("user:{user_id}"))
    .bind(json!({
        "provider": login_provider,
        "platform": platform.as_str(),
        "deviceId": device_id,
        "sessionId": session_id,
    }))
    .execute(&mut **tx)
    .await?;

    let access_token = jwt
        .sign_access_token(user_id, session_id, now.timestamp())
        .map_err(ApiError::internal)?;

    let user = load_user_profile(tx, user_id).await?;

    Ok(AuthResponse {
        user,
        tokens: TokenPair {
            access_token,
            refresh_token,
            expires_in_sec: jwt.access_ttl_sec,
            token_type: "Bearer".to_string(),
        },
        session_id,
    })
}

pub async fn weapp_login(
    state: &AppState,
    req: WeappLoginRequest,
) -> Result<AuthResponse, ApiError> {
    if !state.config.features.weapp_login_enabled {
        return Err(ApiError::service_unavailable(
            "weapp_login_disabled",
            "WeChat Mini Program login is currently disabled",
        ));
    }

    let device_id = sanitize_device_id(&req.device_id)?;
    let wx = state.wechat.code2session(&req.code).await?;

    let mut tx = state.db.begin().await?;
    let (user_id, is_new_user) = find_or_create_weapp_user(
        &mut tx,
        &wx.appid,
        &wx.openid,
        wx.unionid.as_deref(),
        req.nickname.as_deref(),
    )
    .await?;
    let trial_ends_at =
        if is_new_user && !device_already_claimed_trial_tx(&mut tx, &device_id).await? {
            grant_welcome_trial_tx(&mut tx, user_id, state.config.welcome_trial_days).await?
        } else {
            None
        };

    let auth = issue_session(
        &mut tx,
        state.ephemeral.as_ref(),
        &state.jwt,
        &state.config,
        user_id,
        &device_id,
        &req.device_name,
        Platform::Weapp,
        &req.app_version,
        "wechat_weapp",
    )
    .await?;

    tx.commit().await?;
    if let Some(ends_at) = trial_ends_at {
        crate::services::messages::notify_welcome_trial(
            &state.db,
            user_id,
            ends_at,
            state.config.welcome_trial_days,
            false,
        )
        .await;
    }
    Ok(auth)
}

/// Returning-user silent session recovery for WeChat Mini Program.
/// Strictly NEVER creates a new user account or identity on miss; returns `404 weapp_account_not_found`.
pub async fn weapp_silent_login(
    state: &AppState,
    req: WeappLoginRequest,
) -> Result<AuthResponse, ApiError> {
    if !state.config.features.weapp_login_enabled {
        return Err(ApiError::service_unavailable(
            "weapp_login_disabled",
            "WeChat Mini Program login is currently disabled",
        ));
    }

    let device_id = sanitize_device_id(&req.device_id)?;
    let wx = state.wechat.code2session(&req.code).await?;

    let mut tx = state.db.begin().await?;
    let Some(user_id) =
        find_existing_weapp_user(&mut tx, &wx.appid, &wx.openid, wx.unionid.as_deref()).await?
    else {
        return Err(ApiError::not_found(
            "weapp_account_not_found",
            "No existing account found for this WeChat user",
        ));
    };

    let auth = issue_session(
        &mut tx,
        state.ephemeral.as_ref(),
        &state.jwt,
        &state.config,
        user_id,
        &device_id,
        &req.device_name,
        Platform::Weapp,
        &req.app_version,
        "wechat_weapp",
    )
    .await?;

    tx.commit().await?;
    Ok(auth)
}

/// Complete login after `409 device_limit` by revoking selected old sessions with a single-use eviction token.
pub async fn device_evict_login(
    state: &AppState,
    req: DeviceEvictLoginRequest,
) -> Result<AuthResponse, ApiError> {
    let token = req.eviction_token.trim();
    if token.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_eviction_token",
            "evictionToken is required",
        ));
    }
    let key = eviction_ticket_key(token);
    let raw = state
        .ephemeral
        .get(&key)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| {
            ApiError::unauthorized(
                "invalid_eviction_token",
                "eviction token expired or already used; please sign in again",
            )
        })?;
    // Strictly single-use
    let _ = state.ephemeral.del(&key).await;

    let ticket: StoredEvictionTicket = serde_json::from_str(&raw)
        .map_err(|e| ApiError::internal(format!("decode eviction ticket: {e}")))?;

    if !req.evict_all && req.evict_session_ids.is_empty() {
        return Err(ApiError::bad_request(
            "evict_selection_required",
            "select at least one device to sign out",
        ));
    }

    let target_device_id = if req.device_id.trim().is_empty() {
        ticket.device_id.clone()
    } else {
        sanitize_device_id(&req.device_id)?
    };
    let target_device_name = if req.device_name.trim().is_empty() {
        ticket.device_name.clone()
    } else {
        req.device_name.clone()
    };
    let target_app_version = if req.app_version.trim().is_empty() {
        ticket.app_version.clone()
    } else {
        req.app_version.clone()
    };

    let now = Utc::now();
    let mut tx = state.db.begin().await?;
    let exists: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(ticket.user_id)
        .fetch_optional(&mut *tx)
        .await?;
    if exists.is_none() {
        return Err(ApiError::unauthorized(
            "invalid_eviction_token",
            "account no longer exists; please sign in again",
        ));
    }

    if req.evict_all {
        sqlx::query(
            "UPDATE sessions SET revoked_at = $2, revoke_reason = 'evicted_by_new_login' WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(ticket.user_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query(
            "UPDATE sessions SET revoked_at = $3, revoke_reason = 'evicted_by_new_login' WHERE user_id = $1 AND id = ANY($2) AND revoked_at IS NULL",
        )
        .bind(ticket.user_id)
        .bind(&req.evict_session_ids)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }

    let auth = issue_session(
        &mut tx,
        state.ephemeral.as_ref(),
        &state.jwt,
        &state.config,
        ticket.user_id,
        &target_device_id,
        &target_device_name,
        ticket.platform,
        &target_app_version,
        &ticket.login_provider,
    )
    .await?;

    tx.commit().await?;
    Ok(auth)
}

pub async fn create_qr_ticket(
    state: &AppState,
    req: QrTicketCreateRequest,
) -> Result<QrTicketCreateResponse, ApiError> {
    if !state.config.features.qr_weapp_login_enabled {
        return Err(ApiError::service_unavailable(
            "qr_login_disabled",
            "Mini Program QR login is currently disabled",
        ));
    }

    let device_id = sanitize_device_id(&req.device_id)?;
    let ticket_id = Uuid::new_v4();
    let scene = ticket_id.simple().to_string();

    let mut secret_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut secret_bytes);
    let poll_secret = format!("xqp_{}", URL_SAFE_NO_PAD.encode(secret_bytes));
    let poll_secret_hash = sha256_hex(&poll_secret);

    let qr_image_url = state
        .wechat
        .mint_qr_code_data_url(&scene, state.ephemeral.as_ref())
        .await?;

    let now_ms = Utc::now().timestamp_millis();
    let expires_at = now_ms + i64::try_from(QR_TICKET_TTL_SEC).unwrap_or(120) * 1000;

    let record = QrTicketRecord {
        ticket_id,
        poll_secret_hash,
        device_id,
        device_name: req.device_name.trim().chars().take(64).collect(),
        platform: req.platform,
        app_version: req.app_version.trim().chars().take(32).collect(),
        status: QrTicketStatus::Pending,
        expires_at,
        auth: None,
    };

    let serialized = serde_json::to_string(&record)
        .map_err(|e| ApiError::internal(format!("serialize QR ticket: {e}")))?;
    state
        .ephemeral
        .set_ex(&qr_ticket_key(ticket_id), &serialized, QR_TICKET_TTL_SEC)
        .await
        .map_err(ApiError::internal)?;

    Ok(QrTicketCreateResponse {
        ticket_id,
        poll_secret,
        qr_image_url,
        scene,
        expires_at,
    })
}

pub async fn preview_qr_ticket(
    state: &AppState,
    ticket_id: Uuid,
) -> Result<QrTicketPreviewResponse, ApiError> {
    let key = qr_ticket_key(ticket_id);
    let raw = state
        .ephemeral
        .get(&key)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| {
            ApiError::not_found("qr_ticket_not_found", "QR login ticket expired or unknown")
        })?;

    let mut ticket: QrTicketRecord = serde_json::from_str(&raw)
        .map_err(|e| ApiError::internal(format!("parse QR ticket: {e}")))?;

    let now_ms = Utc::now().timestamp_millis();
    if ticket.expires_at <= now_ms {
        let _ = state.ephemeral.del(&key).await;
        return Err(ApiError::not_found(
            "qr_ticket_expired",
            "QR login ticket has expired",
        ));
    }

    if ticket.status == QrTicketStatus::Pending {
        ticket.status = QrTicketStatus::Scanned;
        let ttl_sec = u64::try_from(((ticket.expires_at - now_ms) / 1000).max(1)).unwrap_or(30);
        let serialized = serde_json::to_string(&ticket)
            .map_err(|e| ApiError::internal(format!("serialize QR ticket: {e}")))?;
        state
            .ephemeral
            .set_ex(&key, &serialized, ttl_sec)
            .await
            .map_err(ApiError::internal)?;
        let _ = state.qr_notify.send(ticket_id);
    }

    Ok(QrTicketPreviewResponse {
        ticket_id: ticket.ticket_id,
        status: ticket.status,
        device_name: ticket.device_name,
        platform: ticket.platform,
        app_version: ticket.app_version,
        expires_at: ticket.expires_at,
    })
}

pub async fn confirm_qr_ticket(
    state: &AppState,
    ticket_id: Uuid,
    authenticated_user_id: Option<Uuid>,
    req: QrTicketConfirmRequest,
) -> Result<QrTicketPollResponse, ApiError> {
    if !state.config.features.qr_weapp_login_enabled {
        return Err(ApiError::service_unavailable(
            "qr_login_disabled",
            "Mini Program QR login is currently disabled",
        ));
    }

    let key = qr_ticket_key(ticket_id);
    let raw = state
        .ephemeral
        .get(&key)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| {
            ApiError::not_found("qr_ticket_not_found", "QR login ticket expired or unknown")
        })?;

    let mut ticket: QrTicketRecord = serde_json::from_str(&raw)
        .map_err(|e| ApiError::internal(format!("parse QR ticket: {e}")))?;

    let now_ms = Utc::now().timestamp_millis();
    if ticket.expires_at <= now_ms {
        let _ = state.ephemeral.del(&key).await;
        return Err(ApiError::not_found(
            "qr_ticket_expired",
            "QR login ticket has expired",
        ));
    }

    if !matches!(
        ticket.status,
        QrTicketStatus::Pending | QrTicketStatus::Scanned
    ) {
        return Err(ApiError::conflict(
            "qr_ticket_already_consumed",
            "QR login ticket has already been finalized",
        ));
    }

    let user_id = match authenticated_user_id {
        Some(uid) => uid,
        None => {
            let code = req.weapp_code.as_deref().ok_or_else(|| {
                ApiError::unauthorized(
                    "missing_token",
                    "Bearer token or weappCode is required to confirm QR login",
                )
            })?;
            let wx = state.wechat.code2session(code).await?;
            let mut tx = state.db.begin().await?;
            let (uid, is_new_user) = find_or_create_weapp_user(
                &mut tx,
                &wx.appid,
                &wx.openid,
                wx.unionid.as_deref(),
                None,
            )
            .await?;
            let trial_ends_at = if is_new_user
                && !device_already_claimed_trial_tx(&mut tx, &ticket.device_id).await?
            {
                grant_welcome_trial_tx(&mut tx, uid, state.config.welcome_trial_days).await?
            } else {
                None
            };
            tx.commit().await?;
            if let Some(ends_at) = trial_ends_at {
                crate::services::messages::notify_welcome_trial(
                    &state.db,
                    uid,
                    ends_at,
                    state.config.welcome_trial_days,
                    false,
                )
                .await;
            }
            uid
        }
    };

    if !req.approve {
        ticket.status = QrTicketStatus::Rejected;
        ticket.auth = None;
        let ttl_sec = u64::try_from(((ticket.expires_at - now_ms) / 1000).max(30)).unwrap_or(30);
        let serialized = serde_json::to_string(&ticket)
            .map_err(|e| ApiError::internal(format!("serialize QR ticket: {e}")))?;
        state
            .ephemeral
            .set_ex(&key, &serialized, ttl_sec)
            .await
            .map_err(ApiError::internal)?;
        let _ = state.qr_notify.send(ticket_id);
        return Ok(QrTicketPollResponse {
            ticket_id,
            status: QrTicketStatus::Rejected,
            expires_at: ticket.expires_at,
            auth: None,
        });
    }

    let mut tx = state.db.begin().await?;
    let auth = issue_session(
        &mut tx,
        state.ephemeral.as_ref(),
        &state.jwt,
        &state.config,
        user_id,
        &ticket.device_id,
        &ticket.device_name,
        ticket.platform,
        &ticket.app_version,
        "qr_weapp",
    )
    .await?;
    tx.commit().await?;

    ticket.status = QrTicketStatus::Approved;
    ticket.auth = Some(auth);
    let ttl_sec = u64::try_from(((ticket.expires_at - now_ms) / 1000).max(30)).unwrap_or(30);
    let serialized = serde_json::to_string(&ticket)
        .map_err(|e| ApiError::internal(format!("serialize QR ticket: {e}")))?;
    state
        .ephemeral
        .set_ex(&key, &serialized, ttl_sec)
        .await
        .map_err(ApiError::internal)?;
    let _ = state.qr_notify.send(ticket_id);

    // Do not leak the desktop session's tokens back to the Mini Program caller.
    Ok(QrTicketPollResponse {
        ticket_id,
        status: QrTicketStatus::Approved,
        expires_at: ticket.expires_at,
        auth: None,
    })
}

pub async fn poll_qr_ticket(
    state: &AppState,
    ticket_id: Uuid,
    poll_secret: &str,
) -> Result<QrTicketPollResponse, ApiError> {
    let key = qr_ticket_key(ticket_id);
    let secret_hash = sha256_hex(poll_secret.trim());
    let mut rx = state.qr_notify.subscribe();

    let first_raw = state
        .ephemeral
        .get(&key)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| {
            ApiError::not_found("qr_ticket_not_found", "QR login ticket expired or unknown")
        })?;

    let first: QrTicketRecord = serde_json::from_str(&first_raw)
        .map_err(|e| ApiError::internal(format!("parse QR ticket: {e}")))?;

    if first.poll_secret_hash != secret_hash {
        return Err(ApiError::unauthorized(
            "invalid_poll_secret",
            "pollSecret does not match ticket",
        ));
    }

    let initial_status = first.status;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(QR_POLL_WAIT_SEC);

    loop {
        let Some(raw) = state
            .ephemeral
            .get(&key)
            .await
            .map_err(ApiError::internal)?
        else {
            return Ok(QrTicketPollResponse {
                ticket_id,
                status: QrTicketStatus::Expired,
                expires_at: Utc::now().timestamp_millis(),
                auth: None,
            });
        };

        let ticket: QrTicketRecord = serde_json::from_str(&raw)
            .map_err(|e| ApiError::internal(format!("parse QR ticket: {e}")))?;

        let now_ms = Utc::now().timestamp_millis();
        if ticket.expires_at <= now_ms {
            let _ = state.ephemeral.del(&key).await;
            return Ok(QrTicketPollResponse {
                ticket_id,
                status: QrTicketStatus::Expired,
                expires_at: ticket.expires_at,
                auth: None,
            });
        }

        if matches!(
            ticket.status,
            QrTicketStatus::Approved | QrTicketStatus::Rejected | QrTicketStatus::Expired
        ) {
            let _ = state.ephemeral.del(&key).await;
            return Ok(QrTicketPollResponse {
                ticket_id: ticket.ticket_id,
                status: ticket.status,
                expires_at: ticket.expires_at,
                auth: ticket.auth,
            });
        }

        if ticket.status != initial_status {
            return Ok(QrTicketPollResponse {
                ticket_id: ticket.ticket_id,
                status: ticket.status,
                expires_at: ticket.expires_at,
                auth: None,
            });
        }

        let now_instant = tokio::time::Instant::now();
        if now_instant >= deadline {
            return Ok(QrTicketPollResponse {
                ticket_id: ticket.ticket_id,
                status: ticket.status,
                expires_at: ticket.expires_at,
                auth: None,
            });
        }

        let tick = tokio::time::sleep(Duration::from_millis(500).min(deadline - now_instant));
        tokio::select! {
            _ = tick => {}
            recv = rx.recv() => {
                if let Ok(changed_id) = recv {
                    if changed_id != ticket_id {
                        continue;
                    }
                }
            }
        }
    }
}

pub async fn email_send(
    state: &AppState,
    raw_email: &str,
    purpose: Option<EmailOtpPurpose>,
    client_ip: &str,
) -> Result<OtpSendResponse, ApiError> {
    // Missing purpose defaults to login for older clients.
    let purpose = purpose.unwrap_or(EmailOtpPurpose::Login);
    match purpose {
        EmailOtpPurpose::Login if !state.config.features.email_login_enabled => {
            return Err(ApiError::service_unavailable(
                "email_login_disabled",
                "Email OTP login is currently disabled",
            ));
        }
        EmailOtpPurpose::Bind if !state.config.features.email_bind_enabled => {
            return Err(ApiError::service_unavailable(
                "email_bind_disabled",
                "Email OTP binding is currently disabled",
            ));
        }
        _ => {}
    }

    let email = normalize_email(raw_email)?;
    // Stored OTP and account identity stay on the full address, not the alias bucket.
    let email_hash = sha256_hex(&email);
    if let Some((local, domain)) = email.split_once('@') {
        if is_disposable_email_domain(domain) {
            return Err(ApiError::bad_request(
                "disposable_email_not_allowed",
                "暂不支持临时/一次性邮箱，请使用常用邮箱",
            ));
        }
        if purpose == EmailOtpPurpose::Login && local.contains('+') {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM identities WHERE provider = 'email' AND provider_uid = $1)",
            )
            .bind(&email_hash)
            .fetch_one(&state.db)
            .await?;
            if !exists {
                return Err(ApiError::bad_request(
                    "email_alias_not_allowed",
                    "新注册账号不支持包含 + 号的邮箱别名",
                ));
            }
        }
    }
    let rate_bucket = email_rate_bucket(&email);

    let cd_key = format!("rl:email:cd:{rate_bucket}");
    let acquired = state
        .ephemeral
        .set_nx_ex(&cd_key, "1", EMAIL_COOLDOWN_SEC)
        .await
        .map_err(ApiError::internal)?;
    if !acquired {
        return Err(ApiError::too_many_requests(
            "otp_cooldown",
            "please wait 60 seconds before requesting another verification code",
        ));
    }

    let day_email_key = format!("rl:email:day:{rate_bucket}");
    let email_count = state
        .ephemeral
        .incr_with_ttl(&day_email_key, 86_400)
        .await
        .map_err(ApiError::internal)?;
    if email_count > 10 {
        return Err(ApiError::too_many_requests(
            "otp_rate_limited",
            "daily verification code limit reached for this email",
        ));
    }

    let ip_key = format!("rl:email:ip:{}", sha256_hex(client_ip));
    let ip_count = state
        .ephemeral
        .incr_with_ttl(&ip_key, 86_400)
        .await
        .map_err(ApiError::internal)?;
    if ip_count > 20 {
        return Err(ApiError::too_many_requests(
            "otp_ip_rate_limited",
            "daily verification code limit reached for this IP address",
        ));
    }

    let global_count = state
        .ephemeral
        .incr_with_ttl("rl:email:global:hour", 3600)
        .await
        .map_err(ApiError::internal)?;
    let global_cap =
        i64::try_from(state.config.email_otp_global_hourly_cap.max(1)).unwrap_or(i64::MAX);
    if global_count > global_cap {
        return Err(ApiError::too_many_requests(
            "otp_global_rate_limited",
            "hourly verification code limit reached",
        ));
    }

    let code_num: u32 = OsRng.gen_range(0..1_000_000);
    let code = format!("{code_num:06}");
    let otp_record = StoredEmailOtp {
        code_hash: sha256_hex(&code),
        attempts: 0,
        purpose: Some(purpose.as_str().to_string()),
    };
    let serialized = serde_json::to_string(&otp_record)
        .map_err(|e| ApiError::internal(format!("serialize OTP: {e}")))?;

    // Leave the cooldown in place when SMTP fails so a down provider cannot be retried in a storm.
    state.email.send_otp(&email, &code).await?;

    let otp_key = email_otp_key(purpose, &email_hash);
    state
        .ephemeral
        .set_ex(&otp_key, &serialized, EMAIL_OTP_TTL_SEC)
        .await
        .map_err(ApiError::internal)?;

    // Dual-write legacy key for login-purpose codes so in-flight old clients can still verify.
    if purpose == EmailOtpPurpose::Login {
        let _ = state
            .ephemeral
            .set_ex(
                &legacy_email_otp_key(&email_hash),
                &serialized,
                EMAIL_OTP_TTL_SEC,
            )
            .await;
    }

    Ok(OtpSendResponse {
        sent: true,
        cooldown_sec: u32::try_from(EMAIL_COOLDOWN_SEC).unwrap_or(60),
        expires_in_sec: u32::try_from(EMAIL_OTP_TTL_SEC).unwrap_or(600),
    })
}

/// Verify an email OTP for a specific purpose, consuming it on success.
///
/// Login and bind use distinct Redis keys so a bind code cannot create a new
/// account via `/v1/auth/email/verify` (and vice versa).
async fn verify_email_otp(
    state: &AppState,
    email: &str,
    code: &str,
    purpose: EmailOtpPurpose,
    client_ip: &str,
) -> Result<(), ApiError> {
    if verify_failures_blocked(state, client_ip).await? {
        return Err(otp_verify_rate_limited());
    }

    let email_hash = sha256_hex(email);
    let primary_key = email_otp_key(purpose, &email_hash);
    let legacy_key = legacy_email_otp_key(&email_hash);

    let (otp_key, raw) = match state
        .ephemeral
        .get(&primary_key)
        .await
        .map_err(ApiError::internal)?
    {
        Some(raw) => (primary_key.clone(), raw),
        // Dual-read: login-purpose verify may consume a pre-purpose legacy key.
        None if purpose == EmailOtpPurpose::Login => {
            match state
                .ephemeral
                .get(&legacy_key)
                .await
                .map_err(ApiError::internal)?
            {
                Some(raw) => (legacy_key.clone(), raw),
                None => {
                    record_verify_failure(state, client_ip).await?;
                    return Err(ApiError::unauthorized(
                        "otp_expired_or_missing",
                        "verification code missing or expired",
                    ));
                }
            }
        }
        None => {
            record_verify_failure(state, client_ip).await?;
            return Err(ApiError::unauthorized(
                "otp_expired_or_missing",
                "verification code missing or expired",
            ));
        }
    };

    let mut otp: StoredEmailOtp = serde_json::from_str(&raw)
        .map_err(|e| ApiError::internal(format!("parse OTP state: {e}")))?;

    if let Some(stored) = otp.purpose.as_deref() {
        if stored != purpose.as_str() {
            record_verify_failure(state, client_ip).await?;
            return Err(ApiError::unauthorized(
                "otp_purpose_mismatch",
                "verification code was issued for a different purpose",
            ));
        }
    }

    if sha256_hex(code.trim()) != otp.code_hash {
        otp.attempts = otp.attempts.saturating_add(1);
        if otp.attempts >= EMAIL_MAX_ATTEMPTS {
            let _ = state.ephemeral.del(&otp_key).await;
            let _ = state.ephemeral.del(&primary_key).await;
            let _ = state.ephemeral.del(&legacy_key).await;
        } else if let Ok(updated) = serde_json::to_string(&otp) {
            let _ = state.ephemeral.set_ex(&otp_key, &updated, 300).await;
        }
        record_verify_failure(state, client_ip).await?;
        return Err(ApiError::unauthorized(
            "otp_invalid",
            "verification code is incorrect",
        ));
    }

    let _ = state.ephemeral.del(&primary_key).await;
    let _ = state.ephemeral.del(&legacy_key).await;
    Ok(())
}

pub async fn email_verify(
    state: &AppState,
    req: EmailVerifyRequest,
    client_ip: &str,
) -> Result<AuthResponse, ApiError> {
    if !state.config.features.email_login_enabled {
        return Err(ApiError::service_unavailable(
            "email_login_disabled",
            "Email OTP login is currently disabled",
        ));
    }

    let email = normalize_email(&req.email)?;
    let device_id = sanitize_device_id(&req.device_id)?;
    verify_email_otp(state, &email, &req.code, EmailOtpPurpose::Login, client_ip).await?;

    let reg_ip_key = format!("rl:reg:ip:{}", sha256_hex(client_ip));
    let reg_dev_key = format!("rl:reg:dev:{}", sha256_hex(&device_id));
    let mut tx = state.db.begin().await?;
    let (user_id, is_new_user) = find_or_create_email_user(&mut tx, &email).await?;
    if is_new_user {
        let ip_cnt = state
            .ephemeral
            .get(&reg_ip_key)
            .await
            .map_err(ApiError::internal)?
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0);
        if ip_cnt >= REG_IP_DAILY_CAP {
            return Err(ApiError::too_many_requests(
                "reg_ip_rate_limited",
                "当前网络今日注册账号过多，请 24 小时后再试",
            ));
        }
        let dev_cnt = state
            .ephemeral
            .get(&reg_dev_key)
            .await
            .map_err(ApiError::internal)?
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0);
        if dev_cnt >= REG_DEVICE_DAILY_CAP {
            return Err(ApiError::too_many_requests(
                "reg_device_rate_limited",
                "当前设备今日注册账号过多，请 24 小时后再试",
            ));
        }
    }
    let trial_ends_at =
        if is_new_user && !device_already_claimed_trial_tx(&mut tx, &device_id).await? {
            grant_welcome_trial_tx(&mut tx, user_id, state.config.welcome_trial_days).await?
        } else {
            None
        };
    let auth = issue_session(
        &mut tx,
        state.ephemeral.as_ref(),
        &state.jwt,
        &state.config,
        user_id,
        &device_id,
        &req.device_name,
        req.platform,
        &req.app_version,
        "email",
    )
    .await?;
    tx.commit().await?;
    if is_new_user {
        let _ = state
            .ephemeral
            .incr_with_ttl(&reg_ip_key, REG_RL_TTL_SEC)
            .await;
        let _ = state
            .ephemeral
            .incr_with_ttl(&reg_dev_key, REG_RL_TTL_SEC)
            .await;
    }
    if let Some(ends_at) = trial_ends_at {
        crate::services::messages::notify_welcome_trial(
            &state.db,
            user_id,
            ends_at,
            state.config.welcome_trial_days,
            true,
        )
        .await;
    }
    if is_new_user {
        let email_sender = state.email.clone();
        let target_email = email.clone();
        let trial_days = state.config.welcome_trial_days;
        tokio::spawn(async move {
            if let Err(err) = email_sender
                .send_welcome_desktop_guide(&target_email, trial_ends_at, trial_days)
                .await
            {
                tracing::warn!(error = ?err, "welcome desktop guide email failed on email register");
            }
        });
    }

    Ok(auth)
}

/// Attach or replace the email identity of an existing authenticated user.
///
/// Binding never creates a session: the caller is already signed in via
/// another provider. The email OTP proves mailbox ownership; the identity row
/// is then linked to `user_id` so future email logins resolve to the same
/// account via `find_or_create_email_user`.
///
/// Rebinding is atomic: when a *different* email is submitted, the previous
/// email identity is removed in the same transaction, so an account always has
/// at most one recoverable mailbox. Submitting the already-bound email is a
/// no-op; an email owned by a different account is rejected with 409.
pub async fn bind_email(
    state: &AppState,
    user_id: Uuid,
    raw_email: &str,
    code: &str,
    client_ip: &str,
) -> Result<UserProfile, ApiError> {
    if !state.config.features.email_bind_enabled {
        return Err(ApiError::service_unavailable(
            "email_bind_disabled",
            "Email OTP binding is currently disabled",
        ));
    }

    let email = normalize_email(raw_email)?;
    verify_email_otp(state, &email, code, EmailOtpPurpose::Bind, client_ip).await?;

    let email_uid = sha256_hex(&email);
    let mut tx = state.db.begin().await?;

    // Serialize concurrent binds/rebinds for this account: lock its current
    // email identity row first, so a second rebind sees the committed result.
    let previous_email: Option<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM identities WHERE user_id = $1 AND provider = 'email' LIMIT 1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;

    let bound_user: Option<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM identities WHERE provider = 'email' AND provider_uid = $1 FOR UPDATE",
    )
    .bind(&email_uid)
    .fetch_optional(&mut *tx)
    .await?;

    match bound_user {
        Some(uid) if uid == user_id => {
            // Idempotent: already bound to this account — keep it as-is.
        }
        Some(_) => {
            return Err(ApiError::conflict(
                "email_already_bound",
                "this email is already bound to another account",
            ));
        }
        None => {
            // Rebind: drop any previous email identity so the new mailbox is
            // the single recovery credential for this account.
            sqlx::query("DELETE FROM identities WHERE user_id = $1 AND provider = 'email'")
                .bind(user_id)
                .execute(&mut *tx)
                .await?;

            let mask = mask_email(&email);
            sqlx::query(
                r#"
                INSERT INTO identities (user_id, provider, provider_uid, provider_meta, last_used_at)
                VALUES ($1, 'email', $2, $3, now())
                "#,
            )
            .bind(user_id)
            .bind(&email_uid)
            .bind(json!({ "mask": mask }))
            .execute(&mut *tx)
            .await?;
        }
    }

    let is_first_email_bind = previous_email.is_none() && bound_user.is_none();
    tx.commit().await?;

    if is_first_email_bind {
        let active_trial_ends_at: Option<DateTime<Utc>> = sqlx::query_scalar(
            r#"
            SELECT ends_at
            FROM entitlements
            WHERE user_id = $1
              AND source_ref = 'welcome_trial'
              AND ends_at > now()
            ORDER BY ends_at DESC
            LIMIT 1
            "#,
        )
        .bind(user_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
        let email_sender = state.email.clone();
        let target_email = email.clone();
        let trial_days = state.config.welcome_trial_days;
        tokio::spawn(async move {
            if let Err(err) = email_sender
                .send_welcome_desktop_guide(&target_email, active_trial_ends_at, trial_days)
                .await
            {
                tracing::warn!(error = ?err, "welcome desktop guide email failed on first email bind");
            }
        });
    }

    load_user_profile_pool(&state.db, user_id).await
}

fn build_apple_provider_meta(claims: &AppleIdentityClaims) -> serde_json::Value {
    let email_mask = claims.email.as_deref().map(mask_email);
    json!({
        "aud": claims.aud,
        "isPrivateEmail": claims.is_private_email,
        "emailVerified": claims.email_verified,
        "emailMask": email_mask,
    })
}

async fn consume_apple_replay_guard(
    state: &AppState,
    identity_token: &str,
    exp_sec: i64,
) -> Result<(), ApiError> {
    let key = format!("apple:idtok:{}", sha256_hex(identity_token.trim()));
    let now_sec = Utc::now().timestamp();
    let ttl_sec = u64::try_from((exp_sec - now_sec).clamp(60, 600)).unwrap_or(600);
    let fresh = state
        .ephemeral
        .set_nx_ex(&key, "1", ttl_sec)
        .await
        .map_err(ApiError::internal)?;
    if !fresh {
        return Err(ApiError::unauthorized(
            "apple_token_reused",
            "Apple identity token has already been used; please sign in again",
        ));
    }
    Ok(())
}

async fn exchange_and_encrypt_apple_secret(
    state: &AppState,
    authorization_code: Option<&str>,
    client_id: &str,
) -> Result<Option<Vec<u8>>, ApiError> {
    let Some(code) = authorization_code.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let Some(refresh_token) = state
        .apple
        .exchange_authorization_code(code, client_id)
        .await?
    else {
        return Ok(None);
    };
    let encrypted = state
        .apple
        .encrypt_refresh_token(&refresh_token)
        .map_err(ApiError::internal)?;
    Ok(Some(encrypted))
}

async fn find_or_create_apple_user(
    tx: &mut Transaction<'_, Postgres>,
    claims: &AppleIdentityClaims,
    requested_nickname: Option<&str>,
    secret_ciphertext: Option<&[u8]>,
) -> Result<(Uuid, bool), ApiError> {
    let meta = build_apple_provider_meta(claims);

    if let Some(row) = sqlx::query(
        "SELECT user_id FROM identities WHERE provider = 'apple' AND provider_uid = $1 FOR UPDATE",
    )
    .bind(&claims.sub)
    .fetch_optional(&mut **tx)
    .await?
    {
        let user_id: Uuid = row.get("user_id");
        sqlx::query(
            r#"
            UPDATE identities
            SET last_used_at = now(),
                provider_meta = $2,
                secret_ciphertext = COALESCE($3, secret_ciphertext)
            WHERE provider = 'apple' AND provider_uid = $1
            "#,
        )
        .bind(&claims.sub)
        .bind(&meta)
        .bind(secret_ciphertext)
        .execute(&mut **tx)
        .await?;
        return Ok((user_id, false));
    }

    // Cross-platform anti-split: when Apple provides a verified non-private email
    // that matches an existing active account's verified email identity (and that
    // account has no conflicting Apple ID), link this Apple ID seamlessly.
    if claims.email_verified && !claims.is_private_email {
        if let Some(ref real_email) = claims.email {
            if let Ok(normalized) = normalize_email(real_email) {
                let email_uid = sha256_hex(&normalized);
                let matched_user: Option<Uuid> = sqlx::query_scalar(
                    r#"
                    SELECT i.user_id
                    FROM identities i
                    JOIN users u ON u.id = i.user_id
                    WHERE i.provider = 'email'
                      AND i.provider_uid = $1
                      AND u.status = 'active'
                    LIMIT 1
                    FOR UPDATE OF i
                    "#,
                )
                .bind(&email_uid)
                .fetch_optional(&mut **tx)
                .await?;

                if let Some(existing_user_id) = matched_user {
                    let already_has_apple: bool = sqlx::query_scalar(
                        "SELECT EXISTS(SELECT 1 FROM identities WHERE user_id = $1 AND provider = 'apple')",
                    )
                    .bind(existing_user_id)
                    .fetch_one(&mut **tx)
                    .await?;

                    if !already_has_apple {
                        sqlx::query(
                            r#"
                            INSERT INTO identities (user_id, provider, provider_uid, provider_meta, secret_ciphertext, last_used_at)
                            VALUES ($1, 'apple', $2, $3, $4, now())
                            "#,
                        )
                        .bind(existing_user_id)
                        .bind(&claims.sub)
                        .bind(&meta)
                        .bind(secret_ciphertext)
                        .execute(&mut **tx)
                        .await?;
                        return Ok((existing_user_id, false));
                    }
                }
            }
        }
    }

    let nickname = requested_nickname
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(32).collect::<String>())
        .unwrap_or_else(|| default_nickname_for_seed(&claims.sub));

    let user_id: Uuid = sqlx::query_scalar("INSERT INTO users (nickname) VALUES ($1) RETURNING id")
        .bind(&nickname)
        .fetch_one(&mut **tx)
        .await?;

    sqlx::query(
        r#"
        INSERT INTO identities (user_id, provider, provider_uid, provider_meta, secret_ciphertext, last_used_at)
        VALUES ($1, 'apple', $2, $3, $4, now())
        "#,
    )
    .bind(user_id)
    .bind(&claims.sub)
    .bind(&meta)
    .bind(secret_ciphertext)
    .execute(&mut **tx)
    .await?;

    Ok((user_id, true))
}

pub async fn apple_login(
    state: &AppState,
    req: AppleLoginRequest,
    client_ip: &str,
) -> Result<AuthResponse, ApiError> {
    if !state.config.features.apple_login_enabled {
        return Err(ApiError::service_unavailable(
            "apple_login_disabled",
            "Sign in with Apple is currently disabled",
        ));
    }

    let device_id = sanitize_device_id(&req.device_id)?;
    let claims = state
        .apple
        .verify_identity_token(&req.identity_token, req.nonce.as_deref())
        .await?;
    consume_apple_replay_guard(state, &req.identity_token, claims.exp).await?;

    // Exchange authorization_code for Apple refresh_token BEFORE opening a DB transaction.
    let secret_ciphertext =
        exchange_and_encrypt_apple_secret(state, req.authorization_code.as_deref(), &claims.aud)
            .await?;

    let reg_ip_key = format!("rl:reg:ip:{}", sha256_hex(client_ip));
    let reg_dev_key = format!("rl:reg:dev:{}", sha256_hex(&device_id));

    let mut tx = state.db.begin().await?;
    let (user_id, is_new_user) = find_or_create_apple_user(
        &mut tx,
        &claims,
        req.nickname.as_deref(),
        secret_ciphertext.as_deref(),
    )
    .await?;

    if is_new_user {
        let ip_cnt = state
            .ephemeral
            .get(&reg_ip_key)
            .await
            .map_err(ApiError::internal)?
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0);
        if ip_cnt >= REG_IP_DAILY_CAP {
            return Err(ApiError::too_many_requests(
                "reg_ip_rate_limited",
                "当前网络今日注册账号过多，请 24 小时后再试",
            ));
        }
        let dev_cnt = state
            .ephemeral
            .get(&reg_dev_key)
            .await
            .map_err(ApiError::internal)?
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0);
        if dev_cnt >= REG_DEVICE_DAILY_CAP {
            return Err(ApiError::too_many_requests(
                "reg_device_rate_limited",
                "当前设备今日注册账号过多，请 24 小时后再试",
            ));
        }
    }

    let trial_ends_at =
        if is_new_user && !device_already_claimed_trial_tx(&mut tx, &device_id).await? {
            grant_welcome_trial_tx(&mut tx, user_id, state.config.welcome_trial_days).await?
        } else {
            None
        };

    let auth = issue_session(
        &mut tx,
        state.ephemeral.as_ref(),
        &state.jwt,
        &state.config,
        user_id,
        &device_id,
        &req.device_name,
        req.platform,
        &req.app_version,
        "apple",
    )
    .await?;

    tx.commit().await?;

    if is_new_user {
        let _ = state
            .ephemeral
            .incr_with_ttl(&reg_ip_key, REG_RL_TTL_SEC)
            .await;
        let _ = state
            .ephemeral
            .incr_with_ttl(&reg_dev_key, REG_RL_TTL_SEC)
            .await;
    }
    if let Some(ends_at) = trial_ends_at {
        crate::services::messages::notify_welcome_trial(
            &state.db,
            user_id,
            ends_at,
            state.config.welcome_trial_days,
            false,
        )
        .await;
    }

    Ok(auth)
}

/// Bind an Apple ID identity to the currently authenticated user account.
pub async fn bind_apple(
    state: &AppState,
    user_id: Uuid,
    req: AppleBindRequest,
) -> Result<UserProfile, ApiError> {
    if !state.config.features.apple_login_enabled {
        return Err(ApiError::service_unavailable(
            "apple_login_disabled",
            "Sign in with Apple is currently disabled",
        ));
    }

    let claims = state
        .apple
        .verify_identity_token(&req.identity_token, req.nonce.as_deref())
        .await?;
    consume_apple_replay_guard(state, &req.identity_token, claims.exp).await?;

    let secret_ciphertext =
        exchange_and_encrypt_apple_secret(state, req.authorization_code.as_deref(), &claims.aud)
            .await?;
    let meta = build_apple_provider_meta(&claims);

    let mut tx = state.db.begin().await?;

    let existing_owner: Option<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM identities WHERE provider = 'apple' AND provider_uid = $1 FOR UPDATE",
    )
    .bind(&claims.sub)
    .fetch_optional(&mut *tx)
    .await?;

    match existing_owner {
        Some(uid) if uid == user_id => {
            sqlx::query(
                r#"
                UPDATE identities
                SET last_used_at = now(),
                    provider_meta = $2,
                    secret_ciphertext = COALESCE($3, secret_ciphertext)
                WHERE provider = 'apple' AND provider_uid = $1
                "#,
            )
            .bind(&claims.sub)
            .bind(&meta)
            .bind(secret_ciphertext.as_deref())
            .execute(&mut *tx)
            .await?;
        }
        Some(_) => {
            return Err(ApiError::conflict(
                "apple_already_bound",
                "该 Apple ID 已绑定其他象棋X账号",
            ));
        }
        None => {
            let existing_for_user: Option<String> = sqlx::query_scalar(
                "SELECT provider_uid FROM identities WHERE user_id = $1 AND provider = 'apple' LIMIT 1 FOR UPDATE",
            )
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
            if existing_for_user.is_some() {
                return Err(ApiError::conflict(
                    "account_already_has_apple",
                    "当前账号已绑定其他 Apple ID",
                ));
            }

            sqlx::query(
                r#"
                INSERT INTO identities (user_id, provider, provider_uid, provider_meta, secret_ciphertext, last_used_at)
                VALUES ($1, 'apple', $2, $3, $4, now())
                "#,
            )
            .bind(user_id)
            .bind(&claims.sub)
            .bind(&meta)
            .bind(secret_ciphertext.as_deref())
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO audit_log (user_id, actor, action, detail) VALUES ($1, $2, 'bind_apple', $3)",
            )
            .bind(user_id)
            .bind(format!("user:{user_id}"))
            .bind(json!({ "aud": claims.aud }))
            .execute(&mut *tx)
            .await?;
        }
    }

    tx.commit().await?;
    load_user_profile_pool(&state.db, user_id).await
}

pub async fn rotate_refresh_token(
    state: &AppState,
    req: RefreshRequest,
) -> Result<TokenPair, ApiError> {
    let device_id = sanitize_device_id(&req.device_id)?;
    let token_hash = hash_refresh_token(req.refresh_token.trim());
    let now = Utc::now();

    let mut tx = state.db.begin().await?;
    let row = sqlx::query(
        r#"
        SELECT s.id, s.user_id, s.family_id, s.device_id, s.device_name, s.platform, s.app_version,
               s.expires_at, s.revoked_at, s.revoke_reason, u.status
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.refresh_token_hash = $1
        FOR UPDATE OF s
        "#,
    )
    .bind(token_hash.as_slice())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = row else {
        return Err(ApiError::unauthorized(
            "invalid_refresh_token",
            "refresh token is invalid",
        ));
    };

    let session_id: Uuid = row.get("id");
    let user_id: Uuid = row.get("user_id");
    let family_id: Uuid = row.get("family_id");
    let stored_device_id: String = row.get("device_id");
    let device_name: String = row.get("device_name");
    let platform: String = row.get("platform");
    let app_version: String = row.get("app_version");
    let expires_at: DateTime<Utc> = row.get("expires_at");
    let revoked_at: Option<DateTime<Utc>> = row.get("revoked_at");
    let revoke_reason: Option<String> = row.get("revoke_reason");
    let user_status: String = row.get("status");

    if revoked_at.is_some() {
        if revoke_reason.as_deref() == Some("rotated") {
            let grace_key = refresh_grace_key(token_hash.as_slice());
            if user_status == "active" {
                if let Ok(Some(raw)) = state.ephemeral.get(&grace_key).await {
                    if let Ok(entry) = serde_json::from_str::<RefreshGraceEntry>(&raw) {
                        if entry.device_id == device_id {
                            drop(tx);
                            return Ok(entry.pair);
                        }
                    }
                }
            }
            sqlx::query(
                "UPDATE sessions SET revoked_at = $2, revoke_reason = 'reuse_detected' WHERE family_id = $1 AND revoked_at IS NULL",
            )
            .bind(family_id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO audit_log (user_id, actor, action, detail) VALUES ($1, $2, 'refresh_reuse_detected', $3)",
            )
            .bind(user_id)
            .bind(format!("user:{user_id}"))
            .bind(json!({ "familyId": family_id, "reusedSessionId": session_id }))
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Err(ApiError::unauthorized(
                "token_reused",
                "refresh token reuse detected; session family has been revoked",
            ));
        }
        return Err(ApiError::unauthorized(
            "session_revoked",
            "session has been revoked",
        ));
    }

    if expires_at <= now {
        return Err(ApiError::unauthorized(
            "refresh_expired",
            "refresh token has expired",
        ));
    }
    if stored_device_id != device_id {
        return Err(ApiError::unauthorized(
            "device_mismatch",
            "deviceId does not match session",
        ));
    }
    if user_status != "active" {
        return Err(ApiError::forbidden(
            "account_disabled",
            format!("account is in '{user_status}' state"),
        ));
    }

    sqlx::query(
        "UPDATE sessions SET revoked_at = $2, revoke_reason = 'rotated', last_seen_at = $2 WHERE id = $1",
    )
    .bind(session_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    let new_session_id = Uuid::new_v4();
    let (new_refresh, new_hash) = generate_refresh_token();
    let new_expires_at = now + ChronoDuration::days(state.config.refresh_ttl_days);

    sqlx::query(
        r#"
        INSERT INTO sessions (id, user_id, family_id, device_id, device_name, platform, app_version, refresh_token_hash, expires_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        "#,
    )
    .bind(new_session_id)
    .bind(user_id)
    .bind(family_id)
    .bind(&stored_device_id)
    .bind(&device_name)
    .bind(&platform)
    .bind(&app_version)
    .bind(new_hash.as_slice())
    .bind(new_expires_at)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    let access_token = state
        .jwt
        .sign_access_token(user_id, new_session_id, now.timestamp())
        .map_err(ApiError::internal)?;

    let pair = TokenPair {
        access_token,
        refresh_token: new_refresh,
        expires_in_sec: state.jwt.access_ttl_sec,
        token_type: "Bearer".to_string(),
    };

    if let Ok(serialized) = serde_json::to_string(&RefreshGraceEntry {
        device_id: stored_device_id,
        pair: pair.clone(),
    }) {
        let _ = state
            .ephemeral
            .set_ex(
                &refresh_grace_key(token_hash.as_slice()),
                &serialized,
                REFRESH_ROTATE_GRACE_TTL_SEC,
            )
            .await;
    }

    Ok(pair)
}

pub async fn logout(
    state: &AppState,
    user_id: Uuid,
    current_session_id: Uuid,
    req: LogoutRequest,
) -> Result<(), ApiError> {
    let now = Utc::now();
    if req.all_devices {
        sqlx::query(
            "UPDATE sessions SET revoked_at = $2, revoke_reason = 'logout_all' WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .bind(now)
        .execute(&state.db)
        .await?;
    } else if let Some(raw_refresh) = req
        .refresh_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let hash = hash_refresh_token(raw_refresh);
        sqlx::query(
            "UPDATE sessions SET revoked_at = $3, revoke_reason = 'logout' WHERE user_id = $1 AND (id = $2 OR refresh_token_hash = $4) AND revoked_at IS NULL",
        )
        .bind(user_id)
        .bind(current_session_id)
        .bind(now)
        .bind(hash.as_slice())
        .execute(&state.db)
        .await?;
    } else {
        sqlx::query(
            "UPDATE sessions SET revoked_at = $3, revoke_reason = 'logout' WHERE user_id = $1 AND id = $2 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .bind(current_session_id)
        .bind(now)
        .execute(&state.db)
        .await?;
    }
    Ok(())
}

/// 允许在 `access_token` 已过期或缺失的情况下，仅凭当前活跃会话的 `refresh_token` 完成登出吊销。
/// 返回 `Ok(true)` 表示命中了活跃会话并已吊销；返回 `Ok(false)` 表示未提供或未命中有效 `refresh_token`。
pub async fn logout_with_refresh_token(
    state: &AppState,
    req: &LogoutRequest,
) -> Result<bool, ApiError> {
    let Some(raw_refresh) = req
        .refresh_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(false);
    };

    let now = Utc::now();
    let hash = hash_refresh_token(raw_refresh);
    let row = sqlx::query(
        r#"
        SELECT id, user_id
        FROM sessions
        WHERE refresh_token_hash = $1 AND revoked_at IS NULL AND expires_at > $2
        LIMIT 1
        "#,
    )
    .bind(hash.as_slice())
    .bind(now)
    .fetch_optional(&state.db)
    .await?;

    let Some(row) = row else {
        return Ok(false);
    };

    let session_id: Uuid = row.get("id");
    let user_id: Uuid = row.get("user_id");

    if req.all_devices {
        sqlx::query(
            "UPDATE sessions SET revoked_at = $2, revoke_reason = 'logout_all' WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .bind(now)
        .execute(&state.db)
        .await?;
    } else {
        sqlx::query(
            "UPDATE sessions SET revoked_at = $2, revoke_reason = 'logout' WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(session_id)
        .bind(now)
        .execute(&state.db)
        .await?;
    }

    Ok(true)
}

pub async fn update_profile(
    pool: &PgPool,
    user_id: Uuid,
    req: UpdateProfileRequest,
) -> Result<UserProfile, ApiError> {
    let nickname = req
        .nickname
        .as_deref()
        .map(str::trim)
        .map(|s| s.chars().take(32).collect::<String>());
    if let Some(ref nick) = nickname {
        if nick.is_empty() {
            return Err(ApiError::bad_request(
                "invalid_nickname",
                "nickname must not be empty",
            ));
        }
    }

    let avatar_url = req
        .avatar_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(512).collect::<String>());
    if let Some(ref url) = avatar_url {
        if !url.starts_with("https://") {
            return Err(ApiError::bad_request(
                "invalid_avatar_url",
                "avatarUrl must use https://",
            ));
        }
    }

    let acquisition_channel = req
        .acquisition_channel
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .take(48)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty());

    sqlx::query(
        r#"
        UPDATE users
        SET nickname = COALESCE($2, nickname),
            avatar_url = COALESCE($3, avatar_url),
            acquisition_channel = COALESCE(acquisition_channel, $4),
            updated_at = now()
        WHERE id = $1
        "#,
    )
    .bind(user_id)
    .bind(nickname)
    .bind(avatar_url)
    .bind(acquisition_channel)
    .execute(pool)
    .await?;

    load_user_profile_pool(pool, user_id).await
}

pub async fn list_devices(
    pool: &PgPool,
    user_id: Uuid,
    current_session_id: Uuid,
) -> Result<Vec<DeviceInfo>, ApiError> {
    let now = Utc::now();
    let rows = sqlx::query(
        r#"
        SELECT id, device_id, device_name, platform, app_version, last_seen_at
        FROM sessions
        WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2
        ORDER BY last_seen_at DESC
        "#,
    )
    .bind(user_id)
    .bind(now)
    .fetch_all(pool)
    .await?;

    let mut devices = Vec::with_capacity(rows.len());
    for row in rows {
        let sid: Uuid = row.get("id");
        let platform_str: String = row.get("platform");
        let platform: Platform = serde_json::from_value(json!(platform_str)).map_err(|e| {
            ApiError::internal(format!("invalid stored platform '{platform_str}': {e}"))
        })?;
        let last_seen: DateTime<Utc> = row.get("last_seen_at");
        devices.push(DeviceInfo {
            session_id: Some(sid),
            device_id: row.get("device_id"),
            device_name: row.get("device_name"),
            platform,
            app_version: row.get("app_version"),
            last_seen_at: Some(last_seen.timestamp_millis()),
            is_current: sid == current_session_id,
        });
    }
    Ok(devices)
}

pub async fn revoke_device(
    pool: &PgPool,
    user_id: Uuid,
    target_session_id: Uuid,
) -> Result<(), ApiError> {
    let result = sqlx::query(
        "UPDATE sessions SET revoked_at = now(), revoke_reason = 'user_removed' WHERE user_id = $1 AND id = $2 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .bind(target_session_id)
    .execute(pool)
    .await?;

    if result.rows_affected() == 0 {
        return Err(ApiError::not_found(
            "session_not_found",
            "active device session not found",
        ));
    }
    Ok(())
}

/// Permanently delete the authenticated user's account, identities, sessions, synced records,
/// inbox messages, and entitlements; if billing orders exist, anonymize orders and retain a
/// deleted user tombstone for financial/audit compliance without retaining PII.
pub async fn delete_account(state: &AppState, user_id: Uuid) -> Result<i64, ApiError> {
    let rate_key = format!("rl:account:delete:{user_id}");
    let count = state
        .ephemeral
        .incr_with_ttl(&rate_key, 3600)
        .await
        .map_err(ApiError::internal)?;
    if count > 5 {
        return Err(ApiError::too_many_requests(
            "rate_limited",
            "请求过于频繁，请稍后再试",
        ));
    }

    // App Store Guideline 5.1.1(v): revoke any stored Sign in with Apple refresh_token
    // BEFORE opening the destructive DB transaction (never hold row locks across network I/O).
    let apple_identities = sqlx::query(
        r#"
        SELECT provider_meta, secret_ciphertext
        FROM identities
        WHERE user_id = $1 AND provider = 'apple'
        "#,
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await?;

    let mut apple_revoked: Option<bool> = None;
    for row in &apple_identities {
        let ciphertext: Option<Vec<u8>> = row.get("secret_ciphertext");
        let Some(blob) = ciphertext.filter(|b| !b.is_empty()) else {
            continue;
        };
        let meta: serde_json::Value = row.get("provider_meta");
        let client_id = meta
            .get("aud")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| state.apple.default_client_id());
        match state.apple.decrypt_refresh_token(&blob) {
            Ok(refresh_token) => match state
                .apple
                .revoke_refresh_token(&refresh_token, client_id)
                .await
            {
                Ok(ok) => {
                    apple_revoked = Some(apple_revoked.unwrap_or(true) && ok);
                }
                Err(err) => {
                    tracing::error!(user_id = %user_id, error = %err, "failed to revoke Sign in with Apple token during account deletion");
                    apple_revoked = Some(false);
                }
            },
            Err(err) => {
                tracing::error!(user_id = %user_id, error = %err, "failed to decrypt Apple refresh token during account deletion");
                apple_revoked = Some(false);
            }
        }
    }

    let mut tx = state.db.begin().await?;
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;

    let Some(status) = status else {
        return Err(ApiError::unauthorized(
            "session_revoked",
            "account does not exist",
        ));
    };
    if status != "active" {
        return Err(ApiError::forbidden(
            "account_disabled",
            format!("account is in '{status}' state"),
        ));
    }

    let now = Utc::now();
    let deleted_at_ms = now.timestamp_millis();

    // 1. Release all identities (wechat_weapp / wechat_union / email / phone / apple) for re-registration.
    sqlx::query("DELETE FROM identities WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

    // 2. Delete all sessions / refresh tokens so active JWTs and refresh tokens fail immediately.
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

    // 3. Delete all cloud sync entities and idempotency log.
    sqlx::query("DELETE FROM sync_records WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM sync_mutation_log WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

    // 4. Delete inbox direct messages & broadcast read records.
    sqlx::query("DELETE FROM user_messages WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM inbox_campaign_reads WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

    // 5. Delete user redemptions BEFORE entitlements (redemptions.entitlement_id has no ON DELETE CASCADE).
    sqlx::query("DELETE FROM redemptions WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

    // 6. Check for billing orders (billing_orders.entitlement_id & billing_webhook_events.order_id have no cascade).
    let has_orders: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM billing_orders WHERE user_id = $1)")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await?;

    if has_orders {
        sqlx::query(
            r#"
            UPDATE billing_orders
            SET entitlement_id = NULL,
                cashier_url = NULL,
                remark_code = NULL,
                status = CASE WHEN status IN ('pending', 'awaiting_approval') THEN 'expired' ELSE status END,
                updated_at = $2
            WHERE user_id = $1
            "#,
        )
        .bind(user_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query("DELETE FROM entitlements WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;

        sqlx::query(
            r#"
            UPDATE users
            SET nickname = '已注销用户',
                avatar_url = NULL,
                status = 'deleted',
                sync_seq = 0,
                deletion_requested_at = $2,
                updated_at = $2
            WHERE id = $1
            "#,
        )
        .bind(user_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query("DELETE FROM entitlements WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
    }

    sqlx::query(
        "INSERT INTO audit_log (user_id, actor, action, detail) VALUES ($1, $2, 'account_deleted', $3)",
    )
    .bind(user_id)
    .bind(format!("user:{user_id}"))
    .bind(json!({
        "deletedAt": deleted_at_ms,
        "retainedAnonymizedOrders": has_orders,
        "appleRevoked": apple_revoked,
    }))
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(deleted_at_ms)
}

#[cfg(test)]
mod tests {
    use super::{email_rate_bucket, is_weapp_dedupe_name, Platform};
    use crate::jwt::sha256_hex;

    #[test]
    fn email_rate_bucket_collapses_plus_aliases_and_gmail_dots() {
        // Plus-tags share. Gmail dots share. `a+1@gmail.com` is inbox "a";
        // `a.b@gmail.com` / `ab@gmail.com` are inbox "ab", a different mailbox.
        assert_eq!(
            email_rate_bucket("a+1@gmail.com"),
            email_rate_bucket("a+2@gmail.com")
        );
        assert_eq!(
            email_rate_bucket("a+1@gmail.com"),
            sha256_hex("a@gmail.com")
        );
        assert_eq!(
            email_rate_bucket("a.b@gmail.com"),
            email_rate_bucket("ab@gmail.com")
        );
        assert_eq!(
            email_rate_bucket("ab@gmail.com"),
            sha256_hex("ab@gmail.com")
        );
        assert_ne!(
            email_rate_bucket("a+1@gmail.com"),
            email_rate_bucket("ab@gmail.com")
        );
        assert_eq!(
            email_rate_bucket("a.b+tag@googlemail.com"),
            sha256_hex("ab@googlemail.com")
        );

        assert_eq!(
            email_rate_bucket("a+1@example.com"),
            email_rate_bucket("a@example.com")
        );
        assert_eq!(
            email_rate_bucket("a+1@example.com"),
            sha256_hex("a@example.com")
        );
        assert_ne!(
            email_rate_bucket("a+1@example.com"),
            email_rate_bucket("a.b@example.com")
        );
        assert_eq!(
            email_rate_bucket("a.b@example.com"),
            sha256_hex("a.b@example.com")
        );
    }

    #[test]
    fn weapp_dedupe_name_only_matches_specific_weapp_models() {
        assert!(is_weapp_dedupe_name(
            Platform::Weapp,
            "iPhone 15 Pro · 微信"
        ));
        assert!(is_weapp_dedupe_name(Platform::Weapp, "Pixel 9 · 微信"));
        assert!(!is_weapp_dedupe_name(Platform::Weapp, ""));
        assert!(!is_weapp_dedupe_name(Platform::Weapp, "微信小程序端"));
        assert!(!is_weapp_dedupe_name(Platform::Weapp, "微信小程序"));
        assert!(!is_weapp_dedupe_name(Platform::Ios, "iPhone · 象棋X App"));
        assert!(!is_weapp_dedupe_name(
            Platform::Android,
            "Android · 象棋X App"
        ));
        assert!(!is_weapp_dedupe_name(Platform::H5, "Windows 浏览器端"));
        assert!(!is_weapp_dedupe_name(
            Platform::DesktopMac,
            "桌面端 (zhang)"
        ));
    }

    #[test]
    fn refresh_grace_key_and_entry_roundtrip() {
        use super::{refresh_grace_key, RefreshGraceEntry};
        use xq_sync_proto::TokenPair;

        let hash = [0xab_u8; 32];
        let key = refresh_grace_key(&hash);
        assert!(key.starts_with("auth:refresh_grace:"));
        assert_eq!(key.len(), "auth:refresh_grace:".len() + 64);

        let entry = RefreshGraceEntry {
            device_id: "dev_abc".to_string(),
            pair: TokenPair {
                access_token: "acc".to_string(),
                refresh_token: "ref".to_string(),
                expires_in_sec: 3600,
                token_type: "Bearer".to_string(),
            },
        };
        let encoded = serde_json::to_string(&entry).unwrap();
        let decoded: RefreshGraceEntry = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.device_id, "dev_abc");
        assert_eq!(decoded.pair.access_token, "acc");
        assert_eq!(decoded.pair.refresh_token, "ref");
        assert_eq!(decoded.pair.expires_in_sec, 3600);
    }
}
