//! Commercial-grade Web Admin Console & `/v1/admin/*` management API.
//!
//! Security layers:
//! 1. Access mode gate (`public` | `loopback` | `disabled`) — returns `404` when disabled or
//!    when `loopback` mode rejects proxied public internet traffic.
//! 2. Redis brute-force lockout (`admin:fail:{ip}`: 5 failed attempts -> 30-minute IP freeze).
//! 3. Constant-time SHA-256 verification of high-entropy `XQS_ADMIN_TOKEN`, issuing short-lived
//!    opaque admin session tokens (`adm_<64_hex>`) stored as SHA-256 hashes in Redis.
//! 4. Parameterized `sqlx` queries + immutable `audit_log` entries on all login and write actions.

use std::collections::HashMap;
use std::net::IpAddr;

use axum::extract::{Path, Query, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Duration, NaiveDate, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;
use xq_sync_proto::{game_fingerprint, ProblemDetails};

use crate::config::Config;
use crate::error::ApiError;
use crate::routes::account::hash_redeem_code;
use crate::routes::content::{normalize_iccs_move, parse_pgn_batch, puzzle_fingerprint};
use crate::services::entitlements::load_effective_entitlement_pool;
use crate::state::AppState;

const ADMIN_LOCKOUT_THRESHOLD: i64 = 5;
const ADMIN_LOCKOUT_TTL_SEC: u64 = 1800;
const REDEEM_CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    let mut diff = 0u8;
    for (x, y) in ha.iter().zip(hb.iter()) {
        diff |= x ^ y;
    }
    diff == 0 && a.len() == b.len()
}

fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}

fn extract_client_ip(headers: &HeaderMap) -> String {
    if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let clean = real_ip.trim();
        if !clean.is_empty() {
            return clean.to_string();
        }
    }
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next() {
            let clean = first.trim();
            if !clean.is_empty() {
                return clean.to_string();
            }
        }
    }
    "127.0.0.1".to_string()
}

pub(crate) fn enforce_access_mode<'a>(
    headers: &HeaderMap,
    config: &'a Config,
) -> Result<(&'a str, String), ApiError> {
    if config.admin_access_mode == "disabled" {
        return Err(ApiError::not_found("not_found", "resource not found"));
    }
    let Some(admin_token) = config.admin_token.as_deref().map(str::trim) else {
        return Err(ApiError::not_found("not_found", "resource not found"));
    };
    if admin_token.len() < 16 {
        return Err(ApiError::not_found("not_found", "resource not found"));
    }

    let ip = extract_client_ip(headers);
    if config.admin_access_mode == "loopback" {
        let is_proxied =
            headers.contains_key("x-real-ip") || headers.contains_key("x-forwarded-for");
        if is_proxied && ip != "127.0.0.1" && ip != "::1" {
            return Err(ApiError::not_found("not_found", "resource not found"));
        }
    }
    Ok((admin_token, ip))
}

pub(crate) async fn write_audit_log(
    pool: &PgPool,
    user_id: Option<Uuid>,
    actor: &str,
    action: &str,
    ip: &str,
    mut detail: Value,
) {
    if let Some(obj) = detail.as_object_mut() {
        obj.insert("clientIp".to_string(), Value::String(ip.to_string()));
    }
    let valid_ip = ip.parse::<IpAddr>().ok().map(|a| a.to_string());
    let _ = sqlx::query(
        r#"
        INSERT INTO audit_log (user_id, actor, action, detail, ip)
        VALUES ($1, $2, $3, $4, NULLIF($5, '')::inet)
        "#,
    )
    .bind(user_id)
    .bind(actor)
    .bind(action)
    .bind(detail)
    .bind(valid_ip.unwrap_or_default())
    .execute(pool)
    .await;
}

async fn check_ip_not_locked(state: &AppState, ip: &str) -> Result<(), ApiError> {
    let fail_key = format!("admin:fail:{ip}");
    let fails = state
        .ephemeral
        .get(&fail_key)
        .await
        .ok()
        .flatten()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    if fails >= ADMIN_LOCKOUT_THRESHOLD {
        return Err(ApiError::too_many_requests(
            "admin_ip_locked",
            "管理端登录失败次数过多，当前 IP 已自动锁定 30 分钟",
        ));
    }
    Ok(())
}

async fn record_failed_attempt(state: &AppState, ip: &str, reason: &str) -> ApiError {
    let fail_key = format!("admin:fail:{ip}");
    let count = state
        .ephemeral
        .incr_with_ttl(&fail_key, ADMIN_LOCKOUT_TTL_SEC)
        .await
        .unwrap_or(1);
    write_audit_log(
        &state.db,
        None,
        "admin",
        "admin.login_failed",
        ip,
        json!({ "reason": reason, "failCount": count }),
    )
    .await;
    if count >= ADMIN_LOCKOUT_THRESHOLD {
        write_audit_log(
            &state.db,
            None,
            "admin",
            "admin.ip_locked",
            ip,
            json!({ "failCount": count, "lockoutSec": ADMIN_LOCKOUT_TTL_SEC }),
        )
        .await;
        ApiError::too_many_requests(
            "admin_ip_locked",
            "管理端连续验证失败 5 次，当前 IP 已锁定 30 分钟",
        )
    } else {
        let rem = ADMIN_LOCKOUT_THRESHOLD - count;
        ApiError::unauthorized(
            "invalid_admin_credentials",
            format!("管理员密钥无效或会话已过期（剩余尝试次数：{rem}）"),
        )
    }
}

pub(crate) async fn verify_admin_request(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<String, ApiError> {
    let (expected_token, ip) = enforce_access_mode(headers, &state.config)?;
    check_ip_not_locked(state, &ip).await?;

    let token_candidate = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .map(str::trim)
        .or_else(|| {
            headers
                .get("x-admin-token")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
        })
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::unauthorized("missing_admin_token", "缺少管理员认证凭据"))?;

    if token_candidate.starts_with("adm_") {
        let sess_key = format!("admin:sess:{}", sha256_hex(token_candidate));
        if state
            .ephemeral
            .get(&sess_key)
            .await
            .ok()
            .flatten()
            .is_some()
        {
            return Ok(ip);
        }
        return Err(ApiError::unauthorized(
            "admin_session_expired",
            "管理端会话已过期，请重新登录",
        ));
    }

    if constant_time_eq_str(token_candidate, expected_token) {
        let fail_key = format!("admin:fail:{ip}");
        let _ = state.ephemeral.del(&fail_key).await;
        return Ok(ip);
    }

    Err(record_failed_attempt(state, &ip, "bad_direct_token").await)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminLoginRequest {
    pub token: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminLoginResponse {
    pub session_token: String,
    pub expires_in_sec: u64,
    pub access_mode: String,
}

pub async fn admin_login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminLoginRequest>,
) -> Result<Json<AdminLoginResponse>, ApiError> {
    let (expected_token, ip) = enforce_access_mode(&headers, &state.config)?;
    check_ip_not_locked(&state, &ip).await?;

    let supplied = req.token.trim();
    if !constant_time_eq_str(supplied, expected_token) {
        return Err(record_failed_attempt(&state, &ip, "invalid_login_key").await);
    }

    let fail_key = format!("admin:fail:{ip}");
    let _ = state.ephemeral.del(&fail_key).await;

    let mut random_bytes = [0u8; 32];
    rand::thread_rng().fill(&mut random_bytes);
    let session_token = format!("adm_{}", hex::encode(random_bytes));
    let sess_key = format!("admin:sess:{}", sha256_hex(&session_token));
    let ttl = state.config.admin_session_ttl_sec;

    state
        .ephemeral
        .set_ex(&sess_key, &ip, ttl)
        .await
        .map_err(ApiError::internal)?;

    write_audit_log(
        &state.db,
        None,
        "admin",
        "admin.login_success",
        &ip,
        json!({ "ttlSec": ttl }),
    )
    .await;

    Ok(Json(AdminLoginResponse {
        session_token,
        expires_in_sec: ttl,
        access_mode: state.config.admin_access_mode.clone(),
    }))
}

pub async fn admin_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    if let Some(tok) = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .map(str::trim)
    {
        if tok.starts_with("adm_") {
            let sess_key = format!("admin:sess:{}", sha256_hex(tok));
            let _ = state.ephemeral.del(&sess_key).await;
        }
    }
    write_audit_log(&state.db, None, "admin", "admin.logout", &ip, json!({})).await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminSessionBreakdown {
    pub desktop: i64,
    pub weapp: i64,
    pub h5: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminOverviewResponse {
    pub total_users: i64,
    pub active_users: i64,
    pub banned_users: i64,
    pub active_members: i64,
    pub yearly_members: i64,
    pub lifetime_members: i64,
    pub expiring_soon_members: i64,
    pub paid_orders_count: i64,
    pub paid_amount_cents: i64,
    pub paid_amount_7d_cents: i64,
    pub awaiting_approval_orders: i64,
    pub pending_commissions_count: i64,
    pub pending_commissions_cents: i64,
    pub recent_anomalies_24h: i64,
    pub active_sessions: i64,
    pub session_breakdown: AdminSessionBreakdown,
    pub online_users_15m: i64,
    pub online_sessions_15m: i64,
    pub online_breakdown_15m: AdminSessionBreakdown,
    pub active_users_24h: i64,
    pub total_synced_games: i64,
    pub total_synced_records: i64,
    pub total_sync_storage_bytes: i64,
    pub total_redeem_codes: i64,
    pub used_redeem_codes: i64,
    pub published_packs: i64,
    pub published_daily_puzzles: i64,
    pub enabled_pool_puzzles: i64,
    pub access_mode: String,
    pub wx_configured: bool,
    pub smtp_configured: bool,
    pub features: xq_sync_proto::MetaFeatureFlags,
    pub server_time_ms: i64,
}

pub async fn get_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AdminOverviewResponse>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let now = Utc::now();

    let user_row = sqlx::query(
        r#"
        SELECT
            COUNT(*)::bigint AS total_users,
            COUNT(*) FILTER (WHERE status = 'active')::bigint AS active_users,
            COUNT(*) FILTER (WHERE status = 'banned')::bigint AS banned_users
        FROM users
        "#,
    )
    .fetch_one(&state.db)
    .await?;

    let expiring_soon_cutoff = now + chrono::Duration::days(7);
    let member_row = sqlx::query(
        r#"
        WITH active_ent AS (
            SELECT
                user_id,
                BOOL_OR(plan_code = 'member_yearly') AS has_yearly,
                BOOL_OR(ends_at IS NULL) AS is_lifetime,
                MAX(ends_at) AS max_ends_at
            FROM entitlements
            WHERE plan_code <> 'free' AND (ends_at IS NULL OR ends_at > $1)
            GROUP BY user_id
        )
        SELECT
            COUNT(*)::bigint AS active_members,
            COUNT(*) FILTER (WHERE has_yearly)::bigint AS yearly_members,
            COUNT(*) FILTER (WHERE is_lifetime)::bigint AS lifetime_members,
            COUNT(*) FILTER (WHERE NOT is_lifetime AND max_ends_at <= $2)::bigint AS expiring_soon_members
        FROM active_ent
        "#,
    )
    .bind(now)
    .bind(expiring_soon_cutoff)
    .fetch_one(&state.db)
    .await?;
    let active_members: i64 = member_row.get("active_members");
    let yearly_members: i64 = member_row.get("yearly_members");
    let lifetime_members: i64 = member_row.get("lifetime_members");
    let expiring_soon_members: i64 = member_row.get("expiring_soon_members");

    let seven_days_ago = now - chrono::Duration::days(7);
    let billing_row = sqlx::query(
        r#"
        SELECT
            COUNT(*) FILTER (WHERE status = 'paid')::bigint AS paid_orders_count,
            COALESCE(SUM(amount_cents) FILTER (WHERE status = 'paid'), 0)::bigint AS paid_amount_cents,
            COALESCE(SUM(amount_cents) FILTER (WHERE status = 'paid' AND COALESCE(paid_at, created_at) >= $1), 0)::bigint AS paid_amount_7d_cents,
            COUNT(*) FILTER (WHERE status = 'awaiting_approval')::bigint AS awaiting_approval_orders
        FROM billing_orders
        "#,
    )
    .bind(seven_days_ago)
    .fetch_one(&state.db)
    .await
    .ok();
    let paid_orders_count: i64 = billing_row
        .as_ref()
        .map(|r| r.get("paid_orders_count"))
        .unwrap_or(0);
    let paid_amount_cents: i64 = billing_row
        .as_ref()
        .map(|r| r.get("paid_amount_cents"))
        .unwrap_or(0);
    let paid_amount_7d_cents: i64 = billing_row
        .as_ref()
        .map(|r| r.get("paid_amount_7d_cents"))
        .unwrap_or(0);
    let awaiting_approval_orders: i64 = billing_row
        .as_ref()
        .map(|r| r.get("awaiting_approval_orders"))
        .unwrap_or(0);

    let commission_row = sqlx::query(
        r#"
        SELECT
            COUNT(*) FILTER (WHERE status = 'pending')::bigint AS pending_count,
            COALESCE(SUM(commission_cents) FILTER (WHERE status = 'pending'), 0)::bigint AS pending_cents
        FROM affiliate_commissions
        "#,
    )
    .fetch_one(&state.db)
    .await
    .ok();
    let pending_commissions_count: i64 = commission_row
        .as_ref()
        .map(|r| r.get("pending_count"))
        .unwrap_or(0);
    let pending_commissions_cents: i64 = commission_row
        .as_ref()
        .map(|r| r.get("pending_cents"))
        .unwrap_or(0);

    let anomalies_24h_cutoff = now - chrono::Duration::hours(24);
    let recent_anomalies_24h: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)::bigint
        FROM audit_log
        WHERE created_at >= $1
          AND (
              LOWER(action) LIKE '%failed%'
              OR LOWER(action) LIKE '%locked%'
              OR LOWER(action) LIKE '%brute%'
              OR LOWER(action) LIKE '%denied%'
              OR LOWER(action) LIKE '%invalid%'
          )
        "#,
    )
    .bind(anomalies_24h_cutoff)
    .fetch_one(&state.db)
    .await
    .unwrap_or(0);

    let sync_row = sqlx::query(
        r#"
        SELECT
            COUNT(*) FILTER (WHERE entity_type = 'game' AND NOT deleted)::bigint AS games_cnt,
            COUNT(*) FILTER (WHERE NOT deleted)::bigint AS records_cnt,
            COALESCE(SUM(payload_bytes) FILTER (WHERE NOT deleted), 0)::bigint AS total_bytes
        FROM sync_records
        "#,
    )
    .fetch_one(&state.db)
    .await?;

    let online_cutoff = now - chrono::Duration::minutes(15);
    let active_24h_cutoff = now - chrono::Duration::hours(24);
    let session_row = sqlx::query(
        r#"
        SELECT
            COUNT(*)::bigint AS active_sessions,
            COUNT(*) FILTER (WHERE platform IN ('desktop-mac', 'desktop-win', 'desktop-linux'))::bigint AS desktop,
            COUNT(*) FILTER (WHERE platform = 'weapp')::bigint AS weapp,
            COUNT(*) FILTER (WHERE platform IN ('h5', 'ios', 'android'))::bigint AS h5,
            COUNT(DISTINCT user_id) FILTER (WHERE last_seen_at >= $2)::bigint AS online_users_15m,
            COUNT(*) FILTER (WHERE last_seen_at >= $2)::bigint AS online_sessions_15m,
            COUNT(*) FILTER (WHERE last_seen_at >= $2 AND platform IN ('desktop-mac', 'desktop-win', 'desktop-linux'))::bigint AS online_desktop_15m,
            COUNT(*) FILTER (WHERE last_seen_at >= $2 AND platform = 'weapp')::bigint AS online_weapp_15m,
            COUNT(*) FILTER (WHERE last_seen_at >= $2 AND platform IN ('h5', 'ios', 'android'))::bigint AS online_h5_15m,
            COUNT(DISTINCT user_id) FILTER (WHERE last_seen_at >= $3)::bigint AS active_users_24h
        FROM sessions
        WHERE revoked_at IS NULL AND expires_at > $1
        "#,
    )
    .bind(now)
    .bind(online_cutoff)
    .bind(active_24h_cutoff)
    .fetch_one(&state.db)
    .await?;

    let code_row = sqlx::query(
        r#"
        SELECT
            COALESCE(SUM(CASE WHEN revoked_at IS NULL THEN max_uses ELSE used_count END), 0)::bigint AS total_codes,
            COALESCE(SUM(used_count), 0)::bigint AS used_codes
        FROM redeem_codes
        "#,
    )
    .fetch_one(&state.db)
    .await?;

    let published_packs: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM content_packs WHERE status = 'published'")
            .fetch_one(&state.db)
            .await
            .unwrap_or(0);

    let published_daily_puzzles: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM daily_puzzles WHERE status = 'published'")
            .fetch_one(&state.db)
            .await
            .unwrap_or(0);

    let enabled_pool_puzzles: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM puzzle_pool WHERE enabled = true")
            .fetch_one(&state.db)
            .await
            .unwrap_or(0);

    Ok(Json(AdminOverviewResponse {
        total_users: user_row.get("total_users"),
        active_users: user_row.get("active_users"),
        banned_users: user_row.get("banned_users"),
        active_members,
        yearly_members,
        lifetime_members,
        expiring_soon_members,
        paid_orders_count,
        paid_amount_cents,
        paid_amount_7d_cents,
        awaiting_approval_orders,
        pending_commissions_count,
        pending_commissions_cents,
        recent_anomalies_24h,
        active_sessions: session_row.get("active_sessions"),
        session_breakdown: AdminSessionBreakdown {
            desktop: session_row.get("desktop"),
            weapp: session_row.get("weapp"),
            h5: session_row.get("h5"),
        },
        online_users_15m: session_row.get("online_users_15m"),
        online_sessions_15m: session_row.get("online_sessions_15m"),
        online_breakdown_15m: AdminSessionBreakdown {
            desktop: session_row.get("online_desktop_15m"),
            weapp: session_row.get("online_weapp_15m"),
            h5: session_row.get("online_h5_15m"),
        },
        active_users_24h: session_row.get("active_users_24h"),
        total_synced_games: sync_row.get("games_cnt"),
        total_synced_records: sync_row.get("records_cnt"),
        total_sync_storage_bytes: sync_row.get("total_bytes"),
        total_redeem_codes: code_row.get("total_codes"),
        used_redeem_codes: code_row.get("used_codes"),
        published_packs,
        published_daily_puzzles,
        enabled_pool_puzzles,
        access_mode: state.config.admin_access_mode.clone(),
        wx_configured: state.config.wx_appid.is_some() && state.config.wx_secret.is_some(),
        smtp_configured: state.config.smtp_host.is_some() && state.config.smtp_user.is_some(),
        features: state.config.features.clone(),
        server_time_ms: now.timestamp_millis(),
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminUsersQuery {
    pub q: Option<String>,
    pub status: Option<String>,
    pub plan: Option<String>,
    pub sort: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminIdentityDto {
    pub provider: String,
    pub provider_uid: String,
    pub last_used_at: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminUserSummaryDto {
    pub user_id: Uuid,
    pub nickname: String,
    pub status: String,
    pub sync_seq: i64,
    pub created_at: i64,
    pub updated_at: i64,
    pub plan_code: String,
    pub plan_expires_at: Option<i64>,
    pub credits_balance: i64,
    pub synced_games_count: i64,
    pub total_sync_bytes: i64,
    pub active_devices_count: i64,
    pub identities: Vec<AdminIdentityDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminUsersStatsDto {
    pub total_users: i64,
    pub active_members: i64,
    pub yearly_members: i64,
    pub lifetime_members: i64,
    pub expiring_soon_members: i64,
    pub banned_users: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminUsersListResponse {
    pub total: i64,
    pub stats: AdminUsersStatsDto,
    pub users: Vec<AdminUserSummaryDto>,
}

pub async fn list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AdminUsersQuery>,
) -> Result<Json<AdminUsersListResponse>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let now = Utc::now();
    let expiring_cutoff = now + Duration::days(7);
    let q = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{s}%"));
    let status_filter = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let plan_filter = query
        .plan
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let order_by_sql = match query.sort.as_deref().map(str::trim) {
        Some("expires_asc") => "ORDER BY member_expires_at ASC NULLS LAST, u.created_at DESC",
        Some("games_desc") => "ORDER BY synced_games_count DESC, u.created_at DESC",
        Some("devices_desc") => "ORDER BY active_devices_count DESC, u.created_at DESC",
        _ => "ORDER BY u.created_at DESC",
    };
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);

    let stats_row = sqlx::query(
        r#"
        SELECT
            COUNT(*)::bigint AS total_users,
            COUNT(*) FILTER (WHERE u.status = 'banned')::bigint AS banned_users,
            COUNT(*) FILTER (
                WHERE EXISTS (
                    SELECT 1 FROM entitlements e
                    WHERE e.user_id = u.id AND e.plan_code <> 'free' AND (e.ends_at IS NULL OR e.ends_at > $1)
                )
            )::bigint AS active_members,
            COUNT(*) FILTER (
                WHERE EXISTS (
                    SELECT 1 FROM entitlements e
                    WHERE e.user_id = u.id AND e.plan_code = 'member_yearly' AND (e.ends_at IS NULL OR e.ends_at > $1)
                )
            )::bigint AS yearly_members,
            COUNT(*) FILTER (
                WHERE EXISTS (
                    SELECT 1 FROM entitlements e
                    WHERE e.user_id = u.id AND e.plan_code <> 'free' AND e.ends_at IS NULL
                )
            )::bigint AS lifetime_members,
            COUNT(*) FILTER (
                WHERE NOT EXISTS (
                    SELECT 1 FROM entitlements e
                    WHERE e.user_id = u.id AND e.plan_code <> 'free' AND e.ends_at IS NULL
                )
                AND (
                    SELECT MAX(e.ends_at) FROM entitlements e
                    WHERE e.user_id = u.id AND e.plan_code <> 'free' AND e.ends_at > $1
                ) <= $2
            )::bigint AS expiring_soon_members
        FROM users u
        "#,
    )
    .bind(now)
    .bind(expiring_cutoff)
    .fetch_one(&state.db)
    .await?;

    let stats = AdminUsersStatsDto {
        total_users: stats_row.get("total_users"),
        active_members: stats_row.get("active_members"),
        yearly_members: stats_row.get("yearly_members"),
        lifetime_members: stats_row.get("lifetime_members"),
        expiring_soon_members: stats_row.get("expiring_soon_members"),
        banned_users: stats_row.get("banned_users"),
    };

    let plan_where_clause = r#"
        ($3::text IS NULL
          OR ($3 = 'member' AND EXISTS (
              SELECT 1 FROM entitlements e
              WHERE e.user_id = u.id AND e.plan_code <> 'free' AND (e.ends_at IS NULL OR e.ends_at > $4)
          ))
          OR ($3 = 'member_only'
              AND EXISTS (
                  SELECT 1 FROM entitlements e
                  WHERE e.user_id = u.id AND e.plan_code = 'member' AND (e.ends_at IS NULL OR e.ends_at > $4)
              )
              AND NOT EXISTS (
                  SELECT 1 FROM entitlements e
                  WHERE e.user_id = u.id AND e.plan_code = 'member_yearly' AND (e.ends_at IS NULL OR e.ends_at > $4)
              ))
          OR ($3 = 'member_yearly' AND EXISTS (
              SELECT 1 FROM entitlements e
              WHERE e.user_id = u.id AND e.plan_code = 'member_yearly' AND (e.ends_at IS NULL OR e.ends_at > $4)
          ))
          OR ($3 = 'lifetime' AND EXISTS (
              SELECT 1 FROM entitlements e
              WHERE e.user_id = u.id AND e.plan_code <> 'free' AND e.ends_at IS NULL
          ))
          OR ($3 = 'expiring_soon'
              AND NOT EXISTS (
                  SELECT 1 FROM entitlements e
                  WHERE e.user_id = u.id AND e.plan_code <> 'free' AND e.ends_at IS NULL
              )
              AND (
                  SELECT MAX(e.ends_at) FROM entitlements e
                  WHERE e.user_id = u.id AND e.plan_code <> 'free' AND e.ends_at > $4
              ) <= $5)
          OR ($3 = 'free' AND NOT EXISTS (
              SELECT 1 FROM entitlements e
              WHERE e.user_id = u.id AND e.plan_code <> 'free' AND (e.ends_at IS NULL OR e.ends_at > $4)
          ))
        )
    "#;

    let count_sql = format!(
        r#"
        SELECT COUNT(*)::bigint
        FROM users u
        WHERE ($1::text IS NULL OR u.nickname ILIKE $1 OR u.id::text ILIKE $1
               OR EXISTS (SELECT 1 FROM identities i WHERE i.user_id = u.id AND i.provider_uid ILIKE $1))
          AND ($2::text IS NULL OR u.status = $2)
          AND {plan_where_clause}
        "#
    );

    let total: i64 = sqlx::query_scalar(&count_sql)
        .bind(q.as_deref())
        .bind(status_filter)
        .bind(plan_filter)
        .bind(now)
        .bind(expiring_cutoff)
        .fetch_one(&state.db)
        .await?;

    let list_sql = format!(
        r#"
        SELECT
            u.id,
            u.nickname,
            u.status,
            u.sync_seq,
            u.created_at,
            u.updated_at,
            CASE
                WHEN EXISTS (
                    SELECT 1 FROM entitlements e
                    WHERE e.user_id = u.id AND e.plan_code <> 'free' AND e.ends_at IS NULL
                ) THEN NULL
                ELSE (
                    SELECT MAX(e.ends_at)
                    FROM entitlements e
                    WHERE e.user_id = u.id AND e.plan_code <> 'free' AND e.ends_at > $4
                )
            END AS member_expires_at,
            EXISTS (
                SELECT 1
                FROM entitlements e
                WHERE e.user_id = u.id AND e.plan_code = 'member_yearly' AND (e.ends_at IS NULL OR e.ends_at > $4)
            ) AS is_yearly_member,
            EXISTS (
                SELECT 1
                FROM entitlements e
                WHERE e.user_id = u.id AND e.plan_code <> 'free' AND (e.ends_at IS NULL OR e.ends_at > $4)
            ) AS is_member,
            COALESCE(
                (SELECT w.balance FROM user_credit_wallets w WHERE w.user_id = u.id),
                0
            )::bigint AS credits_balance,
            (
                SELECT COUNT(*)::bigint
                FROM sync_records sr
                WHERE sr.user_id = u.id AND sr.entity_type = 'game' AND NOT sr.deleted
            ) AS synced_games_count,
            (
                SELECT COALESCE(SUM(sr.payload_bytes), 0)::bigint
                FROM sync_records sr
                WHERE sr.user_id = u.id AND NOT sr.deleted
            ) AS total_sync_bytes,
            (
                SELECT COUNT(*)::bigint
                FROM sessions s
                WHERE s.user_id = u.id AND s.revoked_at IS NULL AND s.expires_at > $4
            ) AS active_devices_count
        FROM users u
        WHERE ($1::text IS NULL OR u.nickname ILIKE $1 OR u.id::text ILIKE $1
               OR EXISTS (SELECT 1 FROM identities i WHERE i.user_id = u.id AND i.provider_uid ILIKE $1))
          AND ($2::text IS NULL OR u.status = $2)
          AND {plan_where_clause}
        {order_by_sql}
        LIMIT $6 OFFSET $7
        "#
    );

    let rows = sqlx::query(&list_sql)
        .bind(q.as_deref())
        .bind(status_filter)
        .bind(plan_filter)
        .bind(now)
        .bind(expiring_cutoff)
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.db)
        .await?;

    let user_ids: Vec<Uuid> = rows.iter().map(|r| r.get::<Uuid, _>("id")).collect();
    let mut identities_map: HashMap<Uuid, Vec<AdminIdentityDto>> = HashMap::new();
    if !user_ids.is_empty() {
        let id_rows = sqlx::query(
            "SELECT user_id, provider, provider_uid, last_used_at FROM identities WHERE user_id = ANY($1) ORDER BY created_at ASC",
        )
        .bind(&user_ids)
        .fetch_all(&state.db)
        .await?;

        for r in id_rows {
            let uid: Uuid = r.get("user_id");
            let last: Option<DateTime<Utc>> = r.get("last_used_at");
            identities_map
                .entry(uid)
                .or_default()
                .push(AdminIdentityDto {
                    provider: r.get("provider"),
                    provider_uid: r.get("provider_uid"),
                    last_used_at: last.map(|dt| dt.timestamp_millis()),
                });
        }
    }

    let mut users = Vec::with_capacity(rows.len());
    for row in rows {
        let uid: Uuid = row.get("id");
        let is_yearly_member: bool = row.get("is_yearly_member");
        let is_member: bool = row.get("is_member");
        let member_expires_at: Option<DateTime<Utc>> = row.get("member_expires_at");
        let created_at: DateTime<Utc> = row.get("created_at");
        let updated_at: DateTime<Utc> = row.get("updated_at");

        users.push(AdminUserSummaryDto {
            user_id: uid,
            nickname: row.get("nickname"),
            status: row.get("status"),
            sync_seq: row.get("sync_seq"),
            created_at: created_at.timestamp_millis(),
            updated_at: updated_at.timestamp_millis(),
            plan_code: if is_yearly_member {
                "member_yearly".to_string()
            } else if is_member {
                "member".to_string()
            } else {
                "free".to_string()
            },
            plan_expires_at: member_expires_at.map(|dt| dt.timestamp_millis()),
            credits_balance: row.get("credits_balance"),
            synced_games_count: row.get("synced_games_count"),
            total_sync_bytes: row.get("total_sync_bytes"),
            active_devices_count: row.get("active_devices_count"),
            identities: identities_map.remove(&uid).unwrap_or_default(),
        });
    }

    Ok(Json(AdminUsersListResponse {
        total,
        stats,
        users,
    }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminEntitlementRowDto {
    pub id: Uuid,
    pub plan_code: String,
    pub source: String,
    pub source_ref: Option<String>,
    pub starts_at: i64,
    pub ends_at: Option<i64>,
    pub created_at: i64,
    pub active: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminSessionRowDto {
    pub session_id: Uuid,
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub app_version: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub expires_at: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminUserDetailResponse {
    pub user: AdminUserSummaryDto,
    pub entitlements: Vec<AdminEntitlementRowDto>,
    pub sessions: Vec<AdminSessionRowDto>,
    pub entity_counts: Value,
}

pub async fn get_user_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> Result<Json<AdminUserDetailResponse>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let now = Utc::now();

    let u_row = sqlx::query(
        "SELECT id, nickname, status, sync_seq, created_at, updated_at FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("user_not_found", "用户不存在"))?;

    let eff = load_effective_entitlement_pool(&state.db, user_id, now).await?;

    let id_rows = sqlx::query(
        "SELECT provider, provider_uid, last_used_at FROM identities WHERE user_id = $1 ORDER BY created_at ASC",
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await?;

    let identities = id_rows
        .into_iter()
        .map(|r| {
            let last: Option<DateTime<Utc>> = r.get("last_used_at");
            AdminIdentityDto {
                provider: r.get("provider"),
                provider_uid: r.get("provider_uid"),
                last_used_at: last.map(|dt| dt.timestamp_millis()),
            }
        })
        .collect();

    let ent_rows = sqlx::query(
        r#"
        SELECT id, plan_code, source, source_ref, starts_at, ends_at, created_at
        FROM entitlements
        WHERE user_id = $1
        ORDER BY created_at DESC
        "#,
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await?;

    let entitlements = ent_rows
        .into_iter()
        .map(|r| {
            let starts: DateTime<Utc> = r.get("starts_at");
            let ends: Option<DateTime<Utc>> = r.get("ends_at");
            let created: DateTime<Utc> = r.get("created_at");
            let active = starts <= now && ends.map(|e| e > now).unwrap_or(true);
            AdminEntitlementRowDto {
                id: r.get("id"),
                plan_code: r.get("plan_code"),
                source: r.get("source"),
                source_ref: r.get("source_ref"),
                starts_at: starts.timestamp_millis(),
                ends_at: ends.map(|dt| dt.timestamp_millis()),
                created_at: created.timestamp_millis(),
                active,
            }
        })
        .collect();

    let sess_rows = sqlx::query(
        r#"
        SELECT id, device_id, device_name, platform, app_version, created_at, last_seen_at, expires_at
        FROM sessions
        WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2
        ORDER BY last_seen_at DESC
        "#,
    )
    .bind(user_id)
    .bind(now)
    .fetch_all(&state.db)
    .await?;

    let sessions: Vec<AdminSessionRowDto> = sess_rows
        .into_iter()
        .map(|r| {
            let created: DateTime<Utc> = r.get("created_at");
            let seen: DateTime<Utc> = r.get("last_seen_at");
            let exp: DateTime<Utc> = r.get("expires_at");
            AdminSessionRowDto {
                session_id: r.get("id"),
                device_id: r.get("device_id"),
                device_name: r.get("device_name"),
                platform: r.get("platform"),
                app_version: r.get("app_version"),
                created_at: created.timestamp_millis(),
                last_seen_at: seen.timestamp_millis(),
                expires_at: exp.timestamp_millis(),
            }
        })
        .collect();

    let count_rows = sqlx::query(
        r#"
        SELECT entity_type, COUNT(*)::bigint AS cnt, COALESCE(SUM(payload_bytes), 0)::bigint AS bytes
        FROM sync_records
        WHERE user_id = $1 AND NOT deleted
        GROUP BY entity_type
        "#,
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await?;

    let mut entity_map = serde_json::Map::new();
    let mut synced_games_count = 0i64;
    let mut total_sync_bytes = 0i64;
    for r in count_rows {
        let et: String = r.get("entity_type");
        let cnt: i64 = r.get("cnt");
        let b: i64 = r.get("bytes");
        if et == "game" {
            synced_games_count = cnt;
        }
        total_sync_bytes += b;
        entity_map.insert(et, json!({ "count": cnt, "bytes": b }));
    }

    let credits_balance: i64 = sqlx::query_scalar(
        "SELECT COALESCE(balance, 0)::bigint FROM user_credit_wallets WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(&state.db)
    .await?
    .unwrap_or(0);

    let created_at: DateTime<Utc> = u_row.get("created_at");
    let updated_at: DateTime<Utc> = u_row.get("updated_at");

    let user = AdminUserSummaryDto {
        user_id,
        nickname: u_row.get("nickname"),
        status: u_row.get("status"),
        sync_seq: u_row.get("sync_seq"),
        created_at: created_at.timestamp_millis(),
        updated_at: updated_at.timestamp_millis(),
        plan_code: eff.plan_code,
        plan_expires_at: eff.expires_at.map(|dt| dt.timestamp_millis()),
        credits_balance,
        synced_games_count,
        total_sync_bytes,
        active_devices_count: sessions.len() as i64,
        identities,
    };

    Ok(Json(AdminUserDetailResponse {
        user,
        entitlements,
        sessions,
        entity_counts: Value::Object(entity_map),
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminPatchUserRequest {
    pub status: Option<String>,
    pub nickname: Option<String>,
}

pub async fn patch_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
    Json(req): Json<AdminPatchUserRequest>,
) -> Result<Json<Value>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let mut tx = state.db.begin().await?;

    if let Some(ref status) = req.status {
        if !matches!(status.as_str(), "active" | "banned") {
            return Err(ApiError::bad_request(
                "invalid_status",
                "status 仅支持 active 或 banned",
            ));
        }
        let n = sqlx::query("UPDATE users SET status = $1, updated_at = now() WHERE id = $2")
            .bind(status)
            .bind(user_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(ApiError::not_found("user_not_found", "用户不存在"));
        }
        if status == "banned" {
            sqlx::query(
                "UPDATE sessions SET revoked_at = now(), revoke_reason = 'admin_banned' WHERE user_id = $1 AND revoked_at IS NULL",
            )
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        }
    }

    if let Some(ref nick) = req.nickname {
        let clean = nick.trim();
        if !clean.is_empty() && clean.chars().count() <= 32 {
            sqlx::query("UPDATE users SET nickname = $1, updated_at = now() WHERE id = $2")
                .bind(clean)
                .bind(user_id)
                .execute(&mut *tx)
                .await?;
        }
    }

    tx.commit().await?;
    let audit_action = match req.status.as_deref() {
        Some("banned") => "user.banned",
        Some("active") => "user.unbanned",
        _ => "user.profile_updated",
    };
    write_audit_log(
        &state.db,
        Some(user_id),
        "admin",
        audit_action,
        &ip,
        json!({ "status": req.status, "nickname": req.nickname }),
    )
    .await;

    Ok(Json(json!({ "ok": true, "userId": user_id })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminGrantEntitlementRequest {
    pub plan_code: Option<String>,
    /// `None` 表示永久有效（终身会员）；`Some(days)` 需在 1 ~ 36500 天之间。
    pub duration_days: Option<i64>,
    pub note: Option<String>,
}

pub async fn grant_user_entitlement(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
    Json(req): Json<AdminGrantEntitlementRequest>,
) -> Result<Json<AdminEntitlementRowDto>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let plan_code = req
        .plan_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("member")
        .to_string();
    if !matches!(plan_code.as_str(), "member" | "member_yearly") {
        return Err(ApiError::bad_request(
            "invalid_plan_code",
            "仅支持赠送 member（Pro 月/季卡）或 member_yearly（Pro 年卡/终身）方案",
        ));
    }
    if let Some(days) = req.duration_days {
        if days <= 0 || days > 36_500 {
            return Err(ApiError::bad_request(
                "invalid_duration",
                "会员天数需在 1 ~ 36500 天之间",
            ));
        }
    }

    let now = Utc::now();
    let mut tx = state.db.begin().await?;

    let exists: Option<i32> = sqlx::query_scalar("SELECT 1 FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
    if exists.is_none() {
        return Err(ApiError::not_found("user_not_found", "用户不存在"));
    }

    let plan_exists: Option<i32> = sqlx::query_scalar("SELECT 1 FROM plans WHERE code = $1")
        .bind(&plan_code)
        .fetch_optional(&mut *tx)
        .await?;
    if plan_exists.is_none() {
        return Err(ApiError::bad_request(
            "plan_not_found",
            "目标会员方案未配置",
        ));
    }

    // 防止对已拥有同档或更高档永久会员的用户重复叠加
    let already_lifetime: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS (
            SELECT 1 FROM entitlements
            WHERE user_id = $1
              AND ends_at IS NULL
              AND (plan_code = 'member_yearly' OR plan_code = $2)
        )
        "#,
    )
    .bind(user_id)
    .bind(&plan_code)
    .fetch_one(&mut *tx)
    .await?;
    if already_lifetime {
        return Err(ApiError::conflict(
            "already_lifetime_member",
            "该用户已拥有永久会员权益，无需重复延期",
        ));
    }

    let mut carryover_days: i64 = 0;
    let ends_at: Option<DateTime<Utc>> = if let Some(days) = req.duration_days {
        let current_max_end: Option<DateTime<Utc>> = sqlx::query_scalar(
            r#"
            SELECT MAX(ends_at)
            FROM entitlements
            WHERE user_id = $1 AND plan_code = $2 AND ends_at > $3
            "#,
        )
        .bind(user_id)
        .bind(&plan_code)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;

        let base_start = if let Some(existing_end) = current_max_end {
            existing_end
        } else if plan_code == "member_yearly" {
            // 从普通 Pro 升级到年卡时，与支付/兑换码保持一致：按 50% 折算剩余天数
            let member_max_end: Option<DateTime<Utc>> = sqlx::query_scalar(
                r#"
                SELECT MAX(ends_at)
                FROM entitlements
                WHERE user_id = $1 AND plan_code = 'member' AND ends_at > $2
                "#,
            )
            .bind(user_id)
            .bind(now)
            .fetch_one(&mut *tx)
            .await?;
            if let Some(m_end) = member_max_end {
                let half = (m_end - now) / 2;
                carryover_days = half.num_days();
                now + half
            } else {
                now
            }
        } else {
            now
        };
        Some(base_start + Duration::days(days))
    } else {
        None
    };

    let note = req
        .note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let ent_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO entitlements (user_id, plan_code, source, source_ref, starts_at, ends_at)
        VALUES ($1, $2, 'admin', $3, $4, $5)
        RETURNING id
        "#,
    )
    .bind(user_id)
    .bind(&plan_code)
    .bind(note.as_deref())
    .bind(now)
    .bind(ends_at)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;

    let dedupe = format!("activated:admin:{ent_id}");
    crate::services::messages::notify_membership_activated(
        &state.db,
        user_id,
        &plan_code,
        ends_at,
        "管理员赠送",
        Some(&dedupe),
    )
    .await;

    write_audit_log(
        &state.db,
        Some(user_id),
        "admin",
        "entitlement.granted",
        &ip,
        json!({
            "entitlementId": ent_id,
            "planCode": plan_code,
            "durationDays": req.duration_days,
            "lifetime": ends_at.is_none(),
            "carryoverDays": carryover_days,
            "endsAt": ends_at.map(|dt| dt.timestamp_millis()),
            "note": note,
        }),
    )
    .await;

    Ok(Json(AdminEntitlementRowDto {
        id: ent_id,
        plan_code,
        source: "admin".to_string(),
        source_ref: note,
        starts_at: now.timestamp_millis(),
        ends_at: ends_at.map(|dt| dt.timestamp_millis()),
        created_at: now.timestamp_millis(),
        active: true,
    }))
}

pub async fn revoke_user_entitlement(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((user_id, entitlement_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let n = sqlx::query("UPDATE entitlements SET ends_at = now() WHERE id = $1 AND user_id = $2")
        .bind(entitlement_id)
        .bind(user_id)
        .execute(&state.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found(
            "entitlement_not_found",
            "权益记录不存在",
        ));
    }

    write_audit_log(
        &state.db,
        Some(user_id),
        "admin",
        "entitlement.revoked",
        &ip,
        json!({ "entitlementId": entitlement_id }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn revoke_user_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((user_id, session_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let n = sqlx::query(
        "UPDATE sessions SET revoked_at = now(), revoke_reason = 'admin_revoked' WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(session_id)
    .bind(user_id)
    .execute(&state.db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found(
            "session_not_found",
            "在线会话不存在或已下线",
        ));
    }

    write_audit_log(
        &state.db,
        Some(user_id),
        "admin",
        "session.kicked",
        &ip,
        json!({ "sessionId": session_id }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminRedeemCodesQuery {
    pub batch: Option<String>,
    pub status: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminRedeemCodeRowDto {
    pub id: Uuid,
    pub batch: String,
    pub plan_code: String,
    pub duration_days: i32,
    pub max_uses: i32,
    pub used_count: i32,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminRedemptionRowDto {
    pub id: Uuid,
    pub code_id: Uuid,
    pub batch: String,
    pub plan_code: String,
    pub duration_days: i32,
    pub user_id: Uuid,
    pub nickname: String,
    pub redeemed_at: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminRedeemBatchSummaryDto {
    pub batch: String,
    pub plan_code: String,
    pub duration_days: i32,
    pub code_count: i64,
    pub unused_count: i64,
    pub revoked_count: i64,
    pub expired_count: i64,
    pub total_used: i64,
    pub total_capacity: i64,
    pub active_capacity: i64,
    pub rate_percent: f64,
    pub latest_created_at: i64,
    pub expires_at: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminRedeemCodesListResponse {
    pub total: i64,
    pub codes: Vec<AdminRedeemCodeRowDto>,
    pub redemptions: Vec<AdminRedemptionRowDto>,
    pub batches: Vec<AdminRedeemBatchSummaryDto>,
}

pub async fn list_redeem_codes(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AdminRedeemCodesQuery>,
) -> Result<Json<AdminRedeemCodesListResponse>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let batch_filter = query
        .batch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let status_filter = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all")
        .unwrap_or("all");
    let limit = query.limit.unwrap_or(100).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);
    let now = Utc::now();

    let total: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)::bigint
        FROM redeem_codes
        WHERE ($1::text IS NULL OR batch = $1)
          AND (
            $2 = 'all'
            OR ($2 = 'active' AND revoked_at IS NULL AND used_count < max_uses AND (expires_at IS NULL OR expires_at > $3))
            OR ($2 = 'unused' AND revoked_at IS NULL AND used_count = 0 AND (expires_at IS NULL OR expires_at > $3))
            OR ($2 = 'exhausted' AND used_count >= max_uses)
            OR ($2 = 'expired' AND revoked_at IS NULL AND used_count < max_uses AND expires_at IS NOT NULL AND expires_at <= $3)
            OR ($2 = 'revoked' AND revoked_at IS NOT NULL)
          )
        "#,
    )
    .bind(batch_filter)
    .bind(status_filter)
    .bind(now)
    .fetch_one(&state.db)
    .await?;

    let code_rows = sqlx::query(
        r#"
        SELECT id, batch, plan_code, duration_days, max_uses, used_count, expires_at, revoked_at, created_at
        FROM redeem_codes
        WHERE ($1::text IS NULL OR batch = $1)
          AND (
            $2 = 'all'
            OR ($2 = 'active' AND revoked_at IS NULL AND used_count < max_uses AND (expires_at IS NULL OR expires_at > $3))
            OR ($2 = 'unused' AND revoked_at IS NULL AND used_count = 0 AND (expires_at IS NULL OR expires_at > $3))
            OR ($2 = 'exhausted' AND used_count >= max_uses)
            OR ($2 = 'expired' AND revoked_at IS NULL AND used_count < max_uses AND expires_at IS NOT NULL AND expires_at <= $3)
            OR ($2 = 'revoked' AND revoked_at IS NOT NULL)
          )
        ORDER BY created_at DESC
        LIMIT $4 OFFSET $5
        "#,
    )
    .bind(batch_filter)
    .bind(status_filter)
    .bind(now)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db)
    .await?;

    let codes = code_rows
        .into_iter()
        .map(|r| {
            let exp: Option<DateTime<Utc>> = r.get("expires_at");
            let rev: Option<DateTime<Utc>> = r.get("revoked_at");
            let created: DateTime<Utc> = r.get("created_at");
            AdminRedeemCodeRowDto {
                id: r.get("id"),
                batch: r.get("batch"),
                plan_code: r.get("plan_code"),
                duration_days: r.get("duration_days"),
                max_uses: r.get("max_uses"),
                used_count: r.get("used_count"),
                expires_at: exp.map(|dt| dt.timestamp_millis()),
                revoked_at: rev.map(|dt| dt.timestamp_millis()),
                created_at: created.timestamp_millis(),
            }
        })
        .collect();

    let batch_rows = sqlx::query(
        r#"
        SELECT
            batch,
            MAX(plan_code) AS plan_code,
            MAX(duration_days) AS duration_days,
            COUNT(*)::bigint AS code_count,
            COUNT(*) FILTER (WHERE used_count = 0)::bigint AS unused_count,
            COUNT(*) FILTER (WHERE revoked_at IS NOT NULL)::bigint AS revoked_count,
            COUNT(*) FILTER (WHERE revoked_at IS NULL AND used_count < max_uses AND expires_at IS NOT NULL AND expires_at <= $1)::bigint AS expired_count,
            COALESCE(SUM(used_count), 0)::bigint AS total_used,
            COALESCE(SUM(max_uses), 0)::bigint AS total_capacity,
            COALESCE(SUM(CASE WHEN revoked_at IS NULL THEN max_uses ELSE used_count END), 0)::bigint AS active_capacity,
            MAX(created_at) AS latest_created_at,
            MAX(expires_at) AS expires_at
        FROM redeem_codes
        GROUP BY batch
        ORDER BY MAX(created_at) DESC
        LIMIT 50
        "#,
    )
    .bind(now)
    .fetch_all(&state.db)
    .await?;

    let batches = batch_rows
        .into_iter()
        .map(|r| {
            let total_used: i64 = r.get("total_used");
            let active_capacity: i64 = r.get("active_capacity");
            let rate_percent = if active_capacity > 0 {
                ((total_used as f64 / active_capacity as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            let latest_created: DateTime<Utc> = r.get("latest_created_at");
            let exp: Option<DateTime<Utc>> = r.get("expires_at");
            AdminRedeemBatchSummaryDto {
                batch: r.get("batch"),
                plan_code: r.get("plan_code"),
                duration_days: r.get("duration_days"),
                code_count: r.get("code_count"),
                unused_count: r.get("unused_count"),
                revoked_count: r.get("revoked_count"),
                expired_count: r.get("expired_count"),
                total_used,
                total_capacity: r.get("total_capacity"),
                active_capacity,
                rate_percent,
                latest_created_at: latest_created.timestamp_millis(),
                expires_at: exp.map(|dt| dt.timestamp_millis()),
            }
        })
        .collect();

    let red_rows = sqlx::query(
        r#"
        SELECT r.id, r.code_id, c.batch, c.plan_code, c.duration_days, r.user_id, u.nickname, r.redeemed_at
        FROM redemptions r
        JOIN redeem_codes c ON c.id = r.code_id
        JOIN users u ON u.id = r.user_id
        WHERE ($1::text IS NULL OR c.batch = $1)
        ORDER BY r.redeemed_at DESC
        LIMIT 100
        "#,
    )
    .bind(batch_filter)
    .fetch_all(&state.db)
    .await?;

    let redemptions = red_rows
        .into_iter()
        .map(|r| {
            let at: DateTime<Utc> = r.get("redeemed_at");
            AdminRedemptionRowDto {
                id: r.get("id"),
                code_id: r.get("code_id"),
                batch: r.get("batch"),
                plan_code: r.get("plan_code"),
                duration_days: r.get("duration_days"),
                user_id: r.get("user_id"),
                nickname: r.get("nickname"),
                redeemed_at: at.timestamp_millis(),
            }
        })
        .collect();

    Ok(Json(AdminRedeemCodesListResponse {
        total,
        codes,
        redemptions,
        batches,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminGenerateRedeemCodesRequest {
    pub batch: String,
    pub plan_code: Option<String>,
    pub duration_days: i32,
    pub count: usize,
    pub max_uses: Option<i32>,
    pub expires_in_days: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminGenerateRedeemCodesResponse {
    pub batch: String,
    pub plan_code: String,
    pub duration_days: i32,
    pub max_uses: i32,
    pub expires_at: Option<i64>,
    pub codes: Vec<String>,
}

fn generate_human_redeem_code() -> String {
    let mut rng = rand::thread_rng();
    let mut group = || -> String {
        (0..4)
            .map(|_| {
                let idx = rng.gen_range(0..REDEEM_CODE_ALPHABET.len());
                REDEEM_CODE_ALPHABET[idx] as char
            })
            .collect()
    };
    format!("XQX-{}-{}-{}", group(), group(), group())
}

pub async fn generate_redeem_codes(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminGenerateRedeemCodesRequest>,
) -> Result<Json<AdminGenerateRedeemCodesResponse>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let batch = req.batch.trim().to_string();
    if batch.is_empty() || batch.len() > 64 {
        return Err(ApiError::bad_request(
            "invalid_batch",
            "批次标识长度需在 1 ~ 64 字符之间",
        ));
    }
    if req.count == 0 || req.count > 200 {
        return Err(ApiError::bad_request(
            "invalid_count",
            "单次生成数量需在 1 ~ 200 之间",
        ));
    }
    if req.duration_days <= 0 || req.duration_days > 36_500 {
        return Err(ApiError::bad_request(
            "invalid_duration",
            "会员有效天数需在 1 ~ 36500 之间",
        ));
    }

    let plan_code = req
        .plan_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("member")
        .to_string();
    if plan_code == "free" {
        return Err(ApiError::bad_request(
            "invalid_plan_code",
            "不可为免费方案生成会员兑换码",
        ));
    }
    let plan_exists: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM plans WHERE code = $1 AND active = true LIMIT 1")
            .bind(&plan_code)
            .fetch_optional(&state.db)
            .await?;
    if plan_exists.is_none() {
        return Err(ApiError::bad_request(
            "invalid_plan_code",
            "所选会员方案不存在或未启用",
        ));
    }
    let max_uses = req.max_uses.unwrap_or(1).clamp(1, 10_000);
    let now = Utc::now();
    let expires_at = req
        .expires_in_days
        .filter(|d| *d > 0)
        .map(|d| now + Duration::days(d.min(3650)));

    let mut tx = state.db.begin().await?;
    let mut plaintext_codes = Vec::with_capacity(req.count);

    for _ in 0..req.count {
        let code = generate_human_redeem_code();
        let hash = hash_redeem_code(&code);
        sqlx::query(
            r#"
            INSERT INTO redeem_codes (code_hash, batch, plan_code, duration_days, max_uses, expires_at)
            VALUES ($1, $2, $3, $4, $5, $6)
            "#,
        )
        .bind(&hash)
        .bind(&batch)
        .bind(&plan_code)
        .bind(req.duration_days)
        .bind(max_uses)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        plaintext_codes.push(code);
    }

    tx.commit().await?;

    write_audit_log(
        &state.db,
        None,
        "admin",
        "redeem_codes.generated",
        &ip,
        json!({
            "batch": batch,
            "planCode": plan_code,
            "durationDays": req.duration_days,
            "count": req.count,
            "maxUses": max_uses,
            "expiresAt": expires_at.map(|dt| dt.timestamp_millis()),
        }),
    )
    .await;

    Ok(Json(AdminGenerateRedeemCodesResponse {
        batch,
        plan_code,
        duration_days: req.duration_days,
        max_uses,
        expires_at: expires_at.map(|dt| dt.timestamp_millis()),
        codes: plaintext_codes,
    }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminRevokeRedeemCodeResponse {
    pub id: Uuid,
    pub revoked_at: i64,
}

pub async fn revoke_redeem_code(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(code_id): Path<Uuid>,
) -> Result<Json<AdminRevokeRedeemCodeResponse>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let mut tx = state.db.begin().await?;

    let row = sqlx::query(
        r#"
        SELECT batch, plan_code, duration_days, max_uses, used_count, revoked_at
        FROM redeem_codes
        WHERE id = $1
        FOR UPDATE
        "#,
    )
    .bind(code_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = row else {
        return Err(ApiError::not_found("not_found", "兑换码不存在"));
    };

    let batch: String = row.get("batch");
    let plan_code: String = row.get("plan_code");
    let duration_days: i32 = row.get("duration_days");
    let max_uses: i32 = row.get("max_uses");
    let used_count: i32 = row.get("used_count");
    let existing_revoked_at: Option<DateTime<Utc>> = row.get("revoked_at");

    if let Some(revoked_at) = existing_revoked_at {
        tx.commit().await?;
        return Ok(Json(AdminRevokeRedeemCodeResponse {
            id: code_id,
            revoked_at: revoked_at.timestamp_millis(),
        }));
    }

    if used_count >= max_uses {
        return Err(ApiError::conflict(
            "redeem_code_exhausted",
            "该兑换码已全部核销，无法作废",
        ));
    }

    let now = Utc::now();
    sqlx::query("UPDATE redeem_codes SET revoked_at = $2 WHERE id = $1")
        .bind(code_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    write_audit_log(
        &state.db,
        None,
        "admin",
        "redeem_code.revoked",
        &ip,
        json!({
            "codeId": code_id,
            "batch": batch,
            "planCode": plan_code,
            "durationDays": duration_days,
            "usedCount": used_count,
            "maxUses": max_uses,
        }),
    )
    .await;

    Ok(Json(AdminRevokeRedeemCodeResponse {
        id: code_id,
        revoked_at: now.timestamp_millis(),
    }))
}

pub async fn delete_redeem_code(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(code_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let mut tx = state.db.begin().await?;

    let row = sqlx::query(
        r#"
        SELECT batch, plan_code, duration_days, max_uses, used_count
        FROM redeem_codes
        WHERE id = $1
        FOR UPDATE
        "#,
    )
    .bind(code_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = row else {
        return Err(ApiError::not_found("not_found", "兑换码不存在"));
    };

    let batch: String = row.get("batch");
    let plan_code: String = row.get("plan_code");
    let duration_days: i32 = row.get("duration_days");
    let max_uses: i32 = row.get("max_uses");
    let used_count: i32 = row.get("used_count");

    let has_redemption: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM redemptions WHERE code_id = $1 LIMIT 1")
            .bind(code_id)
            .fetch_optional(&mut *tx)
            .await?;

    if used_count > 0 || has_redemption.is_some() {
        return Err(ApiError::conflict(
            "redeem_code_already_used",
            "该兑换码已有核销记录，不可删除；如需停用剩余次数请使用「废弃」操作",
        ));
    }

    sqlx::query("DELETE FROM redeem_codes WHERE id = $1")
        .bind(code_id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    write_audit_log(
        &state.db,
        None,
        "admin",
        "redeem_code.deleted",
        &ip,
        json!({
            "codeId": code_id,
            "batch": batch,
            "planCode": plan_code,
            "durationDays": duration_days,
            "maxUses": max_uses,
        }),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminBatchRedeemCodesActionRequest {
    pub action: String,
    pub batch: Option<String>,
    pub code_ids: Option<Vec<Uuid>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminBatchRedeemCodesActionResponse {
    pub action: String,
    pub affected: i64,
    pub skipped: i64,
}

pub async fn batch_action_redeem_codes(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminBatchRedeemCodesActionRequest>,
) -> Result<Json<AdminBatchRedeemCodesActionResponse>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let action = req.action.trim().to_ascii_lowercase();
    if action != "revoke" && action != "delete" {
        return Err(ApiError::bad_request(
            "invalid_action",
            "仅支持 revoke（废弃）或 delete（删除未核销）操作",
        ));
    }

    let batch_filter = req
        .batch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let code_ids = req.code_ids.unwrap_or_default();

    if batch_filter.is_none() && code_ids.is_empty() {
        return Err(ApiError::bad_request(
            "missing_target",
            "请指定批次标识或勾选需要处理的兑换码",
        ));
    }
    if code_ids.len() > 200 {
        return Err(ApiError::bad_request(
            "too_many_codes",
            "单次批量操作最多支持 200 张兑换码",
        ));
    }

    let mut tx = state.db.begin().await?;
    let now = Utc::now();

    let total_matched: i64 = if !code_ids.is_empty() {
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM redeem_codes WHERE id = ANY($1)")
            .bind(&code_ids)
            .fetch_one(&mut *tx)
            .await?
    } else {
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM redeem_codes WHERE batch = $1")
            .bind(batch_filter.as_deref().unwrap())
            .fetch_one(&mut *tx)
            .await?
    };

    let affected: i64 = match (action.as_str(), !code_ids.is_empty()) {
        ("delete", true) => sqlx::query(
            r#"
                DELETE FROM redeem_codes c
                WHERE c.id = ANY($1)
                  AND c.used_count = 0
                  AND NOT EXISTS (SELECT 1 FROM redemptions r WHERE r.code_id = c.id)
                "#,
        )
        .bind(&code_ids)
        .execute(&mut *tx)
        .await?
        .rows_affected() as i64,
        ("delete", false) => sqlx::query(
            r#"
                DELETE FROM redeem_codes c
                WHERE c.batch = $1
                  AND c.used_count = 0
                  AND NOT EXISTS (SELECT 1 FROM redemptions r WHERE r.code_id = c.id)
                "#,
        )
        .bind(batch_filter.as_deref().unwrap())
        .execute(&mut *tx)
        .await?
        .rows_affected() as i64,
        ("revoke", true) => sqlx::query(
            r#"
                UPDATE redeem_codes
                SET revoked_at = $2
                WHERE id = ANY($1)
                  AND revoked_at IS NULL
                  AND used_count < max_uses
                "#,
        )
        .bind(&code_ids)
        .bind(now)
        .execute(&mut *tx)
        .await?
        .rows_affected() as i64,
        ("revoke", false) => sqlx::query(
            r#"
                UPDATE redeem_codes
                SET revoked_at = $2
                WHERE batch = $1
                  AND revoked_at IS NULL
                  AND used_count < max_uses
                "#,
        )
        .bind(batch_filter.as_deref().unwrap())
        .bind(now)
        .execute(&mut *tx)
        .await?
        .rows_affected() as i64,
        _ => 0,
    };

    tx.commit().await?;
    let skipped = (total_matched - affected).max(0);

    let audit_action = if action == "delete" {
        "redeem_codes.batch_deleted"
    } else {
        "redeem_codes.batch_revoked"
    };
    write_audit_log(
        &state.db,
        None,
        "admin",
        audit_action,
        &ip,
        json!({
            "batch": batch_filter,
            "codeIdsCount": code_ids.len(),
            "affected": affected,
            "skipped": skipped,
        }),
    )
    .await;

    Ok(Json(AdminBatchRedeemCodesActionResponse {
        action,
        affected,
        skipped,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminSyncRecordsQuery {
    /// 兼容精确 UUID 或昵称/实体ID/设备ID 关键字检索
    pub user_id: Option<String>,
    pub q: Option<String>,
    pub entity_type: Option<String>,
    pub include_deleted: Option<bool>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminSyncRecordSummaryDto {
    pub user_id: Uuid,
    pub nickname: String,
    pub entity_type: String,
    pub entity_id: String,
    pub server_version: i64,
    pub deleted: bool,
    pub payload_bytes: i32,
    pub fingerprint: Option<String>,
    pub device_id: String,
    pub client_updated_at: i64,
    pub updated_at: i64,
    pub title_preview: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminSyncRecordsListResponse {
    pub total: i64,
    pub records: Vec<AdminSyncRecordSummaryDto>,
}

pub async fn list_sync_records(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AdminSyncRecordsQuery>,
) -> Result<Json<AdminSyncRecordsListResponse>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let include_deleted = query.include_deleted.unwrap_or(false);
    let entity_type = query
        .entity_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);

    let raw_user = query
        .user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_q = query.q.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let (exact_user_id, search_q) = match (raw_user, raw_q) {
        (Some(u), q) => match Uuid::parse_str(u) {
            Ok(uid) => (Some(uid), q.map(str::to_string)),
            Err(_) => (None, Some(q.unwrap_or(u).to_string())),
        },
        (None, Some(q)) => match Uuid::parse_str(q) {
            Ok(uid) => (Some(uid), None),
            Err(_) => (None, Some(q.to_string())),
        },
        (None, None) => (None, None),
    };
    let like_pattern = search_q.as_deref().map(|s| {
        format!(
            "%{}%",
            s.replace('\\', "\\\\")
                .replace('%', r"\%")
                .replace('_', r"\_")
        )
    });

    let total: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)::bigint
        FROM sync_records sr
        JOIN users u ON u.id = sr.user_id
        WHERE ($1::uuid IS NULL OR sr.user_id = $1)
          AND ($2::text IS NULL OR sr.entity_type = $2)
          AND ($3::bool OR NOT sr.deleted)
          AND (
              $4::text IS NULL
              OR u.nickname ILIKE $4 ESCAPE ''
              OR sr.entity_id ILIKE $4 ESCAPE ''
              OR sr.device_id ILIKE $4 ESCAPE ''
          )
        "#,
    )
    .bind(exact_user_id)
    .bind(entity_type)
    .bind(include_deleted)
    .bind(like_pattern.as_deref())
    .fetch_one(&state.db)
    .await?;

    let rows = sqlx::query(
        r#"
        SELECT
            sr.user_id,
            u.nickname,
            sr.entity_type,
            sr.entity_id,
            sr.server_version,
            sr.deleted,
            sr.payload_bytes,
            sr.fingerprint,
            sr.device_id,
            sr.client_updated_at,
            sr.updated_at,
            COALESCE(
                sr.payload->>'title',
                sr.payload->>'name',
                sr.payload->>'sourceLabel',
                sr.payload->>'key'
            ) AS title_preview
        FROM sync_records sr
        JOIN users u ON u.id = sr.user_id
        WHERE ($1::uuid IS NULL OR sr.user_id = $1)
          AND ($2::text IS NULL OR sr.entity_type = $2)
          AND ($3::bool OR NOT sr.deleted)
          AND (
              $4::text IS NULL
              OR u.nickname ILIKE $4 ESCAPE ''
              OR sr.entity_id ILIKE $4 ESCAPE ''
              OR sr.device_id ILIKE $4 ESCAPE ''
          )
        ORDER BY sr.updated_at DESC
        LIMIT $5 OFFSET $6
        "#,
    )
    .bind(exact_user_id)
    .bind(entity_type)
    .bind(include_deleted)
    .bind(like_pattern.as_deref())
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db)
    .await?;

    let records = rows
        .into_iter()
        .map(|r| {
            let updated: DateTime<Utc> = r.get("updated_at");
            AdminSyncRecordSummaryDto {
                user_id: r.get("user_id"),
                nickname: r.get("nickname"),
                entity_type: r.get("entity_type"),
                entity_id: r.get("entity_id"),
                server_version: r.get("server_version"),
                deleted: r.get("deleted"),
                payload_bytes: r.get("payload_bytes"),
                fingerprint: r.get("fingerprint"),
                device_id: r.get("device_id"),
                client_updated_at: r.get("client_updated_at"),
                updated_at: updated.timestamp_millis(),
                title_preview: r.get("title_preview"),
            }
        })
        .collect();

    Ok(Json(AdminSyncRecordsListResponse { total, records }))
}

pub async fn get_sync_record_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((user_id, entity_type, entity_id)): Path<(Uuid, String, String)>,
) -> Result<Json<Value>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let row = sqlx::query(
        r#"
        SELECT
            sr.user_id,
            u.nickname,
            sr.entity_type,
            sr.entity_id,
            sr.server_version,
            sr.schema_version,
            sr.deleted,
            sr.client_updated_at,
            sr.device_id,
            sr.payload,
            sr.payload_hash,
            sr.payload_bytes,
            sr.fingerprint,
            sr.updated_at
        FROM sync_records sr
        JOIN users u ON u.id = sr.user_id
        WHERE sr.user_id = $1 AND sr.entity_type = $2 AND sr.entity_id = $3
        "#,
    )
    .bind(user_id)
    .bind(&entity_type)
    .bind(&entity_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("record_not_found", "同步记录不存在"))?;

    let updated: DateTime<Utc> = row.get("updated_at");
    Ok(Json(json!({
        "userId": row.get::<Uuid, _>("user_id"),
        "nickname": row.get::<String, _>("nickname"),
        "entityType": row.get::<String, _>("entity_type"),
        "entityId": row.get::<String, _>("entity_id"),
        "serverVersion": row.get::<i64, _>("server_version"),
        "schemaVersion": row.get::<i16, _>("schema_version"),
        "deleted": row.get::<bool, _>("deleted"),
        "clientUpdatedAt": row.get::<i64, _>("client_updated_at"),
        "deviceId": row.get::<String, _>("device_id"),
        "payload": row.get::<Option<Value>, _>("payload"),
        "payloadHash": row.get::<Option<String>, _>("payload_hash"),
        "payloadBytes": row.get::<i32, _>("payload_bytes"),
        "fingerprint": row.get::<Option<String>, _>("fingerprint"),
        "updatedAt": updated.timestamp_millis(),
    })))
}

#[derive(Deserialize)]
pub struct AdminDeleteSyncQuery {
    pub hard: Option<bool>,
}

pub async fn delete_sync_record(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((user_id, entity_type, entity_id)): Path<(Uuid, String, String)>,
    Query(query): Query<AdminDeleteSyncQuery>,
) -> Result<StatusCode, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let hard = query.hard.unwrap_or(false);
    let mut tx = state.db.begin().await?;

    if hard {
        let n = sqlx::query(
            "DELETE FROM sync_records WHERE user_id = $1 AND entity_type = $2 AND entity_id = $3",
        )
        .bind(user_id)
        .bind(&entity_type)
        .bind(&entity_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(ApiError::not_found("record_not_found", "同步记录不存在"));
        }
    } else {
        let next_seq: Option<i64> = sqlx::query_scalar(
            "UPDATE users SET sync_seq = sync_seq + 1, updated_at = now() WHERE id = $1 RETURNING sync_seq",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(seq) = next_seq else {
            return Err(ApiError::not_found("user_not_found", "用户不存在"));
        };
        let n = sqlx::query(
            r#"
            UPDATE sync_records
            SET deleted = true,
                server_version = $1,
                payload = NULL,
                payload_hash = NULL,
                payload_bytes = 0,
                fingerprint = NULL,
                updated_at = now()
            WHERE user_id = $2 AND entity_type = $3 AND entity_id = $4
            "#,
        )
        .bind(seq)
        .bind(user_id)
        .bind(&entity_type)
        .bind(&entity_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(ApiError::not_found("record_not_found", "同步记录不存在"));
        }
    }

    tx.commit().await?;

    write_audit_log(
        &state.db,
        Some(user_id),
        "admin",
        if hard {
            "sync.hard_deleted"
        } else {
            "sync.soft_deleted"
        },
        &ip,
        json!({ "entityType": entity_type, "entityId": entity_id, "hard": hard }),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminAuditQuery {
    pub q: Option<String>,
    pub category: Option<String>,
    pub anomalies_only: Option<bool>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminAuditRowDto {
    pub id: i64,
    pub user_id: Option<Uuid>,
    pub actor: String,
    pub action: String,
    pub detail: Value,
    pub ip: Option<String>,
    pub created_at: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminAuditListResponse {
    pub total: i64,
    pub anomaly_count: i64,
    pub logs: Vec<AdminAuditRowDto>,
}

const AUDIT_CATEGORY_SQL: &str = r#"
    CASE
        WHEN LOWER(action) LIKE '%login%'
          OR LOWER(action) LIKE '%logout%'
          OR LOWER(action) LIKE '%ip_locked%'
          OR LOWER(action) LIKE '%auth%' THEN 'auth'
        WHEN LOWER(action) LIKE '%entitlement%'
          OR LOWER(action) LIKE '%member%' THEN 'entitlement'
        WHEN LOWER(action) LIKE 'billing.%'
          OR LOWER(action) LIKE 'plans.%'
          OR LOWER(action) LIKE 'affiliates.%'
          OR LOWER(action) LIKE 'credits.%'
          OR LOWER(action) LIKE '%coupon%'
          OR LOWER(action) LIKE '%sku%'
          OR LOWER(action) LIKE '%order%'
          OR LOWER(action) LIKE '%commission%' THEN 'billing'
        WHEN LOWER(action) LIKE '%ban%'
          OR LOWER(action) LIKE '%session%'
          OR LOWER(action) LIKE '%kick%' THEN 'risk'
        WHEN LOWER(action) LIKE '%redeem%'
          OR LOWER(action) LIKE '%code%' THEN 'redeem'
        WHEN LOWER(action) LIKE 'messages.%'
          OR LOWER(action) LIKE '%campaign%'
          OR LOWER(action) LIKE '%reminder%'
          OR LOWER(action) LIKE '%direct_sent%' THEN 'messages'
        WHEN LOWER(action) LIKE '%content%'
          OR LOWER(action) LIKE '%pack%'
          OR LOWER(action) LIKE '%puzzle%'
          OR LOWER(action) LIKE '%daily_puzzle%' THEN 'content'
        ELSE 'sync'
    END
"#;

const AUDIT_RISK_SQL: &str = r#"
    (
        LOWER(action) LIKE '%failed%'
        OR LOWER(action) LIKE '%locked%'
        OR LOWER(action) LIKE '%brute%'
        OR LOWER(action) LIKE '%denied%'
        OR LOWER(action) LIKE '%invalid%'
        OR (
            NOT (LOWER(action) LIKE '%unban%' OR LOWER(action) LIKE '%soft_delet%')
            AND (
                LOWER(action) LIKE '%ban%'
                OR LOWER(action) LIKE '%revoke%'
                OR LOWER(action) LIKE '%hard_delete%'
                OR LOWER(action) LIKE '%kick%'
                OR LOWER(action) LIKE '%logout_all%'
                OR LOWER(action) LIKE '%deleted%'
            )
        )
    )
"#;

pub async fn list_audit_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AdminAuditQuery>,
) -> Result<Json<AdminAuditListResponse>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);
    let q_trimmed = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let q_pattern = q_trimmed.as_ref().map(|s| format!("%{}%", s));
    let category_filter = query
        .category
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all")
        .map(|s| s.to_lowercase());
    let anomalies_only = query.anomalies_only.unwrap_or(false);

    let where_sql = format!(
        r#"
        WHERE ($1::text IS NULL
               OR action ILIKE $1
               OR actor ILIKE $1
               OR COALESCE(user_id::text, '') ILIKE $1
               OR COALESCE(HOST(ip), '') ILIKE $1
               OR COALESCE(detail::text, '') ILIKE $1
               OR ($2::text IS NOT NULL AND id::text = $2))
          AND ($3::text IS NULL OR ({cat_sql}) = $3)
          AND (NOT $4::bool OR {risk_sql})
        "#,
        cat_sql = AUDIT_CATEGORY_SQL,
        risk_sql = AUDIT_RISK_SQL,
    );

    let count_sql = format!("SELECT COUNT(*)::bigint FROM audit_log {where_sql}");
    let total: i64 = sqlx::query_scalar(&count_sql)
        .bind(q_pattern.as_deref())
        .bind(q_trimmed.as_deref())
        .bind(category_filter.as_deref())
        .bind(anomalies_only)
        .fetch_one(&state.db)
        .await?;

    let anomaly_sql = format!(
        "SELECT COUNT(*)::bigint FROM audit_log WHERE {risk_sql}",
        risk_sql = AUDIT_RISK_SQL,
    );
    let anomaly_count: i64 = sqlx::query_scalar(&anomaly_sql)
        .fetch_one(&state.db)
        .await?;

    let select_sql = format!(
        r#"
        SELECT id, user_id, actor, action, detail, HOST(ip) AS ip_str, created_at
        FROM audit_log
        {where_sql}
        ORDER BY id DESC
        LIMIT $5 OFFSET $6
        "#
    );
    let rows = sqlx::query(&select_sql)
        .bind(q_pattern.as_deref())
        .bind(q_trimmed.as_deref())
        .bind(category_filter.as_deref())
        .bind(anomalies_only)
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.db)
        .await?;

    let logs = rows
        .into_iter()
        .map(|r| {
            let created: DateTime<Utc> = r.get("created_at");
            AdminAuditRowDto {
                id: r.get("id"),
                user_id: r.get("user_id"),
                actor: r.get("actor"),
                action: r.get("action"),
                detail: r.get("detail"),
                ip: r.get("ip_str"),
                created_at: created.timestamp_millis(),
            }
        })
        .collect();

    Ok(Json(AdminAuditListResponse {
        total,
        anomaly_count,
        logs,
    }))
}

// ============================================================================
// Admin Download Stats: /v1/download 下载次数统计
// ============================================================================

#[derive(Deserialize, IntoParams)]
pub struct AdminDownloadStatsQuery {
    /// 统计窗口天数，1..365，默认 30
    pub days: Option<i64>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DownloadFileStatDto {
    pub file_key: String,
    pub count: i64,
    /// 最近一次下载的 Unix 毫秒时间戳
    pub last_at: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DownloadDayStatDto {
    /// `YYYY-MM-DD`
    pub day: String,
    pub count: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DownloadPlatformStatDto {
    pub platform: String,
    pub count: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AdminDownloadStatsResponse {
    pub days: i64,
    pub total: i64,
    pub by_file: Vec<DownloadFileStatDto>,
    pub by_day: Vec<DownloadDayStatDto>,
    pub by_platform: Vec<DownloadPlatformStatDto>,
}

#[utoipa::path(
    get,
    path = "/v1/admin/downloads",
    tag = "Admin",
    params(AdminDownloadStatsQuery),
    responses(
        (status = 200, description = "下载统计汇总（总数 / 按文件 / 按天 / 按平台）", body = AdminDownloadStatsResponse),
        (status = 401, description = "缺少或无效管理员会话", body = ProblemDetails)
    )
)]
/// `GET /v1/admin/downloads?days=30` — 下载统计汇总（窗口内总数 / 按文件 / 按天 / 按平台）。
///
/// 口径：`/v1/download` GET 且回源 200 记一次（HEAD 预检与 206 续传不重复计数），
/// 同 IP+文件 3 秒去重，见 `routes::download`。
pub async fn admin_download_stats(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AdminDownloadStatsQuery>,
) -> Result<Json<AdminDownloadStatsResponse>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let days = query.days.unwrap_or(30).clamp(1, 365);

    // 统一口径：统计「完整自然日」窗口 —— 从今天 00:00（UTC）往前 N 天，
    // 与下方补零序列 `(0..days)` 生成的第 N-1 个桶严格对齐。
    // 用 `date_trunc('day', now())` 作为上界，避免 `now() - make_interval(days)`
    // 按 24 小时步进导致的边界/桶数错位（那会多出一天的部分数据且桶数变 N+1）。
    let window_start = (Utc::now().date_naive() - chrono::Duration::days(days - 1))
        .and_hms_opt(0, 0, 0)
        .expect("midnight is a valid time")
        .and_utc();

    let total: i64 =
        sqlx::query_scalar("SELECT count(*) FROM download_events WHERE created_at >= $1")
            .bind(window_start)
            .fetch_one(&state.db)
            .await?;

    let file_rows = sqlx::query(
        r#"
        SELECT file_key, count(*) AS cnt, max(created_at) AS last_at
        FROM download_events
        WHERE created_at >= $1
        GROUP BY file_key
        ORDER BY cnt DESC, file_key ASC
        LIMIT 50
        "#,
    )
    .bind(window_start)
    .fetch_all(&state.db)
    .await?;
    let by_file: Vec<DownloadFileStatDto> = file_rows
        .into_iter()
        .map(|r| {
            let last: DateTime<Utc> = r.get("last_at");
            DownloadFileStatDto {
                file_key: r.get("file_key"),
                count: r.get("cnt"),
                last_at: last.timestamp_millis(),
            }
        })
        .collect();

    let day_rows = sqlx::query(
        r#"
        SELECT to_char((created_at AT TIME ZONE 'UTC')::date, 'YYYY-MM-DD') AS day, count(*) AS cnt
        FROM download_events
        WHERE created_at >= $1
        GROUP BY 1
        ORDER BY 1
        "#,
    )
    .bind(window_start)
    .fetch_all(&state.db)
    .await?;
    let day_map: std::collections::HashMap<String, i64> = day_rows
        .into_iter()
        .map(|r| (r.get::<String, _>("day"), r.get::<i64, _>("cnt")))
        .collect();
    // 补零生成连续日期序列（恰好 days 个自然日桶），前端趋势图不用处理缺口
    let mut by_day = Vec::with_capacity(days as usize);
    for i in (0..days).rev() {
        let day = (Utc::now().date_naive() - chrono::Duration::days(i))
            .format("%Y-%m-%d")
            .to_string();
        by_day.push(DownloadDayStatDto {
            count: day_map.get(&day).copied().unwrap_or(0),
            day,
        });
    }

    let platform_rows = sqlx::query(
        r#"
        SELECT platform, count(*) AS cnt
        FROM download_events
        WHERE created_at >= $1
        GROUP BY platform
        ORDER BY cnt DESC
        "#,
    )
    .bind(window_start)
    .fetch_all(&state.db)
    .await?;
    let by_platform: Vec<DownloadPlatformStatDto> = platform_rows
        .into_iter()
        .map(|r| DownloadPlatformStatDto {
            platform: r.get("platform"),
            count: r.get("cnt"),
        })
        .collect();

    Ok(Json(AdminDownloadStatsResponse {
        days,
        total,
        by_file,
        by_day,
        by_platform,
    }))
}

// ============================================================================
// Admin Content Publishing: Official Curated Packs & Daily Puzzles
// ============================================================================

fn validate_pack_slug(raw: &str) -> Result<String, ApiError> {
    let s = raw.trim().to_ascii_lowercase();
    if !(2..=64).contains(&s.len())
        || !s
            .bytes()
            .next()
            .map(|b| b.is_ascii_alphanumeric())
            .unwrap_or(false)
        || !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    {
        return Err(ApiError::bad_request(
            "invalid_slug",
            "slug 须为 2-64 位小写字母/数字开头的 [a-z0-9_-]",
        ));
    }
    Ok(s)
}

fn validate_pack_category(raw: &str) -> Result<&'static str, ApiError> {
    match raw.trim() {
        "classic" => Ok("classic"),
        "tournament" => Ok("tournament"),
        "opening" => Ok("opening"),
        "endgame" => Ok("endgame"),
        "master" => Ok("master"),
        _ => Err(ApiError::bad_request(
            "invalid_category",
            "category 须为 classic / tournament / opening / endgame / master",
        )),
    }
}

fn validate_pack_tier(raw: &str) -> Result<&'static str, ApiError> {
    match raw.trim() {
        "free" => Ok("free"),
        "member" => Ok("member"),
        _ => Err(ApiError::bad_request(
            "invalid_tier",
            "tier 须为 free 或 member",
        )),
    }
}

fn validate_pack_status(raw: &str) -> Result<&'static str, ApiError> {
    match raw.trim() {
        "draft" => Ok("draft"),
        "published" => Ok("published"),
        "archived" => Ok("archived"),
        _ => Err(ApiError::bad_request(
            "invalid_status",
            "status 须为 draft / published / archived",
        )),
    }
}

fn clean_string_list(items: Option<Vec<String>>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(list) = items {
        for s in list {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !out.iter().any(|x| x == trimmed) {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

fn parse_tags_value(val: Value) -> Vec<String> {
    val.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminContentPackDto {
    pub id: Uuid,
    pub slug: String,
    pub title: String,
    pub subtitle: String,
    pub description: String,
    pub category: String,
    pub tier: String,
    pub version: i64,
    pub status: String,
    pub tags: Vec<String>,
    pub games_count: i32,
    pub created_at: i64,
    pub updated_at: i64,
    pub published_at: Option<i64>,
}

fn row_to_admin_pack(r: &sqlx::postgres::PgRow) -> AdminContentPackDto {
    let created: DateTime<Utc> = r.get("created_at");
    let updated: DateTime<Utc> = r.get("updated_at");
    let published: Option<DateTime<Utc>> = r.get("published_at");
    AdminContentPackDto {
        id: r.get("id"),
        slug: r.get("slug"),
        title: r.get("title"),
        subtitle: r.get("subtitle"),
        description: r.get("description"),
        category: r.get("category"),
        tier: r.get("tier"),
        version: r.get("version"),
        status: r.get("status"),
        tags: parse_tags_value(r.get("tags")),
        games_count: r.get("game_count"),
        created_at: created.timestamp_millis(),
        updated_at: updated.timestamp_millis(),
        published_at: published.map(|d| d.timestamp_millis()),
    }
}

#[derive(Serialize)]
pub struct AdminContentPackListResponse {
    pub packs: Vec<AdminContentPackDto>,
}

pub async fn admin_list_content_packs(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AdminContentPackListResponse>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let rows = sqlx::query(
        r#"
        SELECT id, slug, title, subtitle, description, category, tier, version, status,
               tags, game_count, created_at, updated_at, published_at
        FROM content_packs
        ORDER BY updated_at DESC, created_at DESC
        "#,
    )
    .fetch_all(&state.db)
    .await?;

    let packs = rows.iter().map(row_to_admin_pack).collect();
    Ok(Json(AdminContentPackListResponse { packs }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminCreatePackRequest {
    pub slug: String,
    pub title: String,
    pub subtitle: Option<String>,
    pub description: Option<String>,
    pub category: Option<String>,
    pub tier: Option<String>,
    pub status: Option<String>,
    pub tags: Option<Vec<String>>,
}

#[derive(Serialize)]
pub struct AdminPackMutationResponse {
    pub pack: AdminContentPackDto,
}

pub async fn admin_create_content_pack(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminCreatePackRequest>,
) -> Result<(StatusCode, Json<AdminPackMutationResponse>), ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let slug = validate_pack_slug(&req.slug)?;
    let title = req.title.trim();
    if title.is_empty() {
        return Err(ApiError::bad_request("invalid_title", "专题标题不能为空"));
    }
    let category = validate_pack_category(req.category.as_deref().unwrap_or("classic"))?;
    let tier = validate_pack_tier(req.tier.as_deref().unwrap_or("free"))?;
    let status = validate_pack_status(req.status.as_deref().unwrap_or("draft"))?;
    let subtitle = req.subtitle.as_deref().unwrap_or("").trim();
    let description = req.description.as_deref().unwrap_or("").trim();
    let tags = json!(clean_string_list(req.tags));
    let published_at: Option<DateTime<Utc>> = (status == "published").then(Utc::now);

    let row = sqlx::query(
        r#"
        INSERT INTO content_packs (slug, title, subtitle, description, category, tier, status, tags, published_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        RETURNING id, slug, title, subtitle, description, category, tier, version, status,
                  tags, game_count, created_at, updated_at, published_at
        "#,
    )
    .bind(&slug)
    .bind(title)
    .bind(subtitle)
    .bind(description)
    .bind(category)
    .bind(tier)
    .bind(status)
    .bind(&tags)
    .bind(published_at)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        if let sqlx::Error::Database(db_err) = &e {
            if db_err.code().as_deref() == Some("23505") {
                return ApiError::conflict("slug_exists", "该 slug 已被占用");
            }
        }
        ApiError::from(e)
    })?;

    let pack = row_to_admin_pack(&row);
    write_audit_log(
        &state.db,
        None,
        "admin",
        "content.pack_created",
        &ip,
        json!({ "packId": pack.id, "slug": pack.slug, "status": pack.status, "tier": pack.tier }),
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(AdminPackMutationResponse { pack }),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminPatchPackRequest {
    pub title: Option<String>,
    pub subtitle: Option<String>,
    pub description: Option<String>,
    pub category: Option<String>,
    pub tier: Option<String>,
    pub status: Option<String>,
    pub tags: Option<Vec<String>>,
}

pub async fn admin_patch_content_pack(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(pack_id): Path<Uuid>,
    Json(req): Json<AdminPatchPackRequest>,
) -> Result<Json<AdminPackMutationResponse>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;

    let existing = sqlx::query(
        r#"
        SELECT title, subtitle, description, category, tier, status, tags, published_at
        FROM content_packs
        WHERE id = $1
        "#,
    )
    .bind(pack_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("pack_not_found", "专题谱包不存在"))?;

    let next_title = match req.title {
        Some(t) => {
            let trimmed = t.trim();
            if trimmed.is_empty() {
                return Err(ApiError::bad_request("invalid_title", "标题不能为空"));
            }
            trimmed.to_string()
        }
        None => existing.get("title"),
    };
    let next_subtitle: String = req
        .subtitle
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| existing.get("subtitle"));
    let next_description: String = req
        .description
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| existing.get("description"));
    let next_category = match req.category {
        Some(c) => validate_pack_category(&c)?.to_string(),
        None => existing.get("category"),
    };
    let next_tier = match req.tier {
        Some(t) => validate_pack_tier(&t)?.to_string(),
        None => existing.get("tier"),
    };
    let next_status = match req.status {
        Some(s) => validate_pack_status(&s)?.to_string(),
        None => existing.get("status"),
    };
    let next_tags: Value = match req.tags {
        Some(tags) => json!(clean_string_list(Some(tags))),
        None => existing.get("tags"),
    };
    let prev_pub: Option<DateTime<Utc>> = existing.get("published_at");
    let next_pub = if next_status == "published" {
        Some(prev_pub.unwrap_or_else(Utc::now))
    } else {
        prev_pub
    };

    let row = sqlx::query(
        r#"
        UPDATE content_packs
        SET title = $1,
            subtitle = $2,
            description = $3,
            category = $4,
            tier = $5,
            status = $6,
            tags = $7,
            published_at = $8,
            version = version + 1,
            updated_at = now()
        WHERE id = $9
        RETURNING id, slug, title, subtitle, description, category, tier, version, status,
                  tags, game_count, created_at, updated_at, published_at
        "#,
    )
    .bind(&next_title)
    .bind(&next_subtitle)
    .bind(&next_description)
    .bind(&next_category)
    .bind(&next_tier)
    .bind(&next_status)
    .bind(&next_tags)
    .bind(next_pub)
    .bind(pack_id)
    .fetch_one(&state.db)
    .await?;

    let pack = row_to_admin_pack(&row);
    write_audit_log(
        &state.db,
        None,
        "admin",
        "content.pack_status_updated",
        &ip,
        json!({ "packId": pack.id, "slug": pack.slug, "status": pack.status, "version": pack.version }),
    )
    .await;

    Ok(Json(AdminPackMutationResponse { pack }))
}

pub async fn admin_delete_content_pack(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(pack_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let affected = sqlx::query("DELETE FROM content_packs WHERE id = $1")
        .bind(pack_id)
        .execute(&state.db)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(ApiError::not_found("pack_not_found", "专题谱包不存在"));
    }
    write_audit_log(
        &state.db,
        None,
        "admin",
        "content.pack_deleted",
        &ip,
        json!({ "packId": pack_id }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminPackGameRowDto {
    pub id: Uuid,
    pub pack_id: Uuid,
    pub sort_order: i32,
    pub title: String,
    pub red_player: String,
    pub black_player: String,
    pub event: String,
    pub game_date: String,
    pub result: String,
    #[serde(rename = "opening")]
    pub opening: String,
    pub start_fen: String,
    pub moves_uci: String,
    #[serde(rename = "pgnText")]
    pub pgn_text: String,
    pub fingerprint: String,
    pub tags: Vec<String>,
    pub notes: String,
    pub created_at: i64,
}

#[derive(Serialize)]
pub struct AdminPackGamesListResponse {
    pub games: Vec<AdminPackGameRowDto>,
}

pub async fn admin_list_content_pack_games(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(pack_id): Path<Uuid>,
) -> Result<Json<AdminPackGamesListResponse>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let rows = sqlx::query(
        r#"
        SELECT id, sort_order, title, red_player, black_player, event, game_date, result,
               opening_tag, start_fen, moves_uci, pgn, fingerprint, tags, notes, created_at
        FROM content_pack_games
        WHERE pack_id = $1
        ORDER BY sort_order ASC, created_at ASC
        "#,
    )
    .bind(pack_id)
    .fetch_all(&state.db)
    .await?;

    let games = rows
        .into_iter()
        .map(|r| {
            let created: DateTime<Utc> = r.get("created_at");
            AdminPackGameRowDto {
                id: r.get("id"),
                pack_id,
                sort_order: r.get("sort_order"),
                title: r.get("title"),
                red_player: r.get("red_player"),
                black_player: r.get("black_player"),
                event: r.get("event"),
                game_date: r.get("game_date"),
                result: r.get("result"),
                opening: r.get("opening_tag"),
                start_fen: r.get("start_fen"),
                moves_uci: r.get("moves_uci"),
                pgn_text: r.get("pgn"),
                fingerprint: r.get("fingerprint"),
                tags: parse_tags_value(r.get("tags")),
                notes: r.get("notes"),
                created_at: created.timestamp_millis(),
            }
        })
        .collect();

    Ok(Json(AdminPackGamesListResponse { games }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminSingleGameInput {
    pub title: Option<String>,
    pub red_player: Option<String>,
    pub black_player: Option<String>,
    pub event: Option<String>,
    pub game_date: Option<String>,
    pub result: Option<String>,
    pub opening_tag: Option<String>,
    pub start_fen: Option<String>,
    pub pgn: String,
    pub tags: Option<Vec<String>>,
    pub notes: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminImportPackGamesRequest {
    pub pgn_text: Option<String>,
    pub game: Option<AdminSingleGameInput>,
    pub default_opening_tag: Option<String>,
    pub default_tags: Option<Vec<String>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminImportPackGamesResponse {
    pub imported_count: usize,
    pub skipped_duplicate_count: usize,
    pub total_games_count: i32,
    pub pack_version: i64,
}

pub async fn admin_import_content_pack_games(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(pack_id): Path<Uuid>,
    Json(req): Json<AdminImportPackGamesRequest>,
) -> Result<Json<AdminImportPackGamesResponse>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;

    let mut parsed_items: Vec<(crate::routes::content::ParsedPgnGame, Vec<String>, String)> =
        Vec::new();
    let default_tags = clean_string_list(req.default_tags);
    let default_opening = req.default_opening_tag.as_deref().unwrap_or("").trim();

    if let Some(pgn_text) = req
        .pgn_text
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        for mut parsed in parse_pgn_batch(pgn_text) {
            if parsed.opening_tag.is_empty() && !default_opening.is_empty() {
                parsed.opening_tag = default_opening.to_string();
            }
            parsed_items.push((parsed, default_tags.clone(), String::new()));
        }
    }

    if let Some(g) = req.game {
        let mut parsed = parse_pgn_batch(&g.pgn)
            .into_iter()
            .next()
            .ok_or_else(|| ApiError::bad_request("invalid_pgn", "无法解析提交的棋谱着法"))?;
        if let Some(t) = g.title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            parsed.title = t.to_string();
        }
        if let Some(r) = g
            .red_player
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            parsed.red_player = r.to_string();
        }
        if let Some(b) = g
            .black_player
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            parsed.black_player = b.to_string();
        }
        if let Some(ev) = g.event.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            parsed.event = ev.to_string();
        }
        if let Some(d) = g
            .game_date
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            parsed.game_date = d.to_string();
        }
        if let Some(res) = g.result.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            parsed.result = res.to_string();
        }
        if let Some(op) = g
            .opening_tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            parsed.opening_tag = op.to_string();
        } else if parsed.opening_tag.is_empty() && !default_opening.is_empty() {
            parsed.opening_tag = default_opening.to_string();
        }
        if let Some(fen) = g
            .start_fen
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            parsed.start_fen = fen.to_string();
            if !parsed.moves_uci.is_empty() {
                let parts: Vec<&str> = parsed.moves_uci.split_whitespace().collect();
                parsed.fingerprint = game_fingerprint(&parsed.start_fen, &parts);
            }
        }
        let mut tags = default_tags;
        for t in clean_string_list(g.tags) {
            if !tags.iter().any(|x| x == &t) {
                tags.push(t);
            }
        }
        let notes = g.notes.as_deref().unwrap_or("").trim().to_string();
        parsed_items.push((parsed, tags, notes));
    }

    if parsed_items.is_empty() {
        return Err(ApiError::bad_request(
            "empty_pgn_import",
            "未解析到有效 PGN 对局（请确保包含着法文本）",
        ));
    }

    let mut tx = state.db.begin().await?;
    let max_order: i32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(sort_order), 0)::integer FROM content_pack_games WHERE pack_id = $1",
    )
    .bind(pack_id)
    .fetch_one(&mut *tx)
    .await?;

    let pack_exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM content_packs WHERE id = $1 FOR UPDATE")
            .bind(pack_id)
            .fetch_optional(&mut *tx)
            .await?;
    if pack_exists.is_none() {
        return Err(ApiError::not_found("pack_not_found", "专题谱包不存在"));
    }

    let mut imported = 0usize;
    let mut skipped_duplicates = 0usize;
    let mut sort_cursor = max_order + 1;

    for (parsed, tags, notes) in parsed_items {
        let affected = sqlx::query(
            r#"
            INSERT INTO content_pack_games (
                pack_id, sort_order, title, red_player, black_player, event, game_date,
                result, opening_tag, start_fen, moves_uci, pgn, fingerprint, tags, notes
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
            ON CONFLICT (pack_id, fingerprint) DO NOTHING
            "#,
        )
        .bind(pack_id)
        .bind(sort_cursor)
        .bind(&parsed.title)
        .bind(&parsed.red_player)
        .bind(&parsed.black_player)
        .bind(&parsed.event)
        .bind(&parsed.game_date)
        .bind(&parsed.result)
        .bind(&parsed.opening_tag)
        .bind(&parsed.start_fen)
        .bind(&parsed.moves_uci)
        .bind(&parsed.pgn)
        .bind(&parsed.fingerprint)
        .bind(json!(tags))
        .bind(&notes)
        .execute(&mut *tx)
        .await?
        .rows_affected();

        if affected > 0 {
            imported += 1;
            sort_cursor += 1;
        } else {
            skipped_duplicates += 1;
        }
    }

    let updated_row = sqlx::query(
        r#"
        UPDATE content_packs
        SET game_count = (SELECT COUNT(*)::integer FROM content_pack_games WHERE pack_id = $1),
            version = CASE WHEN $2 > 0 THEN version + 1 ELSE version END,
            updated_at = now()
        WHERE id = $1
        RETURNING game_count, version
        "#,
    )
    .bind(pack_id)
    .bind(imported as i64)
    .fetch_one(&mut *tx)
    .await?;

    let total_games: i32 = updated_row.get("game_count");
    let pack_version: i64 = updated_row.get("version");
    tx.commit().await?;

    write_audit_log(
        &state.db,
        None,
        "admin",
        "content.pack_games_imported",
        &ip,
        json!({
            "packId": pack_id,
            "imported": imported,
            "skippedDuplicates": skipped_duplicates,
            "packVersion": pack_version
        }),
    )
    .await;

    Ok(Json(AdminImportPackGamesResponse {
        imported_count: imported,
        skipped_duplicate_count: skipped_duplicates,
        total_games_count: total_games,
        pack_version,
    }))
}

pub async fn admin_delete_content_pack_game(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((pack_id, game_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let mut tx = state.db.begin().await?;
    let affected = sqlx::query("DELETE FROM content_pack_games WHERE pack_id = $1 AND id = $2")
        .bind(pack_id)
        .bind(game_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(ApiError::not_found("game_not_found", "谱包棋谱不存在"));
    }

    sqlx::query(
        r#"
        UPDATE content_packs
        SET game_count = (SELECT COUNT(*)::integer FROM content_pack_games WHERE pack_id = $1),
            version = version + 1,
            updated_at = now()
        WHERE id = $1
        "#,
    )
    .bind(pack_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    write_audit_log(
        &state.db,
        None,
        "admin",
        "content.pack_game_deleted",
        &ip,
        json!({ "packId": pack_id, "gameId": game_id }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminDailyPuzzleDto {
    pub id: Uuid,
    pub puzzle_date: String,
    pub title: String,
    pub category: String,
    pub difficulty: String,
    pub stars: i16,
    pub fen: String,
    pub side_to_move: String,
    pub solution_iccs: Vec<String>,
    pub hint: String,
    pub source_label: String,
    pub status: String,
    pub version: i64,
    pub updated_at: i64,
}

fn row_to_admin_daily_puzzle(r: &sqlx::postgres::PgRow) -> AdminDailyPuzzleDto {
    let d: NaiveDate = r.get("puzzle_date");
    let updated: DateTime<Utc> = r.get("updated_at");
    AdminDailyPuzzleDto {
        id: r.get("id"),
        puzzle_date: d.format("%Y-%m-%d").to_string(),
        title: r.get("title"),
        category: r.get("category"),
        difficulty: r.get("difficulty"),
        stars: r.get("stars"),
        fen: r.get("fen"),
        side_to_move: r.get("side_to_move"),
        solution_iccs: parse_tags_value(r.get("solution_iccs")),
        hint: r.get("hint"),
        source_label: r.get("source_label"),
        status: r.get("status"),
        version: r.get("version"),
        updated_at: updated.timestamp_millis(),
    }
}

#[derive(Serialize)]
pub struct AdminDailyPuzzleListResponse {
    pub puzzles: Vec<AdminDailyPuzzleDto>,
}

pub async fn admin_list_daily_puzzles(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AdminDailyPuzzleListResponse>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let rows = sqlx::query(
        r#"
        SELECT id, puzzle_date, title, category, difficulty, stars, fen, side_to_move,
               solution_iccs, hint, source_label, status, version, updated_at
        FROM daily_puzzles
        ORDER BY puzzle_date DESC
        LIMIT 100
        "#,
    )
    .fetch_all(&state.db)
    .await?;

    let puzzles = rows.iter().map(row_to_admin_daily_puzzle).collect();
    Ok(Json(AdminDailyPuzzleListResponse { puzzles }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminUpsertDailyPuzzleRequest {
    pub puzzle_date: String,
    pub title: String,
    pub category: Option<String>,
    pub difficulty: Option<String>,
    pub stars: Option<i16>,
    pub fen: String,
    pub side_to_move: Option<String>,
    pub solution_iccs: Vec<String>,
    pub hint: Option<String>,
    pub source_label: Option<String>,
    pub status: Option<String>,
}

#[derive(Serialize)]
pub struct AdminDailyPuzzleMutationResponse {
    pub puzzle: AdminDailyPuzzleDto,
}

struct ValidatedPuzzleFields {
    title: String,
    category: String,
    difficulty: String,
    stars: i16,
    fen: String,
    side_to_move: &'static str,
    normalized_iccs: Vec<String>,
    hint: String,
    source_label: String,
}

#[allow(clippy::too_many_arguments)]
fn validate_puzzle_fields(
    raw_title: &str,
    raw_category: Option<&str>,
    raw_difficulty: Option<&str>,
    raw_stars: Option<i16>,
    raw_fen: &str,
    raw_side: Option<&str>,
    raw_solution_iccs: &[String],
    raw_hint: Option<&str>,
    raw_source_label: Option<&str>,
    default_source: &str,
) -> Result<ValidatedPuzzleFields, ApiError> {
    let title = raw_title.trim();
    if title.is_empty() {
        return Err(ApiError::bad_request("invalid_title", "题目标题不能为空"));
    }
    let fen = raw_fen.trim();
    if fen.is_empty() || !fen.contains('/') {
        return Err(ApiError::bad_request("invalid_fen", "FEN 格式无效"));
    }
    let category = match raw_category.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => v.to_string(),
        None => "tactics".to_string(),
    };
    let difficulty = match raw_difficulty.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => v.to_string(),
        None => "进阶".to_string(),
    };
    let stars = raw_stars.unwrap_or(2).clamp(1, 5);
    let side_to_move = match raw_side.map(str::trim).filter(|s| !s.is_empty()) {
        Some("red") | Some("w") | Some("r") => "red",
        Some("black") | Some("b") => "black",
        Some(_) => {
            return Err(ApiError::bad_request(
                "invalid_side",
                "sideToMove 须为 red 或 black",
            ))
        }
        None => match fen.split_whitespace().nth(1) {
            Some("b") | Some("black") => "black",
            _ => "red",
        },
    };

    let mut normalized_iccs = Vec::with_capacity(raw_solution_iccs.len());
    for mv in raw_solution_iccs {
        let Some(clean) = normalize_iccs_move(mv) else {
            return Err(ApiError::bad_request(
                "invalid_iccs",
                format!("无效 ICCS 着法：{mv}（示例：h2e2）"),
            ));
        };
        normalized_iccs.push(clean);
    }
    if normalized_iccs.is_empty() {
        return Err(ApiError::bad_request(
            "empty_solution",
            "至少需要填写一步正解 ICCS 着法",
        ));
    }

    let hint = raw_hint.unwrap_or("").trim().to_string();
    let source_label = match raw_source_label.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => v.to_string(),
        None => default_source.to_string(),
    };

    Ok(ValidatedPuzzleFields {
        title: title.to_string(),
        category,
        difficulty,
        stars,
        fen: fen.to_string(),
        side_to_move,
        normalized_iccs,
        hint,
        source_label,
    })
}

pub async fn admin_upsert_daily_puzzle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminUpsertDailyPuzzleRequest>,
) -> Result<Json<AdminDailyPuzzleMutationResponse>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let puzzle_date = NaiveDate::parse_from_str(req.puzzle_date.trim(), "%Y-%m-%d")
        .map_err(|_| ApiError::bad_request("invalid_date", "puzzleDate 格式须为 YYYY-MM-DD"))?;
    let fields = validate_puzzle_fields(
        &req.title,
        req.category.as_deref(),
        req.difficulty.as_deref(),
        req.stars,
        &req.fen,
        req.side_to_move.as_deref(),
        &req.solution_iccs,
        req.hint.as_deref(),
        req.source_label.as_deref(),
        "每日精武局",
    )?;
    let status = match req.status.as_deref().unwrap_or("published").trim() {
        "draft" => "draft",
        "published" => "published",
        _ => {
            return Err(ApiError::bad_request(
                "invalid_status",
                "status 须为 draft 或 published",
            ))
        }
    };

    let row = sqlx::query(
        r#"
        INSERT INTO daily_puzzles (
            puzzle_date, title, category, difficulty, stars, fen, side_to_move,
            solution_iccs, hint, source_label, status
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        ON CONFLICT (puzzle_date) DO UPDATE
        SET title = EXCLUDED.title,
            category = EXCLUDED.category,
            difficulty = EXCLUDED.difficulty,
            stars = EXCLUDED.stars,
            fen = EXCLUDED.fen,
            side_to_move = EXCLUDED.side_to_move,
            solution_iccs = EXCLUDED.solution_iccs,
            hint = EXCLUDED.hint,
            source_label = EXCLUDED.source_label,
            status = EXCLUDED.status,
            version = daily_puzzles.version + 1,
            updated_at = now()
        RETURNING id, puzzle_date, title, category, difficulty, stars, fen, side_to_move,
                  solution_iccs, hint, source_label, status, version, updated_at
        "#,
    )
    .bind(puzzle_date)
    .bind(&fields.title)
    .bind(&fields.category)
    .bind(&fields.difficulty)
    .bind(fields.stars)
    .bind(&fields.fen)
    .bind(fields.side_to_move)
    .bind(json!(fields.normalized_iccs))
    .bind(&fields.hint)
    .bind(&fields.source_label)
    .bind(status)
    .fetch_one(&state.db)
    .await?;

    let puzzle = row_to_admin_daily_puzzle(&row);
    write_audit_log(
        &state.db,
        None,
        "admin",
        "content.daily_puzzle_upserted",
        &ip,
        json!({
            "puzzleId": puzzle.id,
            "puzzleDate": puzzle.puzzle_date,
            "status": puzzle.status,
            "version": puzzle.version
        }),
    )
    .await;

    Ok(Json(AdminDailyPuzzleMutationResponse { puzzle }))
}

pub async fn admin_delete_daily_puzzle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(puzzle_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let affected = sqlx::query("DELETE FROM daily_puzzles WHERE id = $1")
        .bind(puzzle_id)
        .execute(&state.db)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(ApiError::not_found(
            "daily_puzzle_not_found",
            "每日一局记录不存在",
        ));
    }
    write_audit_log(
        &state.db,
        None,
        "admin",
        "content.daily_puzzle_deleted",
        &ip,
        json!({ "puzzleId": puzzle_id }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminPuzzlePoolItemDto {
    pub id: Uuid,
    pub pool_order: i32,
    pub fingerprint: String,
    pub title: String,
    pub category: String,
    pub difficulty: String,
    pub stars: i16,
    pub fen: String,
    pub side_to_move: String,
    pub solution_iccs: Vec<String>,
    pub hint: String,
    pub source_label: String,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

fn row_to_admin_pool_puzzle(r: &sqlx::postgres::PgRow) -> AdminPuzzlePoolItemDto {
    let created: DateTime<Utc> = r.get("created_at");
    let updated: DateTime<Utc> = r.get("updated_at");
    AdminPuzzlePoolItemDto {
        id: r.get("id"),
        pool_order: r.get("pool_order"),
        fingerprint: r.get("fingerprint"),
        title: r.get("title"),
        category: r.get("category"),
        difficulty: r.get("difficulty"),
        stars: r.get("stars"),
        fen: r.get("fen"),
        side_to_move: r.get("side_to_move"),
        solution_iccs: parse_tags_value(r.get("solution_iccs")),
        hint: r.get("hint"),
        source_label: r.get("source_label"),
        enabled: r.get("enabled"),
        created_at: created.timestamp_millis(),
        updated_at: updated.timestamp_millis(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminPuzzlePoolQuery {
    pub enabled: Option<bool>,
    pub limit: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminPuzzlePoolListResponse {
    pub puzzles: Vec<AdminPuzzlePoolItemDto>,
    pub total_count: i64,
    pub enabled_count: i64,
}

pub async fn admin_list_puzzle_pool(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AdminPuzzlePoolQuery>,
) -> Result<Json<AdminPuzzlePoolListResponse>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let limit = query.limit.unwrap_or(200).clamp(1, 500);

    let counts = sqlx::query(
        r#"
        SELECT
            COUNT(*)::bigint AS total_count,
            COUNT(*) FILTER (WHERE enabled = true)::bigint AS enabled_count
        FROM puzzle_pool
        "#,
    )
    .fetch_one(&state.db)
    .await?;

    let rows = sqlx::query(
        r#"
        SELECT id, pool_order, fingerprint, title, category, difficulty, stars, fen, side_to_move,
               solution_iccs, hint, source_label, enabled, created_at, updated_at
        FROM puzzle_pool
        WHERE ($1::boolean IS NULL OR enabled = $1)
        ORDER BY pool_order DESC, created_at DESC
        LIMIT $2
        "#,
    )
    .bind(query.enabled)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;

    Ok(Json(AdminPuzzlePoolListResponse {
        puzzles: rows.iter().map(row_to_admin_pool_puzzle).collect(),
        total_count: counts.get("total_count"),
        enabled_count: counts.get("enabled_count"),
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminImportPuzzlePoolItem {
    pub title: String,
    pub category: Option<String>,
    pub difficulty: Option<String>,
    pub stars: Option<i16>,
    pub fen: String,
    pub side_to_move: Option<String>,
    pub solution_iccs: Vec<String>,
    #[serde(alias = "hintIdea")]
    pub hint: Option<String>,
    #[serde(alias = "source")]
    pub source_label: Option<String>,
    pub enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminImportPuzzlePoolRequest {
    pub puzzles: Vec<AdminImportPuzzlePoolItem>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminImportPuzzlePoolResponse {
    pub imported_count: usize,
    pub skipped_duplicate_count: usize,
    pub invalid_count: usize,
    pub enabled_pool_count: i64,
    pub total_pool_count: i64,
}

pub async fn admin_import_puzzle_pool(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminImportPuzzlePoolRequest>,
) -> Result<Json<AdminImportPuzzlePoolResponse>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    if req.puzzles.is_empty() {
        return Err(ApiError::bad_request(
            "empty_puzzles",
            "puzzles 数组不能为空",
        ));
    }
    if req.puzzles.len() > 500 {
        return Err(ApiError::bad_request(
            "batch_too_large",
            "单次最多导入 500 道题库残局",
        ));
    }

    let mut prepared = Vec::with_capacity(req.puzzles.len());
    for (idx, item) in req.puzzles.iter().enumerate() {
        let fields = validate_puzzle_fields(
            &item.title,
            item.category.as_deref(),
            item.difficulty.as_deref(),
            item.stars,
            &item.fen,
            item.side_to_move.as_deref(),
            &item.solution_iccs,
            item.hint.as_deref(),
            item.source_label.as_deref(),
            "云端精选残局",
        )
        .map_err(|err| {
            let reason = err.body.detail.unwrap_or(err.body.title);
            ApiError::bad_request(
                err.body.code,
                format!("第 {} 题校验失败：{}", idx + 1, reason),
            )
        })?;
        let fingerprint = puzzle_fingerprint(&fields.fen, &fields.normalized_iccs);
        let enabled = item.enabled.unwrap_or(true);
        prepared.push((fields, fingerprint, enabled));
    }

    let total_received = prepared.len();
    let mut inserted_count = 0usize;
    let mut skipped_duplicates = 0usize;
    let mut tx = state.db.begin().await?;

    for (fields, fingerprint, enabled) in prepared {
        let res = sqlx::query(
            r#"
            INSERT INTO puzzle_pool (
                fingerprint, title, category, difficulty, stars, fen, side_to_move,
                solution_iccs, hint, source_label, enabled
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            ON CONFLICT (fingerprint) DO NOTHING
            "#,
        )
        .bind(fingerprint)
        .bind(fields.title)
        .bind(fields.category)
        .bind(fields.difficulty)
        .bind(fields.stars)
        .bind(fields.fen)
        .bind(fields.side_to_move)
        .bind(json!(fields.normalized_iccs))
        .bind(fields.hint)
        .bind(fields.source_label)
        .bind(enabled)
        .execute(&mut *tx)
        .await?;

        if res.rows_affected() > 0 {
            inserted_count += 1;
        } else {
            skipped_duplicates += 1;
        }
    }

    tx.commit().await?;

    let pool_counts = sqlx::query(
        r#"
        SELECT
            COUNT(*)::bigint AS total_pool_count,
            COUNT(*) FILTER (WHERE enabled = true)::bigint AS enabled_pool_count
        FROM puzzle_pool
        "#,
    )
    .fetch_one(&state.db)
    .await?;

    write_audit_log(
        &state.db,
        None,
        "admin",
        "content.puzzle_pool_imported",
        &ip,
        json!({
            "importedCount": inserted_count,
            "skippedDuplicateCount": skipped_duplicates,
            "totalReceived": total_received
        }),
    )
    .await;

    Ok(Json(AdminImportPuzzlePoolResponse {
        imported_count: inserted_count,
        skipped_duplicate_count: skipped_duplicates,
        invalid_count: 0,
        enabled_pool_count: pool_counts.get("enabled_pool_count"),
        total_pool_count: pool_counts.get("total_pool_count"),
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminPatchPuzzlePoolRequest {
    pub enabled: Option<bool>,
    pub title: Option<String>,
    pub category: Option<String>,
    pub difficulty: Option<String>,
    pub stars: Option<i16>,
    #[serde(alias = "hintIdea")]
    pub hint: Option<String>,
    #[serde(alias = "source")]
    pub source_label: Option<String>,
}

#[derive(Serialize)]
pub struct AdminPuzzlePoolMutationResponse {
    pub puzzle: AdminPuzzlePoolItemDto,
}

pub async fn admin_patch_puzzle_pool(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(puzzle_id): Path<Uuid>,
    Json(req): Json<AdminPatchPuzzlePoolRequest>,
) -> Result<Json<AdminPuzzlePoolMutationResponse>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;

    let clean_title = match req.title.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ApiError::bad_request("invalid_title", "题目标题不能为空"));
            }
            Some(trimmed.to_string())
        }
        None => None,
    };
    let clean_category = req
        .category
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let clean_difficulty = req
        .difficulty
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let clean_stars = req.stars.map(|s| s.clamp(1, 5));
    let clean_hint = req.hint.as_deref().map(str::trim).map(str::to_string);
    let clean_source = req
        .source_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let row = sqlx::query(
        r#"
        UPDATE puzzle_pool
        SET enabled = COALESCE($2, enabled),
            title = COALESCE($3, title),
            category = COALESCE($4, category),
            difficulty = COALESCE($5, difficulty),
            stars = COALESCE($6, stars),
            hint = COALESCE($7, hint),
            source_label = COALESCE($8, source_label),
            updated_at = now()
        WHERE id = $1
        RETURNING id, pool_order, fingerprint, title, category, difficulty, stars, fen, side_to_move,
                  solution_iccs, hint, source_label, enabled, created_at, updated_at
        "#,
    )
    .bind(puzzle_id)
    .bind(req.enabled)
    .bind(clean_title)
    .bind(clean_category)
    .bind(clean_difficulty)
    .bind(clean_stars)
    .bind(clean_hint)
    .bind(clean_source)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("puzzle_pool_not_found", "轮播题库记录不存在"))?;

    let puzzle = row_to_admin_pool_puzzle(&row);
    write_audit_log(
        &state.db,
        None,
        "admin",
        "content.puzzle_pool_toggled",
        &ip,
        json!({ "puzzleId": puzzle.id, "enabled": puzzle.enabled }),
    )
    .await;

    Ok(Json(AdminPuzzlePoolMutationResponse { puzzle }))
}

pub async fn admin_delete_puzzle_pool(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(puzzle_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let affected = sqlx::query("DELETE FROM puzzle_pool WHERE id = $1")
        .bind(puzzle_id)
        .execute(&state.db)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(ApiError::not_found(
            "puzzle_pool_not_found",
            "轮播题库记录不存在",
        ));
    }
    write_audit_log(
        &state.db,
        None,
        "admin",
        "content.puzzle_pool_deleted",
        &ip,
        json!({ "puzzleId": puzzle_id }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminBillingOrdersQuery {
    pub status: Option<String>,
    pub channel: Option<String>,
    pub q: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

pub async fn admin_list_billing_orders(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AdminBillingOrdersQuery>,
) -> Result<Json<Value>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let res = crate::services::billing::admin_list_orders(
        &state.db,
        query.status.as_deref(),
        query.channel.as_deref(),
        query.q.as_deref(),
        query.limit.unwrap_or(50),
        query.offset.unwrap_or(0),
    )
    .await?;
    Ok(Json(json!({
        "total": res.total,
        "stats": res.stats,
        "orders": res.orders,
    })))
}

pub async fn admin_list_billing_skus(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let skus = crate::services::billing::admin_list_skus(&state.db).await?;
    Ok(Json(json!({ "skus": skus })))
}

pub async fn admin_create_billing_sku(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<crate::services::billing::CreateBillingSkuInput>,
) -> Result<Json<Value>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let sku = crate::services::billing::admin_create_sku(&state.db, req).await?;
    write_audit_log(
        &state.db,
        None,
        "admin",
        "billing.sku_created",
        &ip,
        json!({
            "code": sku.code,
            "name": sku.name,
            "planCode": sku.plan_code,
            "priceCents": sku.price_cents,
            "originalPriceCents": sku.original_price_cents,
            "durationDays": sku.duration_days,
            "active": sku.active,
        }),
    )
    .await;
    Ok(Json(json!({ "sku": sku })))
}

pub async fn admin_patch_billing_sku(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(code): Path<String>,
    Json(req): Json<crate::services::billing::UpdateBillingSkuInput>,
) -> Result<Json<Value>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let (before, after) = crate::services::billing::admin_update_sku(&state.db, &code, req).await?;
    write_audit_log(
        &state.db,
        None,
        "admin",
        "billing.sku_updated",
        &ip,
        json!({
            "code": after.code,
            "before": {
                "priceCents": before.price_cents,
                "originalPriceCents": before.original_price_cents,
                "planCode": before.plan_code,
                "durationDays": before.duration_days,
                "active": before.active,
            },
            "after": {
                "priceCents": after.price_cents,
                "originalPriceCents": after.original_price_cents,
                "planCode": after.plan_code,
                "durationDays": after.duration_days,
                "active": after.active,
            },
        }),
    )
    .await;
    Ok(Json(json!({ "sku": after })))
}

pub async fn admin_list_plans(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let plans = crate::services::billing::admin_list_plans(&state.db).await?;
    Ok(Json(json!({ "plans": plans })))
}

pub async fn admin_update_plan(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(code): Path<String>,
    Json(req): Json<crate::services::billing::UpdatePlanInput>,
) -> Result<Json<Value>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let (before, after) =
        crate::services::billing::admin_update_plan(&state.db, &code, req).await?;
    write_audit_log(
        &state.db,
        None,
        "admin",
        "plans.updated",
        &ip,
        json!({
            "code": after.code,
            "before": before,
            "after": after,
        }),
    )
    .await;
    Ok(Json(json!({ "plan": after })))
}

pub async fn admin_list_billing_coupons(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let coupons = crate::services::billing::admin_list_coupons(&state.db).await?;
    Ok(Json(json!({ "coupons": coupons })))
}

pub async fn admin_create_billing_coupon(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<crate::services::billing::CreateCouponInput>,
) -> Result<Json<Value>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let coupon = crate::services::billing::admin_create_coupon(&state.db, req).await?;
    write_audit_log(
        &state.db,
        None,
        "admin",
        "billing.coupon_created",
        &ip,
        json!({
            "code": coupon.code,
            "discountType": coupon.discount_type,
            "discountValue": coupon.discount_value,
            "campaignTag": coupon.campaign_tag,
        }),
    )
    .await;
    Ok(Json(json!({ "coupon": coupon })))
}

pub async fn admin_patch_billing_coupon(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(coupon_id): Path<Uuid>,
    Json(req): Json<crate::services::billing::PatchCouponInput>,
) -> Result<Json<Value>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let coupon = crate::services::billing::admin_patch_coupon(&state.db, coupon_id, req).await?;
    write_audit_log(
        &state.db,
        None,
        "admin",
        "billing.coupon_updated",
        &ip,
        json!({
            "couponId": coupon.id,
            "code": coupon.code,
            "active": coupon.active,
        }),
    )
    .await;
    Ok(Json(json!({ "coupon": coupon })))
}

pub async fn admin_list_messages(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let campaigns = crate::services::messages::admin_list_campaigns(&state.db).await?;
    let direct_messages =
        crate::services::messages::admin_list_direct_messages(&state.db, 100).await?;
    Ok(Json(json!({
        "campaigns": campaigns,
        "directMessages": direct_messages,
    })))
}

pub async fn admin_broadcast_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<crate::services::messages::AdminBroadcastInput>,
) -> Result<Json<Value>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let campaign = crate::services::messages::admin_create_campaign(&state.db, req).await?;
    write_audit_log(
        &state.db,
        None,
        "admin",
        "messages.campaign_created",
        &ip,
        json!({
            "campaignId": campaign.id,
            "category": campaign.category,
            "title": campaign.title,
            "audience": campaign.audience,
            "platforms": campaign.platforms,
        }),
    )
    .await;
    Ok(Json(json!({ "campaign": campaign })))
}

pub async fn admin_direct_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<crate::services::messages::AdminDirectMessageInput>,
) -> Result<Json<Value>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let target_user_id = req.user_id;
    let title_copy = req.title.trim().to_string();
    let msg_id = crate::services::messages::admin_send_direct_message(&state.db, req).await?;
    write_audit_log(
        &state.db,
        Some(target_user_id),
        "admin",
        "messages.direct_sent",
        &ip,
        json!({
            "messageId": msg_id,
            "title": title_copy,
        }),
    )
    .await;
    Ok(Json(json!({ "messageId": msg_id })))
}

pub async fn admin_patch_campaign(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(campaign_id): Path<Uuid>,
    Json(req): Json<crate::services::messages::AdminPatchCampaignInput>,
) -> Result<StatusCode, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    crate::services::messages::admin_set_campaign_active(&state.db, campaign_id, req.active)
        .await?;
    write_audit_log(
        &state.db,
        None,
        "admin",
        "messages.campaign_toggled",
        &ip,
        json!({ "campaignId": campaign_id, "active": req.active }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn admin_delete_campaign(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(campaign_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let title = crate::services::messages::admin_delete_campaign(&state.db, campaign_id).await?;
    write_audit_log(
        &state.db,
        None,
        "admin",
        "messages.campaign_deleted",
        &ip,
        json!({ "campaignId": campaign_id, "title": title }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// =========================================================================
// P2: KOL/Streamer CPS Affiliates & AI Credits Admin Endpoints
// =========================================================================

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminAffiliateCommissionsQuery {
    #[serde(default)]
    pub partner_code: Option<String>,
}

pub async fn admin_list_affiliates(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let items = crate::services::billing::admin_list_affiliates(&state.db).await?;
    Ok(Json(json!({ "affiliates": items })))
}

pub async fn admin_upsert_affiliate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<crate::services::billing::AdminUpsertAffiliateInput>,
) -> Result<Json<crate::services::billing::AdminAffiliatePartnerDto>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let saved = crate::services::billing::admin_upsert_affiliate(&state.db, req).await?;
    write_audit_log(
        &state.db,
        None,
        "admin",
        "affiliates.upserted",
        &ip,
        json!({
            "code": saved.code,
            "commissionBps": saved.commission_bps,
            "enabled": saved.enabled,
        }),
    )
    .await;
    Ok(Json(saved))
}

pub async fn admin_list_affiliate_commissions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AdminAffiliateCommissionsQuery>,
) -> Result<Json<Value>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let items = crate::services::billing::admin_list_affiliate_commissions(
        &state.db,
        query.partner_code.as_deref(),
    )
    .await?;
    Ok(Json(json!({ "commissions": items })))
}

pub async fn admin_patch_affiliate_commission(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(commission_id): Path<Uuid>,
    Json(req): Json<crate::services::billing::PatchAffiliateCommissionInput>,
) -> Result<Json<Value>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let updated = crate::services::billing::admin_update_affiliate_commission_status(
        &state.db,
        commission_id,
        req,
    )
    .await?;
    write_audit_log(
        &state.db,
        Some(updated.user_id),
        "admin",
        "affiliates.commission_updated",
        &ip,
        json!({
            "commissionId": updated.id,
            "partnerCode": updated.partner_code,
            "status": updated.status,
            "commissionCents": updated.commission_cents,
        }),
    )
    .await;
    Ok(Json(json!({ "commission": updated })))
}

pub async fn admin_adjust_user_credits(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
    Json(req): Json<crate::services::billing::AdminAdjustCreditsInput>,
) -> Result<Json<crate::services::billing::AdminAdjustCreditsResponse>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let reason_copy = req.reason.clone();
    let res = crate::services::billing::admin_adjust_user_credits(&state.db, user_id, req).await?;
    write_audit_log(
        &state.db,
        Some(user_id),
        "admin",
        "credits.adjusted",
        &ip,
        json!({
            "delta": res.delta,
            "balanceAfter": res.balance_after,
            "reason": reason_copy,
        }),
    )
    .await;
    Ok(Json(res))
}

pub async fn admin_run_expiry_reminders(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<crate::services::messages::ExpiryReminderRunStats>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let stats = crate::services::messages::run_gentle_expiry_reminders(
        &state.db,
        &state.wechat,
        state.ephemeral.as_ref(),
        &state.config.weapp_subscribe,
    )
    .await?;
    write_audit_log(
        &state.db,
        None,
        "admin",
        "messages.expiry_reminders_run",
        &ip,
        json!({
            "scannedUsers": stats.scanned_users,
            "sentMessages": stats.sent_messages,
            "weappSent": stats.weapp_sent,
        }),
    )
    .await;
    Ok(Json(stats))
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AdminDailyTrainReminderQuery {
    pub limit: Option<i64>,
}

pub async fn admin_run_daily_train_reminders(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AdminDailyTrainReminderQuery>,
) -> Result<Json<crate::services::messages::DailyTrainReminderRunStats>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let stats = crate::services::messages::run_daily_train_reminders(
        &state.db,
        &state.wechat,
        state.ephemeral.as_ref(),
        &state.config.weapp_subscribe,
        query.limit,
    )
    .await?;
    write_audit_log(
        &state.db,
        None,
        "admin",
        "messages.daily_train_reminders_run",
        &ip,
        json!({
            "scannedUsers": stats.scanned_users,
            "sentMessages": stats.sent_messages,
            "failed": stats.failed,
        }),
    )
    .await;
    Ok(Json(stats))
}

pub async fn admin_weapp_subscription_stats(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<crate::services::messages::WeappSubscriptionStatsResponse>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let stats = crate::services::messages::get_weapp_subscription_stats(&state.db).await?;
    Ok(Json(stats))
}
