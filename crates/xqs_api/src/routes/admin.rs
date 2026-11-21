//! Commercial-grade Web Admin Console & `/v1/admin/*` management API.
//!
//! Security layers:
//! 1. Access mode gate (`public` | `loopback` | `disabled`) — returns `404` when disabled or
//!    when `loopback` mode rejects proxied public internet traffic.
//! 2. Redis brute-force lockout (`admin:fail:{ip}`: 5 failed attempts -> 30-minute IP freeze).
//! 3. Constant-time SHA-256 verification of high-entropy `XQS_ADMIN_TOKEN`, issuing short-lived
//!    opaque admin session tokens (`adm_<64_hex>`) stored as SHA-256 hashes in Redis.
//! 4. Parameterized `sqlx` queries + immutable `audit_log` entries on all login and write actions.

use std::net::IpAddr;

use axum::extract::{Path, Query, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::config::Config;
use crate::error::ApiError;
use crate::routes::account::hash_redeem_code;
use crate::services::entitlements::load_effective_entitlement_pool;
use crate::state::AppState;

const ADMIN_UI_HTML: &str = include_str!("../admin_ui.html");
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

fn enforce_access_mode<'a>(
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

async fn write_audit_log(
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
        "admin_auth_failed",
        ip,
        json!({ "reason": reason, "failCount": count }),
    )
    .await;
    if count >= ADMIN_LOCKOUT_THRESHOLD {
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

async fn verify_admin_request(state: &AppState, headers: &HeaderMap) -> Result<String, ApiError> {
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

/// Serves the embedded single-binary Web Admin Console (`/admin`).
pub async fn admin_ui_page(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let _ = enforce_access_mode(&headers, &state.config)?;
    Ok((
        StatusCode::OK,
        [
            (CONTENT_TYPE, "text/html; charset=utf-8"),
            (CACHE_CONTROL, "no-store, no-cache, must-revalidate"),
            (X_FRAME_OPTIONS, "DENY"),
            (X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (
                CONTENT_SECURITY_POLICY,
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
            ),
        ],
        ADMIN_UI_HTML,
    )
        .into_response())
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
        "admin_login_success",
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
    write_audit_log(&state.db, None, "admin", "admin_logout", &ip, json!({})).await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminOverviewResponse {
    pub total_users: i64,
    pub active_users: i64,
    pub banned_users: i64,
    pub active_members: i64,
    pub active_sessions: i64,
    pub total_synced_games: i64,
    pub total_synced_records: i64,
    pub total_sync_storage_bytes: i64,
    pub total_redeem_codes: i64,
    pub used_redeem_codes: i64,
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

    let active_members: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(DISTINCT user_id)::bigint
        FROM entitlements
        WHERE plan_code = 'member' AND (ends_at IS NULL OR ends_at > $1)
        "#,
    )
    .bind(now)
    .fetch_one(&state.db)
    .await?;

    let active_sessions: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM sessions WHERE revoked_at IS NULL AND expires_at > $1",
    )
    .bind(now)
    .fetch_one(&state.db)
    .await?;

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

    let code_row = sqlx::query(
        r#"
        SELECT
            COUNT(*)::bigint AS total_codes,
            COUNT(*) FILTER (WHERE used_count > 0)::bigint AS used_codes
        FROM redeem_codes
        "#,
    )
    .fetch_one(&state.db)
    .await?;

    Ok(Json(AdminOverviewResponse {
        total_users: user_row.get("total_users"),
        active_users: user_row.get("active_users"),
        banned_users: user_row.get("banned_users"),
        active_members,
        active_sessions,
        total_synced_games: sync_row.get("games_cnt"),
        total_synced_records: sync_row.get("records_cnt"),
        total_sync_storage_bytes: sync_row.get("total_bytes"),
        total_redeem_codes: code_row.get("total_codes"),
        used_redeem_codes: code_row.get("used_codes"),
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
    pub synced_games_count: i64,
    pub total_sync_bytes: i64,
    pub active_devices_count: i64,
    pub identities: Vec<AdminIdentityDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminUsersListResponse {
    pub total: i64,
    pub users: Vec<AdminUserSummaryDto>,
}

pub async fn list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AdminUsersQuery>,
) -> Result<Json<AdminUsersListResponse>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let now = Utc::now();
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
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);

    let total: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)::bigint
        FROM users u
        WHERE ($1::text IS NULL OR u.nickname ILIKE $1 OR u.id::text ILIKE $1
               OR EXISTS (SELECT 1 FROM identities i WHERE i.user_id = u.id AND i.provider_uid ILIKE $1))
          AND ($2::text IS NULL OR u.status = $2)
          AND ($3::text IS NULL OR (
               CASE WHEN EXISTS (
                   SELECT 1 FROM entitlements e
                   WHERE e.user_id = u.id AND e.plan_code = 'member' AND (e.ends_at IS NULL OR e.ends_at > $4)
               ) THEN 'member' ELSE 'free' END
          ) = $3)
        "#,
    )
    .bind(q.as_deref())
    .bind(status_filter)
    .bind(plan_filter)
    .bind(now)
    .fetch_one(&state.db)
    .await?;

    let rows = sqlx::query(
        r#"
        SELECT
            u.id,
            u.nickname,
            u.status,
            u.sync_seq,
            u.created_at,
            u.updated_at,
            (
                SELECT MAX(e.ends_at)
                FROM entitlements e
                WHERE e.user_id = u.id AND e.plan_code = 'member' AND (e.ends_at IS NULL OR e.ends_at > $4)
            ) AS member_expires_at,
            EXISTS (
                SELECT 1
                FROM entitlements e
                WHERE e.user_id = u.id AND e.plan_code = 'member' AND (e.ends_at IS NULL OR e.ends_at > $4)
            ) AS is_member,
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
          AND ($3::text IS NULL OR (
               CASE WHEN EXISTS (
                   SELECT 1 FROM entitlements e
                   WHERE e.user_id = u.id AND e.plan_code = 'member' AND (e.ends_at IS NULL OR e.ends_at > $4)
               ) THEN 'member' ELSE 'free' END
          ) = $3)
        ORDER BY u.created_at DESC
        LIMIT $5 OFFSET $6
        "#,
    )
    .bind(q.as_deref())
    .bind(status_filter)
    .bind(plan_filter)
    .bind(now)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db)
    .await?;

    let mut users = Vec::with_capacity(rows.len());
    for row in rows {
        let uid: Uuid = row.get("id");
        let is_member: bool = row.get("is_member");
        let member_expires_at: Option<DateTime<Utc>> = row.get("member_expires_at");
        let created_at: DateTime<Utc> = row.get("created_at");
        let updated_at: DateTime<Utc> = row.get("updated_at");

        let id_rows = sqlx::query(
            "SELECT provider, provider_uid, last_used_at FROM identities WHERE user_id = $1 ORDER BY created_at ASC",
        )
        .bind(uid)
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

        users.push(AdminUserSummaryDto {
            user_id: uid,
            nickname: row.get("nickname"),
            status: row.get("status"),
            sync_seq: row.get("sync_seq"),
            created_at: created_at.timestamp_millis(),
            updated_at: updated_at.timestamp_millis(),
            plan_code: if is_member {
                "member".to_string()
            } else {
                "free".to_string()
            },
            plan_expires_at: member_expires_at.map(|dt| dt.timestamp_millis()),
            synced_games_count: row.get("synced_games_count"),
            total_sync_bytes: row.get("total_sync_bytes"),
            active_devices_count: row.get("active_devices_count"),
            identities,
        });
    }

    Ok(Json(AdminUsersListResponse { total, users }))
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
    write_audit_log(
        &state.db,
        Some(user_id),
        "admin",
        "admin_patch_user",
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
    pub duration_days: i64,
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
    if req.duration_days <= 0 || req.duration_days > 36_500 {
        return Err(ApiError::bad_request(
            "invalid_duration",
            "会员天数需在 1 ~ 36500 天之间",
        ));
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

    let base_start = current_max_end.unwrap_or(now);
    let ends_at = base_start + Duration::days(req.duration_days);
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

    write_audit_log(
        &state.db,
        Some(user_id),
        "admin",
        "admin_grant_entitlement",
        &ip,
        json!({
            "entitlementId": ent_id,
            "planCode": plan_code,
            "durationDays": req.duration_days,
            "endsAt": ends_at.timestamp_millis(),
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
        ends_at: Some(ends_at.timestamp_millis()),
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
        "admin_revoke_entitlement",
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
        "admin_revoke_session",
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
    pub created_at: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminRedemptionRowDto {
    pub id: Uuid,
    pub code_id: Uuid,
    pub batch: String,
    pub user_id: Uuid,
    pub nickname: String,
    pub redeemed_at: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminRedeemCodesListResponse {
    pub codes: Vec<AdminRedeemCodeRowDto>,
    pub redemptions: Vec<AdminRedemptionRowDto>,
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
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);

    let code_rows = sqlx::query(
        r#"
        SELECT id, batch, plan_code, duration_days, max_uses, used_count, expires_at, created_at
        FROM redeem_codes
        WHERE ($1::text IS NULL OR batch = $1)
        ORDER BY created_at DESC
        LIMIT $2 OFFSET $3
        "#,
    )
    .bind(batch_filter)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db)
    .await?;

    let codes = code_rows
        .into_iter()
        .map(|r| {
            let exp: Option<DateTime<Utc>> = r.get("expires_at");
            let created: DateTime<Utc> = r.get("created_at");
            AdminRedeemCodeRowDto {
                id: r.get("id"),
                batch: r.get("batch"),
                plan_code: r.get("plan_code"),
                duration_days: r.get("duration_days"),
                max_uses: r.get("max_uses"),
                used_count: r.get("used_count"),
                expires_at: exp.map(|dt| dt.timestamp_millis()),
                created_at: created.timestamp_millis(),
            }
        })
        .collect();

    let red_rows = sqlx::query(
        r#"
        SELECT r.id, r.code_id, c.batch, r.user_id, u.nickname, r.redeemed_at
        FROM redemptions r
        JOIN redeem_codes c ON c.id = r.code_id
        JOIN users u ON u.id = r.user_id
        WHERE ($1::text IS NULL OR c.batch = $1)
        ORDER BY r.redeemed_at DESC
        LIMIT 50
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
                user_id: r.get("user_id"),
                nickname: r.get("nickname"),
                redeemed_at: at.timestamp_millis(),
            }
        })
        .collect();

    Ok(Json(AdminRedeemCodesListResponse { codes, redemptions }))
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
        "admin_generate_redeem_codes",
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminSyncRecordsQuery {
    pub user_id: Option<Uuid>,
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

    let total: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)::bigint
        FROM sync_records sr
        WHERE ($1::uuid IS NULL OR sr.user_id = $1)
          AND ($2::text IS NULL OR sr.entity_type = $2)
          AND ($3::bool OR NOT sr.deleted)
        "#,
    )
    .bind(query.user_id)
    .bind(entity_type)
    .bind(include_deleted)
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
        ORDER BY sr.updated_at DESC
        LIMIT $4 OFFSET $5
        "#,
    )
    .bind(query.user_id)
    .bind(entity_type)
    .bind(include_deleted)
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
            "admin_hard_delete_sync_record"
        } else {
            "admin_soft_delete_sync_record"
        },
        &ip,
        json!({ "entityType": entity_type, "entityId": entity_id, "hard": hard }),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct AdminAuditQuery {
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
    pub logs: Vec<AdminAuditRowDto>,
}

pub async fn list_audit_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AdminAuditQuery>,
) -> Result<Json<AdminAuditListResponse>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);

    let rows = sqlx::query(
        r#"
        SELECT id, user_id, actor, action, detail, HOST(ip) AS ip_str, created_at
        FROM audit_log
        ORDER BY id DESC
        LIMIT $1 OFFSET $2
        "#,
    )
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

    Ok(Json(AdminAuditListResponse { logs }))
}
