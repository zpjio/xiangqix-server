//! User-submitted board recognition feedback endpoints & admin review/export APIs.

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::{engine::general_purpose::STANDARD as Base64, Engine};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use xq_sync_proto::{MessageActionType, MessageCategory};

use crate::error::ApiError;
use crate::extractors::AuthUser;
use crate::routes::admin::{verify_admin_request, write_audit_log};
use crate::services::ai_gateway::shanghai_day_key;
use crate::services::messages::{insert_direct_message_tx, DirectMessageInsert};
use crate::state::AppState;

const MAX_IMAGE_DATA_URL_LEN: usize = 2_400_000;
const MAX_DECODED_IMAGE_BYTES: usize = 1_500_000;
const DAILY_FEEDBACK_LIMIT: i64 = 20;
const DAILY_COUNTER_TTL_SEC: u64 = 48 * 3600;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmitVisionFeedbackRequest {
    pub image_data_url: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub app_name: String,
    #[serde(default)]
    pub predicted_fen: String,
    #[serde(default)]
    pub corrected_fen: String,
    #[serde(default)]
    pub orientation: String,
    #[serde(default)]
    pub model_id: String,
    #[serde(default)]
    pub confidence_pct: Option<i16>,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub app_version: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmitVisionFeedbackResponse {
    pub ok: bool,
    pub id: Uuid,
    pub oss_key: String,
    pub deduplicated: bool,
    pub message: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminListFeedbackQuery {
    pub status: Option<String>,
    pub app_name: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VisionFeedbackItemDto {
    pub id: Uuid,
    pub user_id: Uuid,
    pub source: String,
    pub app_name: String,
    pub image_sha256: String,
    pub oss_key: String,
    pub image_bytes: i32,
    pub predicted_fen: String,
    pub corrected_fen: String,
    pub orientation: String,
    pub model_id: String,
    pub confidence_pct: Option<i16>,
    pub platform: String,
    pub app_version: String,
    pub note: String,
    pub status: String,
    pub fixed_in_model_version: Option<String>,
    pub notified_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VisionFeedbackAppStatDto {
    pub app_name: String,
    pub count: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminListFeedbackResponse {
    pub items: Vec<VisionFeedbackItemDto>,
    pub total: i64,
    pub app_stats: Vec<VisionFeedbackAppStatDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminUpdateFeedbackRequest {
    pub status: Option<String>,
    pub fixed_in_model_version: Option<String>,
    pub mark_notified: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminNotifyFeedbackRequest {
    pub model_version: String,
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub dry_run: Option<bool>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminNotifyFeedbackResponse {
    pub ok: bool,
    pub dry_run: bool,
    pub model_version: String,
    pub app_name: Option<String>,
    pub notified_users: usize,
    pub updated_samples: usize,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminBatchUpdateFeedbackRequest {
    pub ids: Vec<Uuid>,
    pub status: Option<String>,
    pub fixed_in_model_version: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminExportFeedbackQuery {
    pub status: Option<String>,
    pub app_name: Option<String>,
    pub limit: Option<i64>,
}

struct DecodedImage {
    bytes: Vec<u8>,
    content_type: &'static str,
    ext: &'static str,
}

fn decode_image_data_url(raw: &str) -> Result<DecodedImage, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_IMAGE_DATA_URL_LEN {
        return Err("图片数据为空或超出大小限制（请保持在 1.5MB 以内）");
    }
    let Some((header, payload)) = trimmed.split_once(";base64,") else {
        return Err("图片格式无效，需为 base64 Data URL");
    };
    let (content_type, ext) = match header.to_ascii_lowercase().as_str() {
        "data:image/jpeg" | "data:image/jpg" => ("image/jpeg", "jpg"),
        "data:image/png" => ("image/png", "png"),
        "data:image/webp" => ("image/webp", "webp"),
        _ => return Err("仅支持 JPEG / PNG / WebP 棋盘截图"),
    };
    let bytes = Base64
        .decode(payload.trim())
        .map_err(|_| "图片 base64 解码失败")?;
    if bytes.is_empty() || bytes.len() > MAX_DECODED_IMAGE_BYTES {
        return Err("图片体积超出限制（最大 1.5MB）");
    }
    let valid_magic = match ext {
        "jpg" => bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF,
        "png" => bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n",
        "webp" => bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP",
        _ => false,
    };
    if !valid_magic {
        return Err("图片文件内容与声明格式不符");
    }
    Ok(DecodedImage {
        bytes,
        content_type,
        ext,
    })
}

fn sanitize_text(raw: &str, max_chars: usize) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn normalize_source(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "link_calibrate" => "link_calibrate".to_string(),
        "recognize_image" => "recognize_image".to_string(),
        "link_live" => "link_live".to_string(),
        _ => "other".to_string(),
    }
}

fn normalize_status(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pending" => Some("pending"),
        "approved" => Some("approved"),
        "rejected" => Some("rejected"),
        "reviewed" => Some("reviewed"),
        "ignored" => Some("ignored"),
        "exported" => Some("exported"),
        "fixed" => Some("fixed"),
        _ => None,
    }
}

pub async fn submit_vision_feedback(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<SubmitVisionFeedbackRequest>,
) -> Result<Json<SubmitVisionFeedbackResponse>, ApiError> {
    let decoded = decode_image_data_url(&req.image_data_url)
        .map_err(|msg| ApiError::bad_request("invalid_image", msg))?;

    let now = Utc::now();
    let rate_key = format!(
        "vision_feedback:day:{}:{}",
        auth.user_id,
        shanghai_day_key(now)
    );
    let used_today = state
        .ephemeral
        .get(&rate_key)
        .await
        .ok()
        .flatten()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    if used_today >= DAILY_FEEDBACK_LIMIT {
        return Err(ApiError::too_many_requests(
            "rate_limited",
            format!("今日已达到样本反馈上限（{DAILY_FEEDBACK_LIMIT} 条），感谢支持！"),
        ));
    }

    let mut hasher = Sha256::new();
    hasher.update(&decoded.bytes);
    let image_sha256 = hex::encode(hasher.finalize());
    let image_bytes = i32::try_from(decoded.bytes.len()).unwrap_or(i32::MAX);

    let source = normalize_source(&req.source);
    let app_name = sanitize_text(&req.app_name, 80);
    let predicted_fen = sanitize_text(&req.predicted_fen, 160);
    let corrected_fen = sanitize_text(&req.corrected_fen, 160);
    let orientation = sanitize_text(&req.orientation, 32);
    let model_id = sanitize_text(&req.model_id, 80);
    let confidence_pct = req.confidence_pct.map(|v| v.clamp(0, 100));
    let platform = sanitize_text(&req.platform, 32);
    let app_version = sanitize_text(&req.app_version, 32);
    let note = sanitize_text(&req.note, 240);

    let oss_key = format!(
        "vision-feedback/{}/{}.{}",
        now.format("%Y-%m"),
        image_sha256,
        decoded.ext
    );

    // Check if this user already submitted the exact same board image.
    let existing = sqlx::query(
        "SELECT id, oss_key FROM vision_feedback_samples WHERE user_id = $1 AND image_sha256 = $2",
    )
    .bind(auth.user_id)
    .bind(&image_sha256)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = ?e, "query vision_feedback_samples failed");
        ApiError::internal("query vision_feedback_samples failed")
    })?;

    if let Some(row) = existing {
        let existing_id: Uuid = row.get("id");
        let existing_key: String = row.get("oss_key");
        let _ = sqlx::query(
            "UPDATE vision_feedback_samples
             SET corrected_fen = CASE WHEN $2 <> '' THEN $2 ELSE corrected_fen END,
                 note = CASE WHEN $3 <> '' THEN $3 ELSE note END,
                 app_name = CASE WHEN $4 <> '' THEN $4 ELSE app_name END
             WHERE id = $1",
        )
        .bind(existing_id)
        .bind(&corrected_fen)
        .bind(&note)
        .bind(&app_name)
        .execute(&state.db)
        .await;

        return Ok(Json(SubmitVisionFeedbackResponse {
            ok: true,
            id: existing_id,
            oss_key: existing_key,
            deduplicated: true,
            message: "已更新该棋盘样本的反馈信息，感谢协助优化识别模型！".to_string(),
        }));
    }

    // Upload image bytes to OSS (or local fallback directory when OSS is unconfigured).
    if let Some(oss) = &state.oss {
        let resp = oss
            .put_object(&oss_key, decoded.content_type, decoded.bytes)
            .await
            .map_err(|e| {
                tracing::error!(error = ?e, oss_key = %oss_key, "oss put_object transport error");
                ApiError::service_unavailable("oss_error", "样本图片上传失败，请稍后重试")
            })?;
        if !resp.status().is_success() {
            let st = resp.status();
            tracing::error!(status = %st, oss_key = %oss_key, "oss put_object rejected");
            return Err(ApiError::service_unavailable(
                "oss_error",
                "样本图片存储失败，请稍后重试",
            ));
        }
    } else {
        let local_path = std::path::PathBuf::from("data").join(&oss_key);
        if let Some(parent) = local_path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        tokio::fs::write(&local_path, &decoded.bytes)
            .await
            .map_err(|e| {
                tracing::error!(error = ?e, path = ?local_path, "local feedback write failed");
                ApiError::internal("local feedback image write failed")
            })?;
    }

    let id = Uuid::new_v4();
    let inserted = sqlx::query(
        "INSERT INTO vision_feedback_samples (
            id, user_id, source, app_name, image_sha256, oss_key, image_bytes,
            predicted_fen, corrected_fen, orientation, model_id, confidence_pct,
            platform, app_version, note, status
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7,
            $8, $9, $10, $11, $12,
            $13, $14, $15, 'pending'
        )
        ON CONFLICT (user_id, image_sha256) DO UPDATE
        SET corrected_fen = CASE WHEN EXCLUDED.corrected_fen <> '' THEN EXCLUDED.corrected_fen ELSE vision_feedback_samples.corrected_fen END,
            note = CASE WHEN EXCLUDED.note <> '' THEN EXCLUDED.note ELSE vision_feedback_samples.note END,
            app_name = CASE WHEN EXCLUDED.app_name <> '' THEN EXCLUDED.app_name ELSE vision_feedback_samples.app_name END
        RETURNING id, oss_key, (xmax <> 0) AS deduplicated",
    )
    .bind(id)
    .bind(auth.user_id)
    .bind(&source)
    .bind(&app_name)
    .bind(&image_sha256)
    .bind(&oss_key)
    .bind(image_bytes)
    .bind(&predicted_fen)
    .bind(&corrected_fen)
    .bind(&orientation)
    .bind(&model_id)
    .bind(confidence_pct)
    .bind(&platform)
    .bind(&app_version)
    .bind(&note)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = ?e, "upsert vision_feedback_samples failed");
        ApiError::internal("upsert vision_feedback_samples failed")
    })?;

    let final_id: Uuid = inserted.get("id");
    let final_oss_key: String = inserted.get("oss_key");
    let deduplicated: bool = inserted.get("deduplicated");

    if !deduplicated {
        let _ = state
            .ephemeral
            .incr_with_ttl(&rate_key, DAILY_COUNTER_TTL_SEC)
            .await;
    }

    Ok(Json(SubmitVisionFeedbackResponse {
        ok: true,
        id: final_id,
        oss_key: final_oss_key,
        deduplicated,
        message: if deduplicated {
            "已更新该棋盘样本的反馈信息，感谢协助优化识别模型！".to_string()
        } else {
            "已收到棋盘样本，将用于后续视觉模型优化，感谢反馈！".to_string()
        },
    }))
}

pub async fn admin_list_vision_feedback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AdminListFeedbackQuery>,
) -> Result<Json<AdminListFeedbackResponse>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = q.offset.unwrap_or(0).max(0);
    let status_filter = q.status.as_deref().and_then(normalize_status);
    let app_filter = q
        .app_name
        .as_deref()
        .map(|s| sanitize_text(s, 80))
        .filter(|s| !s.is_empty());

    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM vision_feedback_samples
         WHERE ($1::TEXT IS NULL OR status = $1)
           AND ($2::TEXT IS NULL OR app_name = $2)",
    )
    .bind(status_filter)
    .bind(app_filter.as_deref())
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = ?e, "count vision_feedback_samples failed");
        ApiError::internal("count vision_feedback_samples failed")
    })?;

    let rows = sqlx::query(
        "SELECT id, user_id, source, app_name, image_sha256, oss_key, image_bytes,
                predicted_fen, corrected_fen, orientation, model_id, confidence_pct,
                platform, app_version, note, status, fixed_in_model_version, notified_at, created_at
         FROM vision_feedback_samples
         WHERE ($1::TEXT IS NULL OR status = $1)
           AND ($2::TEXT IS NULL OR app_name = $2)
         ORDER BY created_at DESC
         LIMIT $3 OFFSET $4",
    )
    .bind(status_filter)
    .bind(app_filter.as_deref())
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = ?e, "list vision_feedback_samples failed");
        ApiError::internal("list vision_feedback_samples failed")
    })?;

    let items = rows
        .into_iter()
        .map(|r| VisionFeedbackItemDto {
            id: r.get("id"),
            user_id: r.get("user_id"),
            source: r.get("source"),
            app_name: r.get("app_name"),
            image_sha256: r.get("image_sha256"),
            oss_key: r.get("oss_key"),
            image_bytes: r.get("image_bytes"),
            predicted_fen: r.get("predicted_fen"),
            corrected_fen: r.get("corrected_fen"),
            orientation: r.get("orientation"),
            model_id: r.get("model_id"),
            confidence_pct: r.get("confidence_pct"),
            platform: r.get("platform"),
            app_version: r.get("app_version"),
            note: r.get("note"),
            status: r.get("status"),
            fixed_in_model_version: r.get("fixed_in_model_version"),
            notified_at: r.get("notified_at"),
            created_at: r.get("created_at"),
        })
        .collect();

    let stat_rows = sqlx::query(
        "SELECT COALESCE(NULLIF(app_name, ''), '(未标注)') AS app_name, COUNT(*) AS cnt
         FROM vision_feedback_samples
         WHERE ($1::TEXT IS NULL OR status = $1)
         GROUP BY 1
         ORDER BY cnt DESC
         LIMIT 30",
    )
    .bind(status_filter)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let app_stats = stat_rows
        .into_iter()
        .map(|r| VisionFeedbackAppStatDto {
            app_name: r.get("app_name"),
            count: r.get("cnt"),
        })
        .collect();

    Ok(Json(AdminListFeedbackResponse {
        items,
        total,
        app_stats,
    }))
}

pub async fn admin_update_vision_feedback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<AdminUpdateFeedbackRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let next_status = match req.status.as_deref() {
        Some(raw) => Some(
            normalize_status(raw)
                .ok_or_else(|| ApiError::bad_request("invalid_status", "无效的样本状态"))?,
        ),
        None => None,
    };
    let fixed_ver = req
        .fixed_in_model_version
        .as_deref()
        .map(|s| sanitize_text(s, 64));
    let mark_notified = req.mark_notified.unwrap_or(false);

    let res = sqlx::query(
        "UPDATE vision_feedback_samples
         SET status = COALESCE($2, status),
             fixed_in_model_version = COALESCE($3, fixed_in_model_version),
             notified_at = CASE WHEN $4 THEN COALESCE(notified_at, now()) ELSE notified_at END
         WHERE id = $1",
    )
    .bind(id)
    .bind(next_status)
    .bind(fixed_ver.as_deref())
    .bind(mark_notified)
    .execute(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = ?e, "update vision_feedback_samples failed");
        ApiError::internal("update vision_feedback_samples failed")
    })?;

    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("not_found", "未找到该反馈样本"));
    }

    write_audit_log(
        &state.db,
        None,
        "admin",
        "vision_feedback.updated",
        &ip,
        serde_json::json!({
            "id": id,
            "status": next_status,
            "fixedInModelVersion": fixed_ver,
            "markNotified": mark_notified,
        }),
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true, "id": id })))
}

pub async fn admin_batch_update_vision_feedback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminBatchUpdateFeedbackRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    if req.ids.is_empty() || req.ids.len() > 200 {
        return Err(ApiError::bad_request(
            "invalid_batch_size",
            "单次批量操作样本数量需在 1–200 之间",
        ));
    }
    let next_status = match req.status.as_deref() {
        Some(raw) => Some(
            normalize_status(raw)
                .ok_or_else(|| ApiError::bad_request("invalid_status", "无效的样本状态"))?,
        ),
        None => None,
    };
    let fixed_ver = req
        .fixed_in_model_version
        .as_deref()
        .map(|s| sanitize_text(s, 64))
        .filter(|s| !s.is_empty());
    if next_status.is_none() && fixed_ver.is_none() {
        return Err(ApiError::bad_request(
            "empty_update",
            "请至少指定要更新的状态或修复版本号",
        ));
    }

    let res = sqlx::query(
        "UPDATE vision_feedback_samples
         SET status = COALESCE($2, status),
             fixed_in_model_version = COALESCE($3, fixed_in_model_version)
         WHERE id = ANY($1)",
    )
    .bind(&req.ids)
    .bind(next_status)
    .bind(fixed_ver.as_deref())
    .execute(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = ?e, "batch update vision_feedback_samples failed");
        ApiError::internal("batch update vision_feedback_samples failed")
    })?;

    let updated = res.rows_affected();
    write_audit_log(
        &state.db,
        None,
        "admin",
        "vision_feedback.batch_updated",
        &ip,
        serde_json::json!({
            "requestedCount": req.ids.len(),
            "updatedCount": updated,
            "status": next_status,
            "fixedInModelVersion": fixed_ver,
        }),
    )
    .await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "updatedCount": updated,
    })))
}

pub async fn admin_export_vision_feedback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AdminExportFeedbackQuery>,
) -> Result<Response, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let limit = q.limit.unwrap_or(500).clamp(1, 5000);
    let status_filter = q.status.as_deref().and_then(normalize_status);
    let app_filter = q
        .app_name
        .as_deref()
        .map(|s| sanitize_text(s, 80))
        .filter(|s| !s.is_empty());

    let rows = sqlx::query(
        "SELECT id, user_id, source, app_name, image_sha256, oss_key, image_bytes,
                predicted_fen, corrected_fen, orientation, model_id, confidence_pct,
                platform, app_version, note, status, fixed_in_model_version, notified_at, created_at
         FROM vision_feedback_samples
         WHERE ($1::TEXT IS NULL OR status = $1)
           AND ($2::TEXT IS NULL OR app_name = $2)
         ORDER BY created_at DESC
         LIMIT $3",
    )
    .bind(status_filter)
    .bind(app_filter.as_deref())
    .bind(limit)
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = ?e, "export vision_feedback_samples failed");
        ApiError::internal("export vision_feedback_samples failed")
    })?;

    let export_count = rows.len();
    write_audit_log(
        &state.db,
        None,
        "admin",
        "vision_feedback.exported",
        &ip,
        serde_json::json!({
            "count": export_count,
            "status": status_filter,
            "appName": app_filter,
            "limit": limit,
        }),
    )
    .await;

    let mut out = String::new();
    for r in rows {
        let item = VisionFeedbackItemDto {
            id: r.get("id"),
            user_id: r.get("user_id"),
            source: r.get("source"),
            app_name: r.get("app_name"),
            image_sha256: r.get("image_sha256"),
            oss_key: r.get("oss_key"),
            image_bytes: r.get("image_bytes"),
            predicted_fen: r.get("predicted_fen"),
            corrected_fen: r.get("corrected_fen"),
            orientation: r.get("orientation"),
            model_id: r.get("model_id"),
            confidence_pct: r.get("confidence_pct"),
            platform: r.get("platform"),
            app_version: r.get("app_version"),
            note: r.get("note"),
            status: r.get("status"),
            fixed_in_model_version: r.get("fixed_in_model_version"),
            notified_at: r.get("notified_at"),
            created_at: r.get("created_at"),
        };
        if let Ok(line) = serde_json::to_string(&item) {
            out.push_str(&line);
            out.push('\n');
        }
    }

    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8")],
        out,
    )
        .into_response())
}

fn content_type_for_oss_key(oss_key: &str) -> &'static str {
    let lower = oss_key.to_ascii_lowercase();
    if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else {
        "application/octet-stream"
    }
}

pub async fn admin_get_vision_feedback_image(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let row = sqlx::query("SELECT oss_key FROM vision_feedback_samples WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| {
            tracing::error!(error = ?e, "query vision_feedback_samples image failed");
            ApiError::internal("query vision_feedback_samples image failed")
        })?
        .ok_or_else(|| ApiError::not_found("not_found", "未找到该反馈样本"))?;

    let oss_key: String = row.get("oss_key");
    let content_type = content_type_for_oss_key(&oss_key);

    let bytes = if let Some(oss) = &state.oss {
        let resp = oss.get_object(&oss_key, None).await.map_err(|e| {
            tracing::error!(error = ?e, oss_key = %oss_key, "oss get_object failed");
            ApiError::service_unavailable("oss_error", "读取样本图片失败，请稍后重试")
        })?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(ApiError::not_found("image_not_found", "样本图片文件不存在"));
        }
        if !resp.status().is_success() {
            tracing::error!(status = %resp.status(), oss_key = %oss_key, "oss get_object rejected");
            return Err(ApiError::service_unavailable(
                "oss_error",
                "读取样本图片失败",
            ));
        }
        resp.bytes()
            .await
            .map_err(|e| {
                tracing::error!(error = ?e, oss_key = %oss_key, "read oss image bytes failed");
                ApiError::service_unavailable("oss_error", "读取样本图片内容失败")
            })?
            .to_vec()
    } else {
        let local_path = std::path::PathBuf::from("data").join(&oss_key);
        tokio::fs::read(&local_path).await.map_err(|e| {
            tracing::warn!(error = ?e, path = ?local_path, "local feedback image missing");
            ApiError::not_found("image_not_found", "本地样本图片不存在")
        })?
    };

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "private, max-age=300"),
        ],
        bytes,
    )
        .into_response())
}

pub async fn admin_notify_vision_feedback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminNotifyFeedbackRequest>,
) -> Result<Json<AdminNotifyFeedbackResponse>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let model_version = sanitize_text(&req.model_version, 64);
    if model_version.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_model_version",
            "请提供已发布的模型版本号（如 v2.1）",
        ));
    }
    let app_filter = req
        .app_name
        .as_deref()
        .map(|s| sanitize_text(s, 80))
        .filter(|s| !s.is_empty());
    let dry_run = req.dry_run.unwrap_or(false);

    let rows = sqlx::query(
        "SELECT id, user_id
         FROM vision_feedback_samples
         WHERE status = 'fixed'
           AND notified_at IS NULL
           AND ($1::TEXT IS NULL OR app_name = $1)
           AND (fixed_in_model_version IS NULL OR fixed_in_model_version = '' OR fixed_in_model_version = $2)",
    )
    .bind(app_filter.as_deref())
    .bind(&model_version)
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = ?e, "query notify vision_feedback_samples failed");
        ApiError::internal("query notify vision_feedback_samples failed")
    })?;

    let mut sample_ids: Vec<Uuid> = Vec::with_capacity(rows.len());
    let mut user_ids: std::collections::BTreeSet<Uuid> = std::collections::BTreeSet::new();
    for r in rows {
        sample_ids.push(r.get("id"));
        user_ids.insert(r.get("user_id"));
    }

    if dry_run || sample_ids.is_empty() {
        return Ok(Json(AdminNotifyFeedbackResponse {
            ok: true,
            dry_run,
            model_version,
            app_name: app_filter,
            notified_users: user_ids.len(),
            updated_samples: sample_ids.len(),
        }));
    }

    let title = req
        .title
        .as_deref()
        .map(|s| sanitize_text(s, 120))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("棋盘识别模型已升级至 {model_version}"));
    let body = req
        .body
        .as_deref()
        .map(|s| sanitize_text(s, 600))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| match app_filter.as_deref() {
            Some(app) => format!(
                "感谢你此前反馈「{app}」的棋盘识别样本！新版视觉模型 {model_version} 已针对该类棋盘样式完成优化，欢迎在连线设置中更新模型体验。"
            ),
            None => format!(
                "感谢你此前提交的棋盘识别样本！新版视觉模型 {model_version} 已发布并优化了相关棋盘的识别准确率，欢迎在连线设置中更新模型体验。"
            ),
        });
    let dedupe_key = format!(
        "vision_model_fix:{}:{}",
        model_version,
        app_filter.as_deref().unwrap_or("all")
    );

    let mut tx = state.db.begin().await.map_err(|e| {
        tracing::error!(error = ?e, "begin notify tx failed");
        ApiError::internal("begin notify tx failed")
    })?;

    for uid in &user_ids {
        insert_direct_message_tx(
            &mut tx,
            DirectMessageInsert {
                user_id: *uid,
                category: MessageCategory::System,
                title: &title,
                body: &body,
                platforms: &["desktop"],
                action_type: MessageActionType::None,
                action_label: None,
                action_target: None,
                dedupe_key: Some(&dedupe_key),
            },
        )
        .await?;
    }

    sqlx::query(
        "UPDATE vision_feedback_samples
         SET notified_at = now(),
             fixed_in_model_version = COALESCE(NULLIF(fixed_in_model_version, ''), $2)
         WHERE id = ANY($1)",
    )
    .bind(&sample_ids)
    .bind(&model_version)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = ?e, "mark notified vision_feedback_samples failed");
        ApiError::internal("mark notified vision_feedback_samples failed")
    })?;

    tx.commit().await.map_err(|e| {
        tracing::error!(error = ?e, "commit notify tx failed");
        ApiError::internal("commit notify tx failed")
    })?;

    write_audit_log(
        &state.db,
        None,
        "admin",
        "vision_feedback.notified",
        &ip,
        serde_json::json!({
            "modelVersion": model_version,
            "appName": app_filter,
            "notifiedUsers": user_ids.len(),
            "updatedSamples": sample_ids.len(),
        }),
    )
    .await;

    Ok(Json(AdminNotifyFeedbackResponse {
        ok: true,
        dry_run: false,
        model_version,
        app_name: app_filter,
        notified_users: user_ids.len(),
        updated_samples: sample_ids.len(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_image_data_url_validates_magic_bytes() {
        let valid_jpg = format!(
            "data:image/jpeg;base64,{}",
            Base64.encode([0xFF, 0xD8, 0xFF, 0xE0])
        );
        let decoded = decode_image_data_url(&valid_jpg).expect("valid jpg");
        assert_eq!(decoded.ext, "jpg");
        assert_eq!(decoded.content_type, "image/jpeg");

        let fake_jpg = format!("data:image/jpeg;base64,{}", Base64.encode(b"not-a-jpeg"));
        assert!(decode_image_data_url(&fake_jpg).is_err());

        let valid_png = format!(
            "data:image/png;base64,{}",
            Base64.encode(b"\x89PNG\r\n\x1a\nxxxx")
        );
        assert_eq!(decode_image_data_url(&valid_png).unwrap().ext, "png");
    }

    #[test]
    fn sanitize_and_normalize_helpers() {
        assert_eq!(normalize_source("link_calibrate"), "link_calibrate");
        assert_eq!(normalize_source("unknown"), "other");
        assert_eq!(normalize_status("reviewed"), Some("reviewed"));
        assert_eq!(normalize_status("ignored"), Some("ignored"));
        assert_eq!(normalize_status("bogus"), None);
        assert_eq!(sanitize_text("  WeChat\n\t ", 20), "WeChat");
    }
}
