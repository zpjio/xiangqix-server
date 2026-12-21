//! AI board-to-FEN vision recognition endpoint.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::extractors::AuthUser;
use crate::providers::vision::VisionError;
use crate::services::entitlements::load_effective_entitlement_pool;
use crate::state::AppState;

const MAX_IMAGE_DATA_URL_BYTES: usize = 5_500_000;
const VISION_DAILY_COUNTER_TTL_SEC: u64 = 48 * 3600;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VisionBoardToFenRequest {
    pub image_data_url: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VisionBoardToFenResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_turn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub was_flipped: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vision_used_today: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vision_daily_limit: Option<u32>,
}

fn error_response(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    let msg = message.into();
    (
        status,
        Json(VisionBoardToFenResponse {
            ok: false,
            code: Some(code.to_string()),
            fen: None,
            active_turn: None,
            was_flipped: None,
            title: None,
            summary: None,
            message: Some(msg.clone()),
            detail: Some(msg),
            vision_used_today: None,
            vision_daily_limit: None,
        }),
    )
        .into_response()
}

fn is_valid_image_data_url(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_IMAGE_DATA_URL_BYTES {
        return false;
    }
    let Some((header, payload)) = raw.split_once(";base64,") else {
        return false;
    };
    if payload.trim().is_empty() {
        return false;
    }
    matches!(
        header.to_ascii_lowercase().as_str(),
        "data:image/png" | "data:image/jpeg" | "data:image/jpg" | "data:image/webp"
    )
}

pub async fn board_to_fen(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<VisionBoardToFenRequest>,
) -> Response {
    if !state.config.features.vision_enabled || !state.vision.is_configured() {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "vision_unavailable",
            "拍照识谱服务暂未启用，请稍后再试或使用手动摆局",
        );
    }

    let image_data_url = req.image_data_url.trim();
    if !is_valid_image_data_url(image_data_url) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_image",
            "请上传有效的中国象棋棋盘截图或照片（PNG / JPG / WEBP，且不超过 5MB）",
        );
    }

    let now = Utc::now();
    let eff = match load_effective_entitlement_pool(&state.db, auth.user_id, now).await {
        Ok(e) => e,
        Err(err) => {
            tracing::error!(error = ?err, user_id = %auth.user_id, "failed to load entitlements for vision");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "entitlement_error",
                "读取账户识谱额度失败，请稍后重试",
            );
        }
    };

    let daily_limit = eff.features.vision_daily;
    let vision_key = format!("vision:day:{}:{}", auth.user_id, now.format("%Y%m%d"));
    let used_today = state
        .ephemeral
        .get(&vision_key)
        .await
        .ok()
        .flatten()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);

    if used_today >= daily_limit {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "quota_exceeded",
            format!(
                "今日识谱次数已用完（{used_today}/{daily_limit}），明日自动重置，或可在桌面/网页端升级 Pro 解锁更高额度"
            ),
        );
    }

    match state.vision.recognize_board_to_fen(image_data_url).await {
        Ok(rec) => {
            let next_used = match state
                .ephemeral
                .incr_with_ttl(&vision_key, VISION_DAILY_COUNTER_TTL_SEC)
                .await
            {
                Ok(v) => u32::try_from(v.max(0)).unwrap_or(used_today.saturating_add(1)),
                Err(e) => {
                    tracing::warn!(error = %e, key = %vision_key, "failed to increment vision daily quota");
                    used_today.saturating_add(1)
                }
            };

            (
                StatusCode::OK,
                Json(VisionBoardToFenResponse {
                    ok: true,
                    code: None,
                    fen: Some(rec.fen),
                    active_turn: Some(rec.active_turn.to_string()),
                    was_flipped: Some(rec.was_flipped),
                    title: Some(rec.title),
                    summary: Some(rec.summary),
                    message: None,
                    detail: None,
                    vision_used_today: Some(next_used),
                    vision_daily_limit: Some(daily_limit),
                }),
            )
                .into_response()
        }
        Err(VisionError::NotConfigured) => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "vision_unavailable",
            "拍照识谱服务暂未配置，请稍后再试",
        ),
        Err(VisionError::NotXiangqiBoard(msg)) => {
            error_response(StatusCode::UNPROCESSABLE_ENTITY, "board_not_detected", msg)
        }
        Err(VisionError::InvalidFen(msg)) => {
            error_response(StatusCode::UNPROCESSABLE_ENTITY, "invalid_fen", msg)
        }
        Err(VisionError::UpstreamTimeout) => error_response(
            StatusCode::GATEWAY_TIMEOUT,
            "vision_timeout",
            "识谱模型响应超时，请稍后重试或裁剪棋盘区域后上传",
        ),
        Err(VisionError::UpstreamFailed(detail)) => {
            tracing::warn!(user_id = %auth.user_id, error = %detail, "vision recognition upstream failed");
            error_response(
                StatusCode::BAD_GATEWAY,
                "vision_upstream_error",
                "识谱服务暂时繁忙，请稍后重试",
            )
        }
    }
}
