//! AI board-to-FEN vision recognition endpoint:
//! Stage 1: Zero-cost local ONNX (`xq_link_vision`) fast path when compiled & loaded.
//! Stage 2: Dynamic DB-configured (or env fallback) Cloud VLM via AI Gateway with budget guard & token ledger.

use std::time::Instant;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::extractors::AuthUser;
use crate::providers::vision::VisionError;
use crate::services::ai_gateway::{
    compute_cost_fen, is_within_daily_budget, record_ai_usage, resolve_task_route,
    shanghai_day_key, AiUsageRecord,
};
use crate::services::entitlements::load_effective_entitlement_pool;
use crate::state::AppState;

const MAX_IMAGE_DATA_URL_BYTES: usize = 5_500_000;
const VISION_DAILY_COUNTER_TTL_SEC: u64 = 48 * 3600;
const VISION_TASK_KEY: &str = "vision_fallback";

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
    pub engine: Option<String>,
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
            engine: None,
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
    let route = resolve_task_route(&state, VISION_TASK_KEY).await;
    let has_local = state.local_vision.is_ready();
    let has_cloud = route.primary.is_some() || route.fallback.is_some();

    if !route.enabled || (!has_local && !has_cloud) {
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
    let vision_key = format!("vision:day:{}:{}", auth.user_id, shanghai_day_key(now));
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

    // 1. Zero-cost local ONNX fast path
    if has_local {
        if let Some(local) = state
            .local_vision
            .try_recognize(image_data_url, route.local_onnx_min_confidence)
            .await
        {
            record_ai_usage(
                &state.db,
                AiUsageRecord {
                    user_id: Some(auth.user_id),
                    task_key: VISION_TASK_KEY,
                    engine_used: "local_onnx",
                    provider_id: "local_onnx",
                    model_name: "xq_link_vision_v2",
                    prompt_tokens: 0,
                    completion_tokens: 0,
                    total_tokens: 0,
                    cost_fen: 0.0,
                    latency_ms: local.latency_ms,
                    cache_hit: false,
                    status: "ok",
                    error_code: None,
                },
            )
            .await;

            let next_used = increment_vision_quota(&state, &vision_key, used_today).await;
            return (
                StatusCode::OK,
                Json(VisionBoardToFenResponse {
                    ok: true,
                    code: None,
                    fen: Some(local.fen),
                    active_turn: Some(local.active_turn.to_string()),
                    was_flipped: Some(local.was_flipped),
                    title: Some("本地极速识谱".to_string()),
                    summary: Some(format!(
                        "识别 {} 枚棋子（置信度 {}%）",
                        local.piece_count, local.confidence_pct
                    )),
                    engine: Some("local_onnx".to_string()),
                    message: None,
                    detail: None,
                    vision_used_today: Some(next_used),
                    vision_daily_limit: Some(daily_limit),
                }),
            )
                .into_response();
        }
    }

    // 2. Cloud VLM fallback path (with daily site budget cap)
    let targets: Vec<_> = [route.primary.clone(), route.fallback.clone()]
        .into_iter()
        .flatten()
        .collect();
    if targets.is_empty() {
        return error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "board_not_detected",
            "未能清晰识别棋盘，请尽量正对棋盘、裁剪多余背景后重试",
        );
    }

    if !is_within_daily_budget(&state.db, VISION_TASK_KEY, route.daily_budget_fen).await {
        record_ai_usage(
            &state.db,
            AiUsageRecord {
                user_id: Some(auth.user_id),
                task_key: VISION_TASK_KEY,
                engine_used: "cloud_vlm",
                provider_id: "",
                model_name: "",
                prompt_tokens: 0,
                completion_tokens: 0,
                total_tokens: 0,
                cost_fen: 0.0,
                latency_ms: 0,
                cache_hit: false,
                status: "budget_blocked",
                error_code: Some("daily_budget_exceeded"),
            },
        )
        .await;
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "vision_budget_exceeded",
            "今日云端识谱服务繁忙，请明日再试或使用手动摆局",
        );
    }

    let mut last_err: Option<VisionError> = None;
    for target in &targets {
        let started = Instant::now();
        let res = state
            .vision
            .recognize_board_to_fen_with_target(
                image_data_url,
                &target.base_url,
                &target.api_key,
                &target.model_name,
                Some(target.timeout_sec),
            )
            .await;
        let latency_ms = i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX);

        match res {
            Ok(rec) => {
                let cost_fen = compute_cost_fen(
                    rec.prompt_tokens,
                    rec.completion_tokens,
                    route.input_price_per_1m_fen,
                    route.output_price_per_1m_fen,
                );
                record_ai_usage(
                    &state.db,
                    AiUsageRecord {
                        user_id: Some(auth.user_id),
                        task_key: VISION_TASK_KEY,
                        engine_used: "cloud_vlm",
                        provider_id: &target.provider_id,
                        model_name: &target.model_name,
                        prompt_tokens: rec.prompt_tokens,
                        completion_tokens: rec.completion_tokens,
                        total_tokens: rec.total_tokens,
                        cost_fen,
                        latency_ms,
                        cache_hit: false,
                        status: "ok",
                        error_code: None,
                    },
                )
                .await;

                let next_used = increment_vision_quota(&state, &vision_key, used_today).await;
                return (
                    StatusCode::OK,
                    Json(VisionBoardToFenResponse {
                        ok: true,
                        code: None,
                        fen: Some(rec.fen),
                        active_turn: Some(rec.active_turn.to_string()),
                        was_flipped: Some(rec.was_flipped),
                        title: Some(rec.title),
                        summary: Some(rec.summary),
                        engine: Some("cloud_vlm".to_string()),
                        message: None,
                        detail: None,
                        vision_used_today: Some(next_used),
                        vision_daily_limit: Some(daily_limit),
                    }),
                )
                    .into_response();
            }
            Err(err @ (VisionError::NotXiangqiBoard(_) | VisionError::InvalidFen(_))) => {
                let code = match &err {
                    VisionError::NotXiangqiBoard(_) => "board_not_detected",
                    _ => "invalid_fen",
                };
                record_ai_usage(
                    &state.db,
                    AiUsageRecord {
                        user_id: Some(auth.user_id),
                        task_key: VISION_TASK_KEY,
                        engine_used: "cloud_vlm",
                        provider_id: &target.provider_id,
                        model_name: &target.model_name,
                        prompt_tokens: 0,
                        completion_tokens: 0,
                        total_tokens: 0,
                        cost_fen: 0.0,
                        latency_ms,
                        cache_hit: false,
                        status: code,
                        error_code: Some(code),
                    },
                )
                .await;
                last_err = Some(err);
                break;
            }
            Err(err) => {
                let code = match &err {
                    VisionError::UpstreamTimeout => "vision_timeout",
                    _ => "vision_upstream_error",
                };
                record_ai_usage(
                    &state.db,
                    AiUsageRecord {
                        user_id: Some(auth.user_id),
                        task_key: VISION_TASK_KEY,
                        engine_used: "cloud_vlm",
                        provider_id: &target.provider_id,
                        model_name: &target.model_name,
                        prompt_tokens: 0,
                        completion_tokens: 0,
                        total_tokens: 0,
                        cost_fen: 0.0,
                        latency_ms,
                        cache_hit: false,
                        status: "error",
                        error_code: Some(code),
                    },
                )
                .await;
                last_err = Some(err);
                // Try fallback target if available
            }
        }
    }

    match last_err {
        Some(VisionError::NotXiangqiBoard(msg)) => {
            error_response(StatusCode::UNPROCESSABLE_ENTITY, "board_not_detected", msg)
        }
        Some(VisionError::InvalidFen(msg)) => {
            error_response(StatusCode::UNPROCESSABLE_ENTITY, "invalid_fen", msg)
        }
        Some(VisionError::UpstreamTimeout) => error_response(
            StatusCode::GATEWAY_TIMEOUT,
            "vision_timeout",
            "识谱模型响应超时，请稍后重试或裁剪棋盘区域后上传",
        ),
        _ => error_response(
            StatusCode::BAD_GATEWAY,
            "vision_upstream_error",
            "识谱服务暂时繁忙，请稍后重试",
        ),
    }
}

async fn increment_vision_quota(state: &AppState, vision_key: &str, used_today: u32) -> u32 {
    match state
        .ephemeral
        .incr_with_ttl(vision_key, VISION_DAILY_COUNTER_TTL_SEC)
        .await
    {
        Ok(v) => u32::try_from(v.max(0)).unwrap_or(used_today.saturating_add(1)),
        Err(e) => {
            tracing::warn!(error = %e, key = %vision_key, "failed to increment vision daily quota");
            used_today.saturating_add(1)
        }
    }
}
