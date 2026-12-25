//! Structured Cloud AI Coach endpoints (`coach_explain` & `game_summary`).
//!
//! Security & cost controls:
//! 1. Structured Xiangqi inputs only (no arbitrary chat-message passthrough); FEN is validated via `parse_fen`.
//! 2. 7-day Redis result cache keyed by canonicalized position/game signature (0-token cache hits).
//! 3. Per-user daily quota (`plans.features.ai_coach_daily`), free-tier per-IP daily cap, 5 req/min rate limit,
//!    and per-user single-flight concurrency lock.
//! 4. Global daily budget circuit-breaker (`ai_task_routes.daily_budget_fen`) and graceful peak-hour busy fallback.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::extractors::AuthUser;
use crate::services::ai_gateway::{
    compute_cost_fen, is_within_daily_budget, record_ai_usage, resolve_task_route,
    shanghai_day_key, AiUsageRecord, ResolvedProviderTarget,
};
use crate::services::entitlements::load_effective_entitlement_pool;
use crate::state::AppState;
use crate::xiangqi_validate::parse_fen;

const COACH_EXPLAIN_TASK: &str = "coach_explain";
const GAME_SUMMARY_TASK: &str = "game_summary";
const COACH_DAILY_TTL_SEC: u64 = 48 * 3600;
const COACH_CACHE_TTL_SEC: u64 = 7 * 24 * 3600;
const COACH_RPM_LIMIT: i64 = 5;
const COACH_FREE_IP_DAILY_LIMIT: i64 = 10;
const COACH_INFLIGHT_TTL_SEC: u64 = 45;
const BUSY_MESSAGE: &str = "当前棋友使用高峰，AI 教练算力排队拥挤，请稍后再试";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoachCandidateLine {
    #[serde(default)]
    pub moves: String,
    pub score_cp: Option<i32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoachHistoryMessage {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoachMoveComparison {
    pub ply: Option<u32>,
    pub played_side_zh: Option<String>,
    pub played: Option<String>,
    pub best: Option<String>,
    pub quality: Option<String>,
    pub loss_cp: Option<i32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoachExplainRequest {
    pub fen: String,
    pub move_uci: Option<String>,
    pub move_label: Option<String>,
    pub score_cp: Option<i32>,
    #[serde(default)]
    pub best_lines: Vec<CoachCandidateLine>,
    /// "concise" | "teaching" | "commentary"
    pub style: Option<String>,
    pub turn_number: Option<u32>,
    pub opening_name_zh: Option<String>,
    pub side_to_move_zh: Option<String>,
    pub phase_zh: Option<String>,
    pub material_summary_zh: Option<String>,
    pub major_pieces_zh: Option<String>,
    #[serde(default)]
    pub recent_moves_wxf: Vec<String>,
    #[serde(default)]
    pub threats_zh: Vec<String>,
    pub move_comparison: Option<CoachMoveComparison>,
    pub hypothetical_probe_zh: Option<String>,
    pub user_question: Option<String>,
    #[serde(default)]
    pub history: Vec<CoachHistoryMessage>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoachKeyMoment {
    pub move_number: u32,
    pub ply: Option<u32>,
    pub side: String,
    pub played: String,
    pub best: Option<String>,
    pub eval_swing_cp: Option<i32>,
    pub tag: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoachSummaryRequest {
    pub red_player: Option<String>,
    pub black_player: Option<String>,
    pub result: Option<String>,
    pub opening_name_zh: Option<String>,
    pub total_moves: u32,
    pub red_accuracy: Option<f64>,
    pub black_accuracy: Option<f64>,
    #[serde(default)]
    pub key_moments: Vec<CoachKeyMoment>,
    /// "concise" | "teaching" | "commentary"
    pub style: Option<String>,
    pub user_question: Option<String>,
    #[serde(default)]
    pub history: Vec<CoachHistoryMessage>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoachQuotaResponse {
    pub ok: bool,
    pub plan_code: String,
    pub enabled: bool,
    pub daily_limit: u32,
    pub used_today: u32,
    pub remaining_today: u32,
    #[serde(default)]
    pub credits_balance: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoachReplyResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cached: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_today: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daily_limit: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_credit: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credits_balance: Option<i64>,
}

fn coach_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    let msg = message.into();
    (
        status,
        Json(CoachReplyResponse {
            ok: false,
            code: Some(code.to_string()),
            content: None,
            cached: None,
            model: None,
            message: Some(msg),
            used_today: None,
            daily_limit: None,
            used_credit: None,
            credits_balance: None,
        }),
    )
        .into_response()
}

fn extract_client_ip(headers: &HeaderMap) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next().map(str::trim) {
            if !first.is_empty() {
                return first.to_string();
            }
        }
    }
    if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let trimmed = xri.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "unknown".to_string()
}

fn normalize_style(raw: Option<&str>) -> &'static str {
    match raw.map(str::trim).unwrap_or("teaching") {
        "concise" => "concise",
        "commentary" => "commentary",
        _ => "teaching",
    }
}

fn style_instruction(style: &str) -> &'static str {
    match style {
        "concise" => "风格要求：极简干练，控制在 120 字以内，直指核心战术与关键着法。",
        "commentary" => "风格要求：生动流畅的象棋解说口吻，适合口播阅读，控制在 220 字以内。",
        _ => "风格要求：循循善诱的象棋教练讲解，先点明局势优劣，再讲清关键子力与后续计划，控制在 260 字以内。",
    }
}

fn sanitize_short(s: &str, max_chars: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn sanitize_history(raw: &[CoachHistoryMessage]) -> Vec<(String, String)> {
    let mut cleaned: Vec<(String, String)> = raw
        .iter()
        .filter_map(|m| {
            let role = match m.role.trim() {
                "user" => "user",
                "assistant" => "assistant",
                _ => return None,
            };
            let content = sanitize_short(&m.content, 420);
            if content.is_empty() {
                return None;
            }
            Some((role.to_string(), content))
        })
        .collect();
    if cleaned.len() > 4 {
        cleaned = cleaned.split_off(cleaned.len() - 4);
    }
    cleaned
}

/// Assemble strictly alternating OpenAI-compatible `system -> user -> (assistant -> user)*` messages.
fn assemble_chat_messages(
    system_prompt: &str,
    base_context: &str,
    history: &[(String, String)],
    user_question: Option<&str>,
    default_ask: &str,
) -> Vec<serde_json::Value> {
    let current_ask = user_question
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|q| format!("用户追问：{q}"))
        .unwrap_or_else(|| default_ask.to_string());

    if history.is_empty() {
        return vec![
            json!({ "role": "system", "content": system_prompt }),
            json!({ "role": "user", "content": format!("{base_context}\n{current_ask}") }),
        ];
    }

    let mut msgs: Vec<(&str, String)> = vec![("system", system_prompt.to_string())];
    let mut iter = history.iter().peekable();
    if let Some((first_role, first_content)) = iter.peek() {
        if first_role == "user" {
            msgs.push((
                "user",
                format!("{base_context}\n用户首轮提问：{first_content}"),
            ));
            iter.next();
        } else {
            msgs.push(("user", format!("{base_context}\n请先讲解该局面。")));
        }
    }

    for (role, content) in iter {
        let role_str = role.as_str();
        if let Some((last_role, last_content)) = msgs.last_mut() {
            if *last_role == role_str {
                last_content.push('\n');
                last_content.push_str(content);
                continue;
            }
        }
        msgs.push((role_str, content.clone()));
    }

    if let Some((last_role, last_content)) = msgs.last_mut() {
        if *last_role == "user" {
            last_content.push('\n');
            last_content.push_str(&current_ask);
        } else {
            msgs.push(("user", current_ask));
        }
    }

    msgs.into_iter()
        .map(|(role, content)| json!({ "role": role, "content": content }))
        .collect()
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

async fn load_credit_balance(pool: &sqlx::PgPool, user_id: uuid::Uuid) -> i64 {
    sqlx::query_scalar::<_, i64>(
        "SELECT COALESCE(balance, 0)::bigint FROM user_credit_wallets WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .unwrap_or(0)
}

async fn spend_one_credit(
    pool: &sqlx::PgPool,
    user_id: uuid::Uuid,
    reason: &str,
    ref_id: Option<&str>,
) -> Result<Option<i64>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let next_bal: Option<i64> = sqlx::query_scalar(
        r#"
        UPDATE user_credit_wallets
        SET balance = balance - 1, updated_at = now()
        WHERE user_id = $1 AND balance >= 1
        RETURNING balance
        "#,
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(new_bal) = next_bal else {
        tx.rollback().await?;
        return Ok(None);
    };

    sqlx::query(
        r#"
        INSERT INTO credit_ledger (user_id, delta, balance_after, reason, ref_id)
        VALUES ($1, -1, $2, $3, $4)
        "#,
    )
    .bind(user_id)
    .bind(new_bal)
    .bind(reason)
    .bind(ref_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(Some(new_bal))
}

pub async fn get_coach_quota(State(state): State<AppState>, auth: AuthUser) -> Response {
    let now = Utc::now();
    let eff = match load_effective_entitlement_pool(&state.db, auth.user_id, now).await {
        Ok(e) => e,
        Err(err) => {
            tracing::error!(error = ?err, user_id = %auth.user_id, "failed to load entitlements for coach quota");
            return coach_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "entitlement_error",
                "读取 AI 教练额度失败，请稍后重试",
            );
        }
    };

    let route = resolve_task_route(&state, COACH_EXPLAIN_TASK).await;
    let enabled = eff.features.ai_coach
        && route.enabled
        && (route.primary.is_some() || route.fallback.is_some());
    let daily_limit = if eff.features.ai_coach {
        eff.features.ai_coach_daily
    } else {
        0
    };
    let day_key = format!("coach:day:{}:{}", auth.user_id, shanghai_day_key(now));
    let used_today = state
        .ephemeral
        .get(&day_key)
        .await
        .ok()
        .flatten()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let credits_balance = load_credit_balance(&state.db, auth.user_id).await;

    (
        StatusCode::OK,
        Json(CoachQuotaResponse {
            ok: true,
            plan_code: eff.plan_code,
            enabled,
            daily_limit,
            used_today,
            remaining_today: daily_limit.saturating_sub(used_today),
            credits_balance,
        }),
    )
        .into_response()
}

pub async fn explain_position(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth: AuthUser,
    Json(req): Json<CoachExplainRequest>,
) -> Response {
    let fen = req.fen.trim();
    if fen.is_empty() || fen.len() > 200 || parse_fen(fen).is_err() {
        return coach_error(
            StatusCode::BAD_REQUEST,
            "invalid_fen",
            "请提供合法的中国象棋局面 FEN",
        );
    }

    let style = normalize_style(req.style.as_deref());
    let move_uci = req
        .move_uci
        .as_deref()
        .map(|s| sanitize_short(s, 16))
        .filter(|s| !s.is_empty());
    let move_label = req
        .move_label
        .as_deref()
        .map(|s| sanitize_short(s, 32))
        .filter(|s| !s.is_empty());

    let opening_name = req
        .opening_name_zh
        .as_deref()
        .map(|s| sanitize_short(s, 48))
        .filter(|s| !s.is_empty());
    let side_to_move = req
        .side_to_move_zh
        .as_deref()
        .map(|s| sanitize_short(s, 16))
        .filter(|s| !s.is_empty());
    let phase_zh = req
        .phase_zh
        .as_deref()
        .map(|s| sanitize_short(s, 16))
        .filter(|s| !s.is_empty());
    let material_summary = req
        .material_summary_zh
        .as_deref()
        .map(|s| sanitize_short(s, 120))
        .filter(|s| !s.is_empty());
    let major_pieces = req
        .major_pieces_zh
        .as_deref()
        .map(|s| sanitize_short(s, 160))
        .filter(|s| !s.is_empty());
    let recent_moves: Vec<String> = req
        .recent_moves_wxf
        .iter()
        .take(6)
        .map(|s| sanitize_short(s, 20))
        .filter(|s| !s.is_empty())
        .collect();
    let threats: Vec<String> = req
        .threats_zh
        .iter()
        .take(4)
        .map(|s| sanitize_short(s, 96))
        .filter(|s| !s.is_empty())
        .collect();
    let hypothetical_probe = req
        .hypothetical_probe_zh
        .as_deref()
        .map(|s| sanitize_short(s, 700))
        .filter(|s| !s.is_empty());
    let user_question = req
        .user_question
        .as_deref()
        .map(|s| sanitize_short(s, 240))
        .filter(|s| !s.is_empty());
    let history = sanitize_history(&req.history);

    let mut lines_desc = String::new();
    for (idx, line) in req.best_lines.iter().take(3).enumerate() {
        let mv = sanitize_short(&line.moves, 80);
        if mv.is_empty() {
            continue;
        }
        let sc = line
            .score_cp
            .map(|v| format!(" (评估 {:+} 分)", v))
            .unwrap_or_default();
        lines_desc.push_str(&format!("推荐变例{}: {}{}\n", idx + 1, mv, sc));
    }

    let mut cmp_desc = String::new();
    if let Some(ref cmp) = req.move_comparison {
        let played = cmp
            .played
            .as_deref()
            .map(|s| sanitize_short(s, 24))
            .filter(|s| !s.is_empty());
        let best = cmp
            .best
            .as_deref()
            .map(|s| sanitize_short(s, 24))
            .filter(|s| !s.is_empty());
        let quality = cmp
            .quality
            .as_deref()
            .map(|s| sanitize_short(s, 12))
            .filter(|s| !s.is_empty());
        if played.is_some() || best.is_some() || quality.is_some() {
            let ply_part = cmp
                .ply
                .map(|p| format!("第 {p} 手"))
                .unwrap_or_else(|| "上一手".to_string());
            let played_side = cmp
                .played_side_zh
                .as_deref()
                .map(|s| sanitize_short(s, 8))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "上一手行棋方".to_string());
            let loss_part = cmp
                .loss_cp
                .filter(|v| *v > 0)
                .map(|v| format!("，失分约 {v} 分"))
                .unwrap_or_default();
            cmp_desc = format!(
                "上一手复盘对比: {}由{}走「{}」（评级：{}{}），当时{}推荐正着为「{}」（注意当前已轮到{}行棋，切勿混淆上一手与当前轮走方）\n",
                ply_part,
                played_side,
                played.as_deref().unwrap_or("未知"),
                quality.as_deref().unwrap_or("未评级"),
                loss_part,
                played_side,
                best.as_deref().unwrap_or("无"),
                side_to_move.as_deref().unwrap_or("对方")
            );
        }
    }

    let system_prompt = format!(
        "你是一位专业中国象棋特级大师教练。请严格以「已验证局面证据」中的行棋方、对局阶段、子力、大子站位、威胁、假设着法规则推演与引擎主变为准给出清晰、准确、无废话的中文讲解；严禁将开局说成残局，严禁编造未在已验证合法着法/主变中出现的着法或杀棋（尤其是假设着法走后的对手应着，只能从已验证合法应着列表中选择），严禁使用英文格子坐标（如 b7、e2），严禁讨论与象棋无关的话题。{}",
        style_instruction(style)
    );
    let mut base_context = format!("当前局面 FEN: {fen}\n");
    if let Some(turn) = req.turn_number {
        base_context.push_str(&format!("当前回合: 第 {turn} 回合\n"));
    }
    if side_to_move.is_some() || phase_zh.is_some() {
        base_context.push_str(&format!(
            "行棋与阶段: {}｜阶段：{}\n",
            side_to_move.as_deref().unwrap_or("未知"),
            phase_zh.as_deref().unwrap_or("未知")
        ));
    }
    if let Some(ref op) = opening_name {
        base_context.push_str(&format!("开局定式: {op}\n"));
    }
    if let Some(ref mat) = material_summary {
        base_context.push_str(&format!("子力情况: {mat}\n"));
    }
    if let Some(ref maj) = major_pieces {
        base_context.push_str(&format!("大子站位: {maj}\n"));
    }
    if !recent_moves.is_empty() {
        base_context.push_str(&format!("最近着法: {}\n", recent_moves.join(" → ")));
    }
    if !threats.is_empty() {
        base_context.push_str("即时战术威胁:\n");
        for t in &threats {
            base_context.push_str(&format!("- {t}\n"));
        }
    }
    if let Some(ref ml) = move_label {
        base_context.push_str(&format!("刚走招法: {ml}\n"));
    } else if let Some(ref mu) = move_uci {
        base_context.push_str(&format!("刚走招法(ICCS): {mu}\n"));
    }
    if !cmp_desc.is_empty() {
        base_context.push_str(&cmp_desc);
    }
    if let Some(ref probe) = hypothetical_probe {
        base_context.push_str(&format!("用户假设着法规则推演: {probe}\n"));
    }
    if let Some(sc) = req.score_cp {
        base_context.push_str(&format!("当前局面引擎评分(红方视角): {:+} 分\n", sc));
    }
    if !lines_desc.is_empty() {
        base_context.push_str(&lines_desc);
    }

    let messages = assemble_chat_messages(
        &system_prompt,
        &base_context,
        &history,
        user_question.as_deref(),
        "请直接输出简明中文讲解，不要使用 Markdown 标题。",
    );

    let cache_sig = if history.is_empty() {
        Some(format!(
            "v4|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            COACH_EXPLAIN_TASK,
            fen,
            phase_zh.as_deref().unwrap_or(""),
            move_label.as_deref().or(move_uci.as_deref()).unwrap_or(""),
            opening_name.as_deref().unwrap_or(""),
            style,
            cmp_desc,
            hypothetical_probe.as_deref().unwrap_or(""),
            lines_desc,
            user_question.as_deref().unwrap_or("")
        ))
    } else {
        None
    };

    execute_coach_task(
        &state,
        &headers,
        auth,
        COACH_EXPLAIN_TASK,
        &messages,
        cache_sig.as_deref(),
    )
    .await
}

pub async fn summarize_game(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth: AuthUser,
    Json(req): Json<CoachSummaryRequest>,
) -> Response {
    if req.total_moves == 0 || req.total_moves > 600 {
        return coach_error(
            StatusCode::BAD_REQUEST,
            "invalid_game_summary",
            "请提供有效的对局回合数据",
        );
    }

    let style = normalize_style(req.style.as_deref());
    let red = req
        .red_player
        .as_deref()
        .map(|s| sanitize_short(s, 32))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "红方".to_string());
    let black = req
        .black_player
        .as_deref()
        .map(|s| sanitize_short(s, 32))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "黑方".to_string());
    let result = req
        .result
        .as_deref()
        .map(|s| sanitize_short(s, 24))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "未知".to_string());

    let opening_name = req
        .opening_name_zh
        .as_deref()
        .map(|s| sanitize_short(s, 48))
        .filter(|s| !s.is_empty());
    let user_question = req
        .user_question
        .as_deref()
        .map(|s| sanitize_short(s, 240))
        .filter(|s| !s.is_empty());
    let history = sanitize_history(&req.history);

    let mut moments_desc = String::new();
    for m in req.key_moments.iter().take(8) {
        let side = sanitize_short(&m.side, 8);
        let played = sanitize_short(&m.played, 24);
        let best = m
            .best
            .as_deref()
            .map(|s| sanitize_short(s, 24))
            .unwrap_or_default();
        let tag = m
            .tag
            .as_deref()
            .map(|s| sanitize_short(s, 16))
            .unwrap_or_default();
        let swing = m
            .eval_swing_cp
            .map(|v| format!(" 波动{:+}分", v))
            .unwrap_or_default();
        let loc = m
            .ply
            .map(|p| format!("第{p}手({side})"))
            .unwrap_or_else(|| format!("第{}回合 {side}", m.move_number));
        moments_desc.push_str(&format!(
            "- {}: 实战 {} (推荐 {}){} {}\n",
            loc, played, best, swing, tag
        ));
    }

    let system_prompt = format!(
        "你是一位中国象棋复盘教练。请基于给定的对局统计和关键转折点，输出结构清晰的整局复盘总结（胜负手、主要失误与改进建议；引用具体步数时尽量使用「第 N 手」格式），严禁讨论与象棋无关的话题。{}",
        style_instruction(style)
    );
    let mut base_context = format!(
        "对局: {red} vs {black}，结果: {result}，总回合: {}\n",
        req.total_moves
    );
    if let Some(ref op) = opening_name {
        base_context.push_str(&format!("开局定式: {op}\n"));
    }
    if let (Some(ra), Some(ba)) = (req.red_accuracy, req.black_accuracy) {
        base_context.push_str(&format!("精准度: 红方 {:.1}% / 黑方 {:.1}%\n", ra, ba));
    }
    if !moments_desc.is_empty() {
        base_context.push_str("关键转折点:\n");
        base_context.push_str(&moments_desc);
    }

    let messages = assemble_chat_messages(
        &system_prompt,
        &base_context,
        &history,
        user_question.as_deref(),
        "请给出简明实用的复盘总结。",
    );

    let cache_sig = if history.is_empty() {
        Some(format!(
            "v2|{}|{}|{}|{}|{}|{}|{}",
            GAME_SUMMARY_TASK,
            req.total_moves,
            result,
            opening_name.as_deref().unwrap_or(""),
            style,
            moments_desc,
            user_question.as_deref().unwrap_or("")
        ))
    } else {
        None
    };

    execute_coach_task(
        &state,
        &headers,
        auth,
        GAME_SUMMARY_TASK,
        &messages,
        cache_sig.as_deref(),
    )
    .await
}

struct UpstreamChatReply {
    content: String,
    prompt_tokens: u32,
    completion_tokens: u32,
    total_tokens: u32,
}

static COACH_HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn shared_coach_http_client() -> Result<&'static reqwest::Client, (u16, String)> {
    if let Some(c) = COACH_HTTP_CLIENT.get() {
        return Ok(c);
    }
    let built = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(8))
        .pool_idle_timeout(Duration::from_secs(60))
        .pool_max_idle_per_host(16)
        .build()
        .map_err(|e| (0, format!("http_client_error: {e}")))?;
    Ok(COACH_HTTP_CLIENT.get_or_init(|| built))
}

async fn call_openai_compatible(
    target: &ResolvedProviderTarget,
    messages: &[serde_json::Value],
    temperature: f64,
    max_tokens: u32,
) -> Result<UpstreamChatReply, (u16, String)> {
    let client = shared_coach_http_client()?;

    let url = format!("{}/chat/completions", target.base_url.trim_end_matches('/'));
    let body = json!({
        "model": target.model_name,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "stream": false,
        "messages": messages,
    });

    let resp = client
        .post(&url)
        .timeout(Duration::from_secs(target.timeout_sec.clamp(8, 45)))
        .bearer_auth(&target.api_key)
        .json(&body)
        .send()
        .await
        .map_err(|e| (0, format!("network_error: {e}")))?;

    let status = resp.status().as_u16();
    if !resp.status().is_success() {
        let err_txt = resp.text().await.unwrap_or_default();
        return Err((
            status,
            format!("http_{status}: {}", sanitize_short(&err_txt, 120)),
        ));
    }

    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| (status, format!("invalid_json: {e}")))?;

    let content = val
        .pointer("/choices/0/message/content")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    if content.is_empty() {
        return Err((status, "empty_content".to_string()));
    }

    let prompt_tokens = val
        .pointer("/usage/prompt_tokens")
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let completion_tokens = val
        .pointer("/usage/completion_tokens")
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let total_tokens = val
        .pointer("/usage/total_tokens")
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(prompt_tokens.saturating_add(completion_tokens));

    Ok(UpstreamChatReply {
        content,
        prompt_tokens,
        completion_tokens,
        total_tokens,
    })
}

async fn execute_coach_task(
    state: &AppState,
    headers: &HeaderMap,
    auth: AuthUser,
    task_key: &str,
    messages: &[serde_json::Value],
    cache_sig: Option<&str>,
) -> Response {
    let route = resolve_task_route(state, task_key).await;
    let mut targets: Vec<ResolvedProviderTarget> = Vec::new();
    if let Some(p) = route.primary.clone() {
        targets.push(p);
    }
    if let Some(f) = route.fallback.clone() {
        targets.push(f);
    }

    if !route.enabled || targets.is_empty() {
        return coach_error(StatusCode::SERVICE_UNAVAILABLE, "coach_busy", BUSY_MESSAGE);
    }

    let now = Utc::now();
    let eff = match load_effective_entitlement_pool(&state.db, auth.user_id, now).await {
        Ok(e) => e,
        Err(err) => {
            tracing::error!(error = ?err, user_id = %auth.user_id, "failed to load entitlements for coach");
            return coach_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "entitlement_error",
                "读取账户 AI 教练额度失败，请稍后重试",
            );
        }
    };

    let daily_limit = if eff.features.ai_coach {
        eff.features.ai_coach_daily
    } else {
        0
    };
    let day = shanghai_day_key(now);
    let user_day_key = format!("coach:day:{}:{}", auth.user_id, day);
    let used_today = state
        .ephemeral
        .get(&user_day_key)
        .await
        .ok()
        .flatten()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);

    // 1. Check 7-day position/game cache first (0-token instant response; skipped for multi-turn follow-ups)
    let cache_key =
        cache_sig.map(|sig| format!("coach:cache:{}:{}", targets[0].model_name, sha256_hex(sig)));
    if let Some(ref ck) = cache_key {
        if let Ok(Some(cached_content)) = state.ephemeral.get(ck).await {
            if !cached_content.trim().is_empty() {
                record_ai_usage(
                    &state.db,
                    AiUsageRecord {
                        user_id: Some(auth.user_id),
                        task_key,
                        engine_used: "cache",
                        provider_id: &targets[0].provider_id,
                        model_name: &targets[0].model_name,
                        prompt_tokens: 0,
                        completion_tokens: 0,
                        total_tokens: 0,
                        cost_fen: 0.0,
                        latency_ms: 1,
                        cache_hit: true,
                        status: "ok",
                        error_code: None,
                    },
                )
                .await;

                return (
                    StatusCode::OK,
                    Json(CoachReplyResponse {
                        ok: true,
                        code: None,
                        content: Some(cached_content),
                        cached: Some(true),
                        model: Some(targets[0].model_name.clone()),
                        message: None,
                        used_today: Some(used_today),
                        daily_limit: Some(daily_limit),
                        used_credit: Some(false),
                        credits_balance: None,
                    }),
                )
                    .into_response();
            }
        }
    }

    // 2. Per-user daily quota check (fallback to 1 AI compute credit when exhausted)
    let needs_credit = daily_limit == 0 || used_today >= daily_limit;
    if needs_credit {
        let balance = load_credit_balance(&state.db, auth.user_id).await;
        if balance < 1 {
            return coach_error(
                StatusCode::TOO_MANY_REQUESTS,
                "quota_exceeded",
                format!(
                    "今日云端 AI 教练额度已用完（{used_today}/{daily_limit}），明日自动重置；可升级 Pro、邀请好友获赠算力点，或在设置中切换自配 Key / 本地模型"
                ),
            );
        }
    }

    // 3. Free-tier per-IP daily cap (prevents multi-account free-tier farming)
    let is_free = eff.plan_code == "free";
    if is_free {
        let ip = extract_client_ip(headers);
        let ip_key = format!("coach:free_ip:{}:{}", sha256_hex(&ip), day);
        let ip_used = state
            .ephemeral
            .get(&ip_key)
            .await
            .ok()
            .flatten()
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        if ip_used >= COACH_FREE_IP_DAILY_LIMIT {
            return coach_error(StatusCode::SERVICE_UNAVAILABLE, "coach_busy", BUSY_MESSAGE);
        }
    }

    // 4. Short-window RPM rate limit & per-user single-flight concurrency lock
    let rpm_key = format!("coach:rpm:{}", auth.user_id);
    if let Ok(rpm) = state.ephemeral.incr_with_ttl(&rpm_key, 60).await {
        if rpm > COACH_RPM_LIMIT {
            return coach_error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "提问太快啦，请稍等片刻再继续问教练",
            );
        }
    }

    let inflight_key = format!("coach:inflight:{}", auth.user_id);
    match state
        .ephemeral
        .set_nx_ex(&inflight_key, "1", COACH_INFLIGHT_TTL_SEC)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return coach_error(
                StatusCode::TOO_MANY_REQUESTS,
                "in_flight",
                "AI 教练正在为您分析上一手棋，请等待当前讲解完成",
            );
        }
        Err(_) => {}
    }

    // 5. Global daily budget circuit-breaker -> graceful peak-hour fallback
    if !is_within_daily_budget(&state.db, task_key, route.daily_budget_fen).await {
        let _ = state.ephemeral.del(&inflight_key).await;
        record_ai_usage(
            &state.db,
            AiUsageRecord {
                user_id: Some(auth.user_id),
                task_key,
                engine_used: "cloud_llm",
                provider_id: &targets[0].provider_id,
                model_name: &targets[0].model_name,
                prompt_tokens: 0,
                completion_tokens: 0,
                total_tokens: 0,
                cost_fen: 0.0,
                latency_ms: 0,
                cache_hit: false,
                status: "budget_exceeded",
                error_code: Some("daily_budget_exceeded"),
            },
        )
        .await;
        return coach_error(StatusCode::SERVICE_UNAVAILABLE, "coach_busy", BUSY_MESSAGE);
    }

    // 6. Execute upstream call with automatic primary -> fallback failover
    let max_tokens = route.max_tokens.clamp(128, 1200);
    for target in &targets {
        let started = Instant::now();
        let res = call_openai_compatible(target, messages, route.temperature, max_tokens).await;
        let latency_ms = i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX);

        match res {
            Ok(reply) => {
                let _ = state.ephemeral.del(&inflight_key).await;
                let cost_fen = compute_cost_fen(
                    reply.prompt_tokens,
                    reply.completion_tokens,
                    route.input_price_per_1m_fen,
                    route.output_price_per_1m_fen,
                );
                record_ai_usage(
                    &state.db,
                    AiUsageRecord {
                        user_id: Some(auth.user_id),
                        task_key,
                        engine_used: "cloud_llm",
                        provider_id: &target.provider_id,
                        model_name: &target.model_name,
                        prompt_tokens: reply.prompt_tokens,
                        completion_tokens: reply.completion_tokens,
                        total_tokens: reply.total_tokens,
                        cost_fen,
                        latency_ms,
                        cache_hit: false,
                        status: "ok",
                        error_code: None,
                    },
                )
                .await;

                let (next_used, used_credit, credits_balance) = if needs_credit {
                    match spend_one_credit(&state.db, auth.user_id, "cloud_coach_overage", None)
                        .await
                    {
                        Ok(Some(new_bal)) => (used_today, true, Some(new_bal)),
                        Ok(None) => (used_today, false, Some(0)),
                        Err(err) => {
                            tracing::warn!(
                                error = ?err,
                                user_id = %auth.user_id,
                                "failed to deduct AI compute credit for coach overage"
                            );
                            (used_today, false, None)
                        }
                    }
                } else {
                    let next = state
                        .ephemeral
                        .incr_with_ttl(&user_day_key, COACH_DAILY_TTL_SEC)
                        .await
                        .ok()
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(used_today.saturating_add(1));
                    (next, false, None)
                };

                if is_free && !needs_credit {
                    let ip = extract_client_ip(headers);
                    let ip_key = format!("coach:free_ip:{}:{}", sha256_hex(&ip), day);
                    let _ = state
                        .ephemeral
                        .incr_with_ttl(&ip_key, COACH_DAILY_TTL_SEC)
                        .await;
                }

                if let Some(ref ck) = cache_key {
                    let _ = state
                        .ephemeral
                        .set_ex(ck, &reply.content, COACH_CACHE_TTL_SEC)
                        .await;
                }

                return (
                    StatusCode::OK,
                    Json(CoachReplyResponse {
                        ok: true,
                        code: None,
                        content: Some(reply.content),
                        cached: Some(false),
                        model: Some(target.model_name.clone()),
                        message: None,
                        used_today: Some(next_used),
                        daily_limit: Some(daily_limit),
                        used_credit: Some(used_credit),
                        credits_balance,
                    }),
                )
                    .into_response();
            }
            Err((http_status, err_detail)) => {
                tracing::warn!(
                    task = task_key,
                    provider = %target.provider_id,
                    model = %target.model_name,
                    http_status,
                    error = %err_detail,
                    "cloud ai coach upstream failed"
                );
                record_ai_usage(
                    &state.db,
                    AiUsageRecord {
                        user_id: Some(auth.user_id),
                        task_key,
                        engine_used: "cloud_llm",
                        provider_id: &target.provider_id,
                        model_name: &target.model_name,
                        prompt_tokens: 0,
                        completion_tokens: 0,
                        total_tokens: 0,
                        cost_fen: 0.0,
                        latency_ms,
                        cache_hit: false,
                        status: "error",
                        error_code: Some(&err_detail),
                    },
                )
                .await;
            }
        }
    }

    let _ = state.ephemeral.del(&inflight_key).await;
    coach_error(StatusCode::SERVICE_UNAVAILABLE, "coach_busy", BUSY_MESSAGE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coach_explain_request_stays_backward_compatible_and_accepts_followup_fields() {
        let legacy: CoachExplainRequest = serde_json::from_value(json!({
            "fen": "rnbakabnr/9/1c5c1/p1p1p1p1p/9/9/P1P1P1P1P/1C5C1/9/RNBAKABNR w - - 0 1",
            "style": "teaching"
        }))
        .expect("legacy payload should deserialize");
        assert!(legacy.user_question.is_none());
        assert!(legacy.history.is_empty());
        assert!(legacy.move_comparison.is_none());

        let enriched: CoachExplainRequest = serde_json::from_value(json!({
            "fen": "rnbakabnr/9/1c5c1/p1p1p1p1p/9/9/P1P1P1P1P/1C5C1/9/RNBAKABNR w - - 0 1",
            "moveLabel": "炮二平五",
            "openingNameZh": "中炮对屏风马",
            "moveComparison": {
                "ply": 12,
                "played": "炮2退1",
                "best": "车二进六",
                "quality": "败",
                "lossCp": 320
            },
            "userQuestion": "为什么这步是败着？",
            "history": [
                { "role": "assistant", "content": "上轮讲解" }
            ]
        }))
        .expect("enriched payload should deserialize");
        assert_eq!(
            enriched.user_question.as_deref(),
            Some("为什么这步是败着？")
        );
        assert_eq!(enriched.history.len(), 1);
        assert_eq!(
            enriched
                .move_comparison
                .as_ref()
                .and_then(|c| c.best.as_deref()),
            Some("车二进六")
        );
    }

    #[test]
    fn assemble_chat_messages_alternates_strictly_and_filters_roles() {
        let history = sanitize_history(&[
            CoachHistoryMessage {
                role: "system".to_string(),
                content: "ignore me".to_string(),
            },
            CoachHistoryMessage {
                role: "assistant".to_string(),
                content: "先手占优".to_string(),
            },
            CoachHistoryMessage {
                role: "user".to_string(),
                content: "那黑方怎么应对？".to_string(),
            },
            CoachHistoryMessage {
                role: "assistant".to_string(),
                content: "黑方可走马8进7".to_string(),
            },
        ]);
        let msgs = assemble_chat_messages(
            "sys",
            "ctx",
            &history,
            Some("如果改走卒7进1呢？"),
            "default",
        );
        let roles: Vec<&str> = msgs
            .iter()
            .filter_map(|m| m.get("role").and_then(|v| v.as_str()))
            .collect();
        assert_eq!(
            roles,
            vec!["system", "user", "assistant", "user", "assistant", "user"]
        );
        assert!(msgs
            .last()
            .and_then(|m| m.get("content"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .contains("卒7进1"));
    }
}
