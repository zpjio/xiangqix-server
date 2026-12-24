//! Admin Console AI Gateway management & token usage analytics endpoints.

use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::error::ApiError;
use crate::routes::admin::{verify_admin_request, write_audit_log};
use crate::services::ai_gateway::{decrypt_api_key, encrypt_api_key, mask_api_key};
use crate::state::AppState;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AiProviderDto {
    pub id: String,
    pub name: String,
    pub base_url: String,
    pub api_key_hint: String,
    pub has_api_key: bool,
    pub enabled: bool,
    pub timeout_sec: i32,
    pub updated_at: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AiTaskRouteDto {
    pub task_key: String,
    pub display_name: String,
    pub provider_id: Option<String>,
    pub model_name: String,
    pub fallback_provider_id: Option<String>,
    pub fallback_model_name: String,
    pub temperature: f64,
    pub max_tokens: i32,
    pub input_price_per_1m_fen: i32,
    pub output_price_per_1m_fen: i32,
    pub daily_budget_fen: i32,
    pub local_onnx_min_confidence: i16,
    pub enabled: bool,
    pub updated_at: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AiConfigResponse {
    pub local_onnx_compiled: bool,
    pub local_onnx_ready: bool,
    pub local_onnx_concurrency: usize,
    pub env_vision_fallback_configured: bool,
    pub providers: Vec<AiProviderDto>,
    pub routes: Vec<AiTaskRouteDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertAiProviderRequest {
    pub name: String,
    pub base_url: String,
    /// 留空或省略时保留已有密钥；传入新值则加密覆盖
    pub api_key: Option<String>,
    pub enabled: Option<bool>,
    pub timeout_sec: Option<i32>,
}

fn deserialize_double_option<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<String>::deserialize(deserializer)?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateAiRouteRequest {
    /// 未传保持原值；传 null 或空串显式解绑
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub provider_id: Option<Option<String>>,
    pub model_name: Option<String>,
    /// 未传保持原值；传 null 或空串显式解绑
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub fallback_provider_id: Option<Option<String>>,
    pub fallback_model_name: Option<String>,
    pub temperature: Option<f64>,
    pub max_tokens: Option<i32>,
    pub input_price_per_1m_fen: Option<i32>,
    pub output_price_per_1m_fen: Option<i32>,
    pub daily_budget_fen: Option<i32>,
    pub local_onnx_min_confidence: Option<i16>,
    pub enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiUsageQuery {
    pub days: Option<i64>,
    pub status: Option<String>,
    pub task_key: Option<String>,
    pub engine: Option<String>,
    pub limit: Option<i64>,
}

pub async fn get_ai_config(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AiConfigResponse>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;

    let provider_rows = sqlx::query(
        "SELECT id, name, base_url, api_key_enc, api_key_hint, enabled, timeout_sec, updated_at FROM ai_providers ORDER BY id ASC",
    )
    .fetch_all(&state.db)
    .await?;

    let providers = provider_rows
        .into_iter()
        .map(|r| {
            let key_enc: String = r.get("api_key_enc");
            let updated_at: DateTime<Utc> = r.get("updated_at");
            AiProviderDto {
                id: r.get("id"),
                name: r.get("name"),
                base_url: r.get("base_url"),
                api_key_hint: r.get("api_key_hint"),
                has_api_key: !key_enc.trim().is_empty(),
                enabled: r.get("enabled"),
                timeout_sec: r.get("timeout_sec"),
                updated_at: updated_at.timestamp_millis(),
            }
        })
        .collect();

    let route_rows = sqlx::query(
        r#"
        SELECT task_key, display_name, provider_id, model_name,
               fallback_provider_id, fallback_model_name, temperature, max_tokens,
               input_price_per_1m_fen, output_price_per_1m_fen, daily_budget_fen,
               local_onnx_min_confidence, enabled, updated_at
        FROM ai_task_routes
        ORDER BY task_key ASC
        "#,
    )
    .fetch_all(&state.db)
    .await?;

    let routes = route_rows
        .into_iter()
        .map(|r| {
            let updated_at: DateTime<Utc> = r.get("updated_at");
            AiTaskRouteDto {
                task_key: r.get("task_key"),
                display_name: r.get("display_name"),
                provider_id: r.get("provider_id"),
                model_name: r.get("model_name"),
                fallback_provider_id: r.get("fallback_provider_id"),
                fallback_model_name: r.get("fallback_model_name"),
                temperature: r.get("temperature"),
                max_tokens: r.get("max_tokens"),
                input_price_per_1m_fen: r.get("input_price_per_1m_fen"),
                output_price_per_1m_fen: r.get("output_price_per_1m_fen"),
                daily_budget_fen: r.get("daily_budget_fen"),
                local_onnx_min_confidence: r.get("local_onnx_min_confidence"),
                enabled: r.get("enabled"),
                updated_at: updated_at.timestamp_millis(),
            }
        })
        .collect();

    let local = state.local_vision.status();
    Ok(Json(AiConfigResponse {
        local_onnx_compiled: local.compiled,
        local_onnx_ready: local.ready,
        local_onnx_concurrency: local.concurrency,
        env_vision_fallback_configured: state.vision.is_configured(),
        providers,
        routes,
    }))
}

pub async fn upsert_ai_provider(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpsertAiProviderRequest>,
) -> Result<Json<AiProviderDto>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let clean_id = id.trim().to_ascii_lowercase();
    if clean_id.is_empty()
        || clean_id.len() > 48
        || !clean_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ApiError::bad_request(
            "invalid_provider_id",
            "供应商 ID 仅允许字母、数字、下划线或短横线（1-48 字符）",
        ));
    }

    let name = req.name.trim();
    let base_url = req.base_url.trim().trim_end_matches('/');
    if name.is_empty() || (!base_url.starts_with("https://") && !base_url.starts_with("http://")) {
        return Err(ApiError::bad_request(
            "invalid_provider_config",
            "名称不能为空，且 baseUrl 必须以 https:// 或 http:// 开头",
        ));
    }

    let enabled = req.enabled.unwrap_or(true);
    let timeout_sec = req.timeout_sec.unwrap_or(20).clamp(5, 45);
    let seed = state.config.jwt_private_key_hex.as_deref();

    let (new_key_enc, new_key_hint) = match req.api_key.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => (Some(encrypt_api_key(raw, seed)), Some(mask_api_key(raw))),
        _ => (None, None),
    };
    let key_updated = new_key_enc.is_some();

    let row = sqlx::query(
        r#"
        INSERT INTO ai_providers (id, name, base_url, api_key_enc, api_key_hint, enabled, timeout_sec, updated_at)
        VALUES ($1, $2, $3, COALESCE($4, ''), COALESCE($5, ''), $6, $7, now())
        ON CONFLICT (id) DO UPDATE SET
            name = EXCLUDED.name,
            base_url = EXCLUDED.base_url,
            api_key_enc = COALESCE($4, ai_providers.api_key_enc),
            api_key_hint = COALESCE($5, ai_providers.api_key_hint),
            enabled = EXCLUDED.enabled,
            timeout_sec = EXCLUDED.timeout_sec,
            updated_at = now()
        RETURNING id, name, base_url, api_key_enc, api_key_hint, enabled, timeout_sec, updated_at
        "#,
    )
    .bind(&clean_id)
    .bind(name)
    .bind(base_url)
    .bind(new_key_enc)
    .bind(new_key_hint)
    .bind(enabled)
    .bind(timeout_sec)
    .fetch_one(&state.db)
    .await?;

    write_audit_log(
        &state.db,
        None,
        "admin",
        "admin.ai_provider_upsert",
        &ip,
        json!({
            "id": clean_id,
            "name": name,
            "baseUrl": base_url,
            "enabled": enabled,
            "timeoutSec": timeout_sec,
            "keyUpdated": key_updated,
        }),
    )
    .await;

    let key_enc: String = row.get("api_key_enc");
    let updated_at: DateTime<Utc> = row.get("updated_at");
    Ok(Json(AiProviderDto {
        id: row.get("id"),
        name: row.get("name"),
        base_url: row.get("base_url"),
        api_key_hint: row.get("api_key_hint"),
        has_api_key: !key_enc.trim().is_empty(),
        enabled: row.get("enabled"),
        timeout_sec: row.get("timeout_sec"),
        updated_at: updated_at.timestamp_millis(),
    }))
}

pub async fn delete_ai_provider(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let clean_id = id.trim();
    let unbound_routes: Vec<String> = sqlx::query_scalar(
        "SELECT task_key FROM ai_task_routes WHERE provider_id = $1 OR fallback_provider_id = $1 ORDER BY task_key ASC",
    )
    .bind(clean_id)
    .fetch_all(&state.db)
    .await?;

    let res = sqlx::query("DELETE FROM ai_providers WHERE id = $1")
        .bind(clean_id)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found(
            "provider_not_found",
            "未找到对应供应商",
        ));
    }

    write_audit_log(
        &state.db,
        None,
        "admin",
        "admin.ai_provider_delete",
        &ip,
        json!({
            "id": clean_id,
            "unboundRoutes": unbound_routes,
        }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn test_ai_provider(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let row =
        sqlx::query("SELECT base_url, api_key_enc, timeout_sec FROM ai_providers WHERE id = $1")
            .bind(id.trim())
            .fetch_optional(&state.db)
            .await?;

    let Some(row) = row else {
        return Err(ApiError::not_found(
            "provider_not_found",
            "未找到对应供应商",
        ));
    };

    let base_url: String = row.get("base_url");
    let key_enc: String = row.get("api_key_enc");
    let timeout_sec: i32 = row.get("timeout_sec");
    let Some(api_key) = decrypt_api_key(&key_enc, state.config.jwt_private_key_hex.as_deref())
    else {
        return Err(ApiError::bad_request(
            "missing_api_key",
            "该供应商尚未配置有效 API Key",
        ));
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(
            u64::try_from(timeout_sec.clamp(5, 20)).unwrap_or(10),
        ))
        .build()
        .map_err(|e| ApiError::internal(format!("创建 AI 测试客户端失败: {e}")))?;

    let url = format!("{}/models", base_url.trim_end_matches('/'));
    let started = std::time::Instant::now();
    let resp = client.get(&url).bearer_auth(api_key).send().await;
    let latency_ms = started.elapsed().as_millis();

    match resp {
        Ok(r) => {
            let status = r.status();
            Ok(Json(json!({
                "ok": status.is_success(),
                "httpStatus": status.as_u16(),
                "latencyMs": latency_ms,
                "message": if status.is_success() { "连通性测试通过" } else { "上游返回非 2xx 状态码，请检查 Base URL 或 API Key" }
            })))
        }
        Err(e) => Ok(Json(json!({
            "ok": false,
            "httpStatus": 0,
            "latencyMs": latency_ms,
            "message": format!("请求失败：{e}")
        }))),
    }
}

pub async fn update_ai_route(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(task_key): Path<String>,
    Json(req): Json<UpdateAiRouteRequest>,
) -> Result<Json<AiTaskRouteDto>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;
    let clean_key = task_key.trim();

    let update_provider_id = req.provider_id.is_some();
    let clean_provider_id = req
        .provider_id
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let update_fallback_id = req.fallback_provider_id.is_some();
    let clean_fallback_id = req
        .fallback_provider_id
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let row = sqlx::query(
        r#"
        UPDATE ai_task_routes
        SET provider_id = CASE WHEN $2 THEN $3 ELSE provider_id END,
            model_name = COALESCE($4, model_name),
            fallback_provider_id = CASE WHEN $5 THEN $6 ELSE fallback_provider_id END,
            fallback_model_name = COALESCE($7, fallback_model_name),
            temperature = COALESCE($8, temperature),
            max_tokens = COALESCE($9, max_tokens),
            input_price_per_1m_fen = COALESCE($10, input_price_per_1m_fen),
            output_price_per_1m_fen = COALESCE($11, output_price_per_1m_fen),
            daily_budget_fen = COALESCE($12, daily_budget_fen),
            local_onnx_min_confidence = COALESCE($13, local_onnx_min_confidence),
            enabled = COALESCE($14, enabled),
            updated_at = now()
        WHERE task_key = $1
        RETURNING task_key, display_name, provider_id, model_name,
                  fallback_provider_id, fallback_model_name, temperature, max_tokens,
                  input_price_per_1m_fen, output_price_per_1m_fen, daily_budget_fen,
                  local_onnx_min_confidence, enabled, updated_at
        "#,
    )
    .bind(clean_key)
    .bind(update_provider_id)
    .bind(clean_provider_id)
    .bind(req.model_name.map(|s| s.trim().to_string()))
    .bind(update_fallback_id)
    .bind(clean_fallback_id)
    .bind(req.fallback_model_name.map(|s| s.trim().to_string()))
    .bind(req.temperature.map(|t| t.clamp(0.0, 2.0)))
    .bind(req.max_tokens.map(|m| m.clamp(64, 4096)))
    .bind(req.input_price_per_1m_fen.map(|p| p.max(0)))
    .bind(req.output_price_per_1m_fen.map(|p| p.max(0)))
    .bind(req.daily_budget_fen.map(|b| b.max(0)))
    .bind(req.local_onnx_min_confidence.map(|c| c.clamp(50, 99)))
    .bind(req.enabled)
    .fetch_optional(&state.db)
    .await?;

    let Some(r) = row else {
        return Err(ApiError::not_found(
            "route_not_found",
            "未找到对应 AI 场景路由",
        ));
    };

    let result_provider_id: Option<String> = r.get("provider_id");
    let result_model_name: String = r.get("model_name");
    let result_fallback_id: Option<String> = r.get("fallback_provider_id");
    let result_daily_budget_fen: i32 = r.get("daily_budget_fen");
    let result_enabled: bool = r.get("enabled");

    write_audit_log(
        &state.db,
        None,
        "admin",
        "admin.ai_route_update",
        &ip,
        json!({
            "taskKey": clean_key,
            "enabled": result_enabled,
            "providerId": result_provider_id,
            "modelName": result_model_name,
            "fallbackProviderId": result_fallback_id,
            "dailyBudgetFen": result_daily_budget_fen,
        }),
    )
    .await;

    let updated_at: DateTime<Utc> = r.get("updated_at");
    Ok(Json(AiTaskRouteDto {
        task_key: r.get("task_key"),
        display_name: r.get("display_name"),
        provider_id: r.get("provider_id"),
        model_name: r.get("model_name"),
        fallback_provider_id: r.get("fallback_provider_id"),
        fallback_model_name: r.get("fallback_model_name"),
        temperature: r.get("temperature"),
        max_tokens: r.get("max_tokens"),
        input_price_per_1m_fen: r.get("input_price_per_1m_fen"),
        output_price_per_1m_fen: r.get("output_price_per_1m_fen"),
        daily_budget_fen: r.get("daily_budget_fen"),
        local_onnx_min_confidence: r.get("local_onnx_min_confidence"),
        enabled: r.get("enabled"),
        updated_at: updated_at.timestamp_millis(),
    }))
}

pub async fn get_ai_usage(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AiUsageQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let days = q.days.unwrap_or(7).clamp(1, 90);
    let since = Utc::now() - ChronoDuration::days(days);

    let summary_row = sqlx::query(
        r#"
        SELECT
            COUNT(*)::bigint AS total_calls,
            COUNT(*) FILTER (WHERE engine_used = 'local_onnx')::bigint AS local_calls,
            COUNT(*) FILTER (WHERE engine_used <> 'local_onnx')::bigint AS cloud_calls,
            COALESCE(SUM(prompt_tokens), 0)::bigint AS prompt_tokens,
            COALESCE(SUM(completion_tokens), 0)::bigint AS completion_tokens,
            COALESCE(SUM(total_tokens), 0)::bigint AS total_tokens,
            COALESCE(SUM(cost_fen), 0)::double precision AS total_cost_fen,
            COALESCE(AVG(latency_ms), 0)::double precision AS avg_latency_ms
        FROM ai_usage_logs
        WHERE created_at >= $1
        "#,
    )
    .bind(since)
    .fetch_one(&state.db)
    .await?;

    let total_calls: i64 = summary_row.get("total_calls");
    let local_calls: i64 = summary_row.get("local_calls");
    let cloud_calls: i64 = summary_row.get("cloud_calls");
    let total_cost_fen: f64 = summary_row.get("total_cost_fen");
    let local_hit_rate = if total_calls > 0 {
        ((local_calls as f64) * 1000.0 / (total_calls as f64)).round() / 10.0
    } else {
        0.0
    };

    let by_day_rows = sqlx::query(
        r#"
        SELECT
            to_char(created_at AT TIME ZONE 'Asia/Shanghai', 'YYYY-MM-DD') AS day,
            COUNT(*) FILTER (WHERE engine_used = 'local_onnx')::bigint AS local_calls,
            COUNT(*) FILTER (WHERE engine_used <> 'local_onnx')::bigint AS cloud_calls,
            COALESCE(SUM(total_tokens), 0)::bigint AS total_tokens,
            COALESCE(SUM(cost_fen), 0)::double precision AS cost_fen
        FROM ai_usage_logs
        WHERE created_at >= $1
        GROUP BY 1
        ORDER BY 1 ASC
        "#,
    )
    .bind(since)
    .fetch_all(&state.db)
    .await?;

    let by_day: Vec<serde_json::Value> = by_day_rows
        .into_iter()
        .map(|r| {
            let cost_fen: f64 = r.get("cost_fen");
            json!({
                "date": r.get::<String, _>("day"),
                "localCalls": r.get::<i64, _>("local_calls"),
                "cloudCalls": r.get::<i64, _>("cloud_calls"),
                "totalTokens": r.get::<i64, _>("total_tokens"),
                "costYuan": (cost_fen / 100.0 * 10000.0).round() / 10000.0,
            })
        })
        .collect();

    let by_task_rows = sqlx::query(
        r#"
        SELECT
            task_key,
            COUNT(*)::bigint AS calls,
            COUNT(*) FILTER (WHERE engine_used = 'local_onnx')::bigint AS local_calls,
            COUNT(*) FILTER (WHERE status <> 'ok')::bigint AS error_calls,
            COALESCE(SUM(total_tokens), 0)::bigint AS total_tokens,
            COALESCE(SUM(cost_fen), 0)::double precision AS cost_fen,
            COALESCE(AVG(latency_ms), 0)::double precision AS avg_latency_ms
        FROM ai_usage_logs
        WHERE created_at >= $1
        GROUP BY task_key
        ORDER BY calls DESC
        "#,
    )
    .bind(since)
    .fetch_all(&state.db)
    .await?;

    let by_task: Vec<serde_json::Value> = by_task_rows
        .into_iter()
        .map(|r| {
            let cost_fen: f64 = r.get("cost_fen");
            json!({
                "taskKey": r.get::<String, _>("task_key"),
                "calls": r.get::<i64, _>("calls"),
                "localCalls": r.get::<i64, _>("local_calls"),
                "errorCalls": r.get::<i64, _>("error_calls"),
                "totalTokens": r.get::<i64, _>("total_tokens"),
                "costYuan": (cost_fen / 100.0 * 10000.0).round() / 10000.0,
                "avgLatencyMs": (r.get::<f64, _>("avg_latency_ms")).round(),
            })
        })
        .collect();

    let status_filter = q
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all")
        .map(str::to_ascii_lowercase);
    let task_filter = q
        .task_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all")
        .map(str::to_string);
    let engine_filter = q
        .engine
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all")
        .map(str::to_ascii_lowercase);
    let log_limit = q.limit.unwrap_or(50).clamp(1, 200);

    let recent_rows = sqlx::query(
        r#"
        SELECT id, user_id, task_key, engine_used, provider_id, model_name,
               prompt_tokens, completion_tokens, total_tokens, cost_fen,
               latency_ms, cache_hit, status, error_code, created_at
        FROM ai_usage_logs
        WHERE created_at >= $1
          AND ($2::text IS NULL OR ($2 = 'error' AND status <> 'ok') OR ($2 = 'ok' AND status = 'ok'))
          AND ($3::text IS NULL OR task_key = $3)
          AND ($4::text IS NULL OR ($4 = 'local' AND engine_used = 'local_onnx') OR ($4 = 'cloud' AND engine_used <> 'local_onnx'))
        ORDER BY id DESC
        LIMIT $5
        "#,
    )
    .bind(since)
    .bind(status_filter)
    .bind(task_filter)
    .bind(engine_filter)
    .bind(log_limit)
    .fetch_all(&state.db)
    .await?;

    let recent_logs: Vec<serde_json::Value> = recent_rows
        .into_iter()
        .map(|r| {
            let created_at: DateTime<Utc> = r.get("created_at");
            let uid: Option<Uuid> = r.get("user_id");
            let cost_fen: f64 = r.get("cost_fen");
            json!({
                "id": r.get::<i64, _>("id"),
                "userId": uid.map(|u| u.to_string()),
                "taskKey": r.get::<String, _>("task_key"),
                "engineUsed": r.get::<String, _>("engine_used"),
                "providerId": r.get::<String, _>("provider_id"),
                "modelName": r.get::<String, _>("model_name"),
                "promptTokens": r.get::<i32, _>("prompt_tokens"),
                "completionTokens": r.get::<i32, _>("completion_tokens"),
                "totalTokens": r.get::<i32, _>("total_tokens"),
                "costFen": cost_fen,
                "latencyMs": r.get::<i32, _>("latency_ms"),
                "cacheHit": r.get::<bool, _>("cache_hit"),
                "status": r.get::<String, _>("status"),
                "errorCode": r.get::<Option<String>, _>("error_code"),
                "createdAt": created_at.timestamp_millis(),
            })
        })
        .collect();

    Ok(Json(json!({
        "days": days,
        "summary": {
            "totalCalls": total_calls,
            "localOnnxCalls": local_calls,
            "cloudCalls": cloud_calls,
            "localOnnxHitRatePct": local_hit_rate,
            "promptTokens": summary_row.get::<i64, _>("prompt_tokens"),
            "completionTokens": summary_row.get::<i64, _>("completion_tokens"),
            "totalTokens": summary_row.get::<i64, _>("total_tokens"),
            "totalCostYuan": (total_cost_fen / 100.0 * 10000.0).round() / 10000.0,
            "avgLatencyMs": (summary_row.get::<f64, _>("avg_latency_ms")).round(),
        },
        "byDay": by_day,
        "byTask": by_task,
        "recentLogs": recent_logs,
    })))
}
