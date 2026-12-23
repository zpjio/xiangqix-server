//! AI Gateway service: encrypted provider secrets, dynamic task routing, daily budget guard, and token usage ledger.

use base64::Engine as _;
use chrono::{DateTime, FixedOffset, Utc};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::state::AppState;

type HmacSha256 = Hmac<Sha256>;

const ENC_PREFIX: &str = "enc:v1:";

fn derive_master_keys(seed_hex: Option<&str>) -> ([u8; 32], [u8; 32]) {
    let seed = seed_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("xiangqix-dev-ephemeral-ai-key-seed");
    let enc_key: [u8; 32] = Sha256::digest(format!("xqs:ai:enc:v1:{seed}").as_bytes()).into();
    let mac_key: [u8; 32] = Sha256::digest(format!("xqs:ai:mac:v1:{seed}").as_bytes()).into();
    (enc_key, mac_key)
}

fn keystream_xor(enc_key: &[u8; 32], nonce: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut counter: u32 = 0;
    for chunk in data.chunks(32) {
        let mut hasher = Sha256::new();
        hasher.update(enc_key);
        hasher.update(nonce);
        hasher.update(counter.to_be_bytes());
        let block = hasher.finalize();
        for (b, k) in chunk.iter().zip(block.iter()) {
            out.push(b ^ k);
        }
        counter = counter.wrapping_add(1);
    }
    out
}

pub fn encrypt_api_key(plain: &str, seed_hex: Option<&str>) -> String {
    let trimmed = plain.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let (enc_key, mac_key) = derive_master_keys(seed_hex);
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ciphertext = keystream_xor(&enc_key, &nonce, trimmed.as_bytes());

    let mut mac = HmacSha256::new_from_slice(&mac_key).expect("HMAC key length");
    mac.update(&nonce);
    mac.update(&ciphertext);
    let tag = mac.finalize().into_bytes();

    let mut blob = Vec::with_capacity(16 + ciphertext.len() + 32);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    blob.extend_from_slice(&tag);
    format!(
        "{ENC_PREFIX}{}",
        base64::engine::general_purpose::STANDARD.encode(blob)
    )
}

pub fn decrypt_api_key(stored: &str, seed_hex: Option<&str>) -> Option<String> {
    let trimmed = stored.trim();
    if trimmed.is_empty() {
        return None;
    }
    let Some(b64) = trimmed.strip_prefix(ENC_PREFIX) else {
        return Some(trimmed.to_string());
    };
    let blob = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    if blob.len() < 16 + 32 {
        return None;
    }
    let (nonce_slice, rest) = blob.split_at(16);
    let (ciphertext, tag) = rest.split_at(rest.len() - 32);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(nonce_slice);

    let (enc_key, mac_key) = derive_master_keys(seed_hex);
    let mut mac = HmacSha256::new_from_slice(&mac_key).ok()?;
    mac.update(&nonce);
    mac.update(ciphertext);
    mac.verify_slice(tag).ok()?;

    let plain = keystream_xor(&enc_key, &nonce, ciphertext);
    String::from_utf8(plain).ok()
}

pub fn mask_api_key(plain: &str) -> String {
    let t = plain.trim();
    if t.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = t.chars().collect();
    if chars.len() <= 8 {
        return "****".to_string();
    }
    let prefix: String = chars.iter().take(4).collect();
    let suffix: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{prefix}***{suffix}")
}

#[derive(Clone, Debug)]
pub struct ResolvedProviderTarget {
    pub provider_id: String,
    pub base_url: String,
    pub api_key: String,
    pub model_name: String,
    pub timeout_sec: u64,
}

#[derive(Clone, Debug)]
pub struct ResolvedTaskRoute {
    pub task_key: String,
    pub enabled: bool,
    pub primary: Option<ResolvedProviderTarget>,
    pub fallback: Option<ResolvedProviderTarget>,
    pub input_price_per_1m_fen: i32,
    pub output_price_per_1m_fen: i32,
    pub temperature: f64,
    pub max_tokens: u32,
    pub daily_budget_fen: i32,
    pub local_onnx_min_confidence: u8,
}

pub async fn resolve_task_route(state: &AppState, task_key: &str) -> ResolvedTaskRoute {
    let seed = state.config.jwt_private_key_hex.as_deref();
    let row = sqlx::query(
        r#"
        SELECT
            r.enabled,
            r.provider_id,
            r.model_name,
            r.fallback_provider_id,
            r.fallback_model_name,
            r.temperature,
            r.max_tokens,
            r.input_price_per_1m_fen,
            r.output_price_per_1m_fen,
            r.daily_budget_fen,
            r.local_onnx_min_confidence,
            p1.base_url AS p1_base,
            p1.api_key_enc AS p1_key,
            p1.enabled AS p1_enabled,
            p1.timeout_sec AS p1_timeout,
            p2.base_url AS p2_base,
            p2.api_key_enc AS p2_key,
            p2.enabled AS p2_enabled,
            p2.timeout_sec AS p2_timeout
        FROM ai_task_routes r
        LEFT JOIN ai_providers p1 ON p1.id = r.provider_id
        LEFT JOIN ai_providers p2 ON p2.id = r.fallback_provider_id
        WHERE r.task_key = $1
        "#,
    )
    .bind(task_key)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    if let Some(r) = row {
        let primary = extract_target(
            r.get::<Option<String>, _>("provider_id"),
            r.get::<Option<String>, _>("p1_base"),
            r.get::<Option<String>, _>("p1_key"),
            r.get::<Option<bool>, _>("p1_enabled"),
            r.get::<Option<i32>, _>("p1_timeout"),
            r.get::<String, _>("model_name"),
            seed,
        );
        let fallback = extract_target(
            r.get::<Option<String>, _>("fallback_provider_id"),
            r.get::<Option<String>, _>("p2_base"),
            r.get::<Option<String>, _>("p2_key"),
            r.get::<Option<bool>, _>("p2_enabled"),
            r.get::<Option<i32>, _>("p2_timeout"),
            r.get::<String, _>("fallback_model_name"),
            seed,
        );
        let mut resolved = ResolvedTaskRoute {
            task_key: task_key.to_string(),
            enabled: r.get::<bool, _>("enabled"),
            primary,
            fallback,
            temperature: r.get::<f64, _>("temperature").clamp(0.0, 2.0),
            max_tokens: u32::try_from(r.get::<i32, _>("max_tokens").clamp(64, 4096)).unwrap_or(512),
            input_price_per_1m_fen: r.get::<i32, _>("input_price_per_1m_fen").max(0),
            output_price_per_1m_fen: r.get::<i32, _>("output_price_per_1m_fen").max(0),
            daily_budget_fen: r.get::<i32, _>("daily_budget_fen").max(0),
            local_onnx_min_confidence: u8::try_from(
                r.get::<i16, _>("local_onnx_min_confidence").clamp(50, 99),
            )
            .unwrap_or(85),
        };
        // 未在后台配置 DB 供应商时，vision_fallback 自动兼容环境变量 XQS_VISION_API_KEY
        if task_key == "vision_fallback" && resolved.primary.is_none() {
            if let Some(env_key) = state.config.vision_api_key.as_deref() {
                resolved.primary = Some(ResolvedProviderTarget {
                    provider_id: "env_vision".to_string(),
                    base_url: state.config.vision_api_base.clone(),
                    api_key: env_key.to_string(),
                    model_name: state.config.vision_model.clone(),
                    timeout_sec: state.config.vision_timeout_sec,
                });
            }
        }
        return resolved;
    }

    let primary = if task_key == "vision_fallback" {
        state
            .config
            .vision_api_key
            .as_deref()
            .map(|k| ResolvedProviderTarget {
                provider_id: "env_vision".to_string(),
                base_url: state.config.vision_api_base.clone(),
                api_key: k.to_string(),
                model_name: state.config.vision_model.clone(),
                timeout_sec: state.config.vision_timeout_sec,
            })
    } else {
        None
    };

    ResolvedTaskRoute {
        task_key: task_key.to_string(),
        enabled: true,
        primary,
        fallback: None,
        temperature: 0.3,
        max_tokens: 512,
        input_price_per_1m_fen: 0,
        output_price_per_1m_fen: 0,
        daily_budget_fen: 0,
        local_onnx_min_confidence: 85,
    }
}

fn extract_target(
    provider_id: Option<String>,
    base_url: Option<String>,
    key_enc: Option<String>,
    enabled: Option<bool>,
    timeout_sec: Option<i32>,
    model_name: String,
    seed: Option<&str>,
) -> Option<ResolvedProviderTarget> {
    if !enabled.unwrap_or(false) {
        return None;
    }
    let pid = provider_id?.trim().to_string();
    let base = base_url?.trim().to_string();
    let api_key = decrypt_api_key(&key_enc?, seed)?;
    if pid.is_empty() || base.is_empty() || api_key.trim().is_empty() {
        return None;
    }
    Some(ResolvedProviderTarget {
        provider_id: pid,
        base_url: base,
        api_key,
        model_name: model_name.trim().to_string(),
        timeout_sec: u64::try_from(timeout_sec.unwrap_or(20).clamp(5, 45)).unwrap_or(20),
    })
}

pub fn compute_cost_fen(
    prompt_tokens: u32,
    completion_tokens: u32,
    input_price_per_1m_fen: i32,
    output_price_per_1m_fen: i32,
) -> f64 {
    let in_cost = (prompt_tokens as f64) * (input_price_per_1m_fen.max(0) as f64) / 1_000_000.0;
    let out_cost =
        (completion_tokens as f64) * (output_price_per_1m_fen.max(0) as f64) / 1_000_000.0;
    ((in_cost + out_cost) * 10_000.0).round() / 10_000.0
}

/// Asia/Shanghai (UTC+8) 固定时区偏移，与后台用量趋势报表按自然日切天保持一致。
fn shanghai_offset() -> FixedOffset {
    FixedOffset::east_opt(8 * 3600).expect("valid UTC+8 offset")
}

/// 返回给定时刻所在北京时间（UTC+8）自然日 00:00:00 对应的 UTC 时间戳。
pub fn shanghai_day_start_utc(now: DateTime<Utc>) -> DateTime<Utc> {
    let tz = shanghai_offset();
    let local_date = now.with_timezone(&tz).date_naive();
    local_date
        .and_hms_opt(0, 0, 0)
        .expect("valid midnight")
        .and_local_timezone(tz)
        .single()
        .expect("fixed offset is unambiguous")
        .with_timezone(&Utc)
}

/// 返回给定时刻对应的北京时间日期键（`YYYYMMDD`），用于每日额度计数。
pub fn shanghai_day_key(now: DateTime<Utc>) -> String {
    now.with_timezone(&shanghai_offset())
        .format("%Y%m%d")
        .to_string()
}

pub async fn is_within_daily_budget(pool: &PgPool, task_key: &str, daily_budget_fen: i32) -> bool {
    if daily_budget_fen <= 0 {
        return true;
    }
    let today_start = shanghai_day_start_utc(Utc::now());
    let spent: f64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(cost_fen), 0)::double precision FROM ai_usage_logs WHERE task_key = $1 AND created_at >= $2",
    )
    .bind(task_key)
    .bind(today_start)
    .fetch_one(pool)
    .await
    .unwrap_or(0.0);
    spent < (daily_budget_fen as f64)
}

pub struct AiUsageRecord<'a> {
    pub user_id: Option<Uuid>,
    pub task_key: &'a str,
    pub engine_used: &'a str,
    pub provider_id: &'a str,
    pub model_name: &'a str,
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub total_tokens: u32,
    pub cost_fen: f64,
    pub latency_ms: i32,
    pub cache_hit: bool,
    pub status: &'a str,
    pub error_code: Option<&'a str>,
}

pub async fn record_ai_usage(pool: &PgPool, rec: AiUsageRecord<'_>) {
    if let Err(e) = sqlx::query(
        r#"
        INSERT INTO ai_usage_logs (
            user_id, task_key, engine_used, provider_id, model_name,
            prompt_tokens, completion_tokens, total_tokens, cost_fen,
            latency_ms, cache_hit, status, error_code
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        "#,
    )
    .bind(rec.user_id)
    .bind(rec.task_key)
    .bind(rec.engine_used)
    .bind(rec.provider_id)
    .bind(rec.model_name)
    .bind(i32::try_from(rec.prompt_tokens).unwrap_or(i32::MAX))
    .bind(i32::try_from(rec.completion_tokens).unwrap_or(i32::MAX))
    .bind(i32::try_from(rec.total_tokens).unwrap_or(i32::MAX))
    .bind(rec.cost_fen)
    .bind(rec.latency_ms.max(0))
    .bind(rec.cache_hit)
    .bind(rec.status)
    .bind(rec.error_code)
    .execute(pool)
    .await
    {
        tracing::warn!(error = %e, task_key = rec.task_key, "failed to record ai_usage_logs");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip_and_tamper_detection() {
        let seed = Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        let secret = "sk-dashscope-live-secret-9876543210";
        let enc = encrypt_api_key(secret, seed);
        assert!(enc.starts_with("enc:v1:"));
        assert_ne!(enc, secret);
        assert_eq!(decrypt_api_key(&enc, seed).as_deref(), Some(secret));
        assert!(decrypt_api_key(&enc, Some("wrong-seed")).is_none());

        // Tamper last char
        let mut tampered = enc.clone();
        tampered.pop();
        tampered.push('X');
        assert!(decrypt_api_key(&tampered, seed).is_none());
    }

    #[test]
    fn masks_api_keys_safely() {
        assert_eq!(mask_api_key("sk-1234567890abcd"), "sk-1***abcd");
        assert_eq!(mask_api_key("short"), "****");
        assert_eq!(mask_api_key(""), "");
    }

    #[test]
    fn shanghai_day_helpers_align_to_utc_plus_8() {
        // 2026-12-21 16:30:00 UTC == 2026-12-22 00:30:00 Asia/Shanghai
        let ts = DateTime::parse_from_rfc3339("2026-12-21T16:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(shanghai_day_key(ts), "20261222");
        assert_eq!(
            shanghai_day_start_utc(ts).to_rfc3339(),
            "2026-12-21T16:00:00+00:00"
        );
    }
}
