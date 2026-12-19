//! DoloPay REST OpenAPI v1 client, HMAC-SHA256 signer/verifier, and QR image proxy.
//!
//! Aligns with `zpjio/dolopay` (`DOLOPAY_REST_V1` protocol):
//! - Canonical signing string: sorted non-empty `k=v` pairs joined by `&`, suffixed with `&key=<app_secret>`.
//! - Signature: lowercase hex `HMAC-SHA256(key = app_secret, msg = canonical_string)`.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use xq_sync_proto::BillingChannel;

use crate::error::ApiError;

/// Cached personal QR image bytes from DoloPay (`/api/v1/public/qrcode/:channel`).
#[derive(Clone)]
struct CachedQrImage {
    bytes: Vec<u8>,
    content_type: String,
    fetched_at: Instant,
}

const QR_CACHE_TTL: Duration = Duration::from_secs(300);
const MAX_QR_IMAGE_BYTES: usize = 2 * 1024 * 1024;

/// Validates DoloPay order IDs before persisting or interpolating into URL paths.
pub fn is_valid_provider_order_id(id: &str) -> bool {
    (4..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[derive(Clone)]
pub struct DoloPayClient {
    http: Client,
    pub base_url: Option<String>,
    pub app_id: Option<String>,
    pub app_secret: Option<String>,
    pub notify_url: Option<String>,
    pub return_url: Option<String>,
    qr_cache: std::sync::Arc<RwLock<HashMap<String, CachedQrImage>>>,
}

#[derive(Debug, Clone)]
pub struct DoloPayCreateOrderParams<'a> {
    pub out_trade_no: &'a str,
    pub channel: BillingChannel,
    pub amount_yuan: &'a str,
    pub product_title: &'a str,
    pub attach: Option<&'a str>,
    pub return_url_override: Option<&'a str>,
    pub payer_nick_name: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct DoloPayCreatedOrder {
    pub order_id: String,
    pub out_trade_no: String,
    pub remark_code: String,
    pub cashier_url: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct DoloPayMarkPaidResult {
    pub status: String,
    pub message: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoloPayWebhookPayload {
    pub app_id: String,
    pub order_id: String,
    pub out_trade_no: String,
    pub channel: String,
    pub nominal_amount_cents: i64,
    pub actual_amount_cents: i64,
    pub actual_amount_yuan: String,
    pub remark_code: String,
    #[serde(default)]
    pub attach: Option<String>,
    pub status: String,
    pub timestamp: i64,
    #[serde(default)]
    pub sign: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DoloPayCreateOrderBody<'a> {
    app_id: &'a str,
    out_trade_no: &'a str,
    channel: &'a str,
    amount: &'a str,
    product_title: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    attach: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    notify_url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    return_url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payer_nick_name: Option<&'a str>,
    sign: String,
}

#[derive(Debug, Deserialize)]
struct DoloPayApiEnvelope<T> {
    code: i32,
    #[serde(default)]
    msg: String,
    data: Option<T>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DoloPayCreateOrderData {
    order_id: String,
    out_trade_no: String,
    remark_code: String,
    cashier_url: String,
    expires_at: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DoloPayMarkPaidData {
    status: String,
}

impl DoloPayClient {
    pub fn new(
        base_url: Option<String>,
        app_id: Option<String>,
        app_secret: Option<String>,
        notify_url: Option<String>,
        return_url: Option<String>,
    ) -> Self {
        let http = Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("build reqwest client");
        Self {
            http,
            base_url: base_url.map(|u| u.trim_end_matches('/').to_string()),
            app_id,
            app_secret,
            notify_url,
            return_url,
            qr_cache: std::sync::Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.base_url.is_some() && self.app_id.is_some() && self.app_secret.is_some()
    }

    fn require_creds(&self) -> Result<(&str, &str, &str), ApiError> {
        let base_url = self.base_url.as_deref().ok_or_else(|| {
            ApiError::service_unavailable("billing_not_configured", "支付网关尚未配置")
        })?;
        let app_id = self.app_id.as_deref().ok_or_else(|| {
            ApiError::service_unavailable("billing_not_configured", "支付网关 AppID 未配置")
        })?;
        let app_secret = self.app_secret.as_deref().ok_or_else(|| {
            ApiError::service_unavailable("billing_not_configured", "支付网关 AppSecret 未配置")
        })?;
        Ok((base_url, app_id, app_secret))
    }

    /// Calls `POST /api/v1/orders/create` on DoloPay.
    pub async fn create_order(
        &self,
        req: DoloPayCreateOrderParams<'_>,
    ) -> Result<DoloPayCreatedOrder, ApiError> {
        let (base_url, app_id, app_secret) = self.require_creds()?;
        let notify_url = self.notify_url.as_deref();
        let return_url = req
            .return_url_override
            .filter(|s| !s.trim().is_empty())
            .or(self.return_url.as_deref());

        let mut params = BTreeMap::new();
        params.insert("appId", app_id.to_string());
        params.insert("outTradeNo", req.out_trade_no.to_string());
        params.insert("channel", req.channel.as_str().to_string());
        params.insert("amount", req.amount_yuan.to_string());
        params.insert("productTitle", req.product_title.to_string());
        if let Some(a) = req.attach.filter(|s| !s.trim().is_empty()) {
            params.insert("attach", a.to_string());
        }
        if let Some(nu) = notify_url.filter(|s| !s.trim().is_empty()) {
            params.insert("notifyUrl", nu.to_string());
        }
        if let Some(ru) = return_url.filter(|s| !s.trim().is_empty()) {
            params.insert("returnUrl", ru.to_string());
        }

        let sign = compute_canonical_hmac_sha256(&params, app_secret);

        let body = DoloPayCreateOrderBody {
            app_id,
            out_trade_no: req.out_trade_no,
            channel: req.channel.as_str(),
            amount: req.amount_yuan,
            product_title: req.product_title,
            attach: req.attach.filter(|s| !s.trim().is_empty()),
            notify_url: notify_url.filter(|s| !s.trim().is_empty()),
            return_url: return_url.filter(|s| !s.trim().is_empty()),
            payer_nick_name: req.payer_nick_name.filter(|s| !s.trim().is_empty()),
            sign,
        };

        let url = format!("{base_url}/api/v1/orders/create");
        let resp = self.http.post(&url).json(&body).send().await.map_err(|e| {
            ApiError::service_unavailable("payment_gateway_error", format!("连接支付网关失败: {e}"))
        })?;

        let status = resp.status();
        let env: DoloPayApiEnvelope<DoloPayCreateOrderData> = resp.json().await.map_err(|e| {
            ApiError::service_unavailable(
                "payment_gateway_error",
                format!("解析支付网关响应失败: {e}"),
            )
        })?;

        if !status.is_success() || env.code != 0 {
            let msg = if env.msg.is_empty() {
                format!("支付网关下单失败 (HTTP {status})")
            } else {
                env.msg
            };
            return Err(ApiError::service_unavailable(
                "payment_gateway_rejected",
                msg,
            ));
        }

        let data = env.data.ok_or_else(|| {
            ApiError::service_unavailable("payment_gateway_error", "支付网关未返回订单数据")
        })?;
        if !is_valid_provider_order_id(&data.order_id) {
            return Err(ApiError::service_unavailable(
                "payment_gateway_error",
                "支付网关返回了非法格式的订单号",
            ));
        }

        Ok(DoloPayCreatedOrder {
            order_id: data.order_id,
            out_trade_no: data.out_trade_no,
            remark_code: data.remark_code,
            cashier_url: data.cashier_url,
            expires_at: data.expires_at,
        })
    }

    /// Calls `POST /api/v1/orders/{provider_order_id}/mark-paid` on DoloPay to notify admin.
    pub async fn mark_paid(
        &self,
        provider_order_id: &str,
    ) -> Result<DoloPayMarkPaidResult, ApiError> {
        if !is_valid_provider_order_id(provider_order_id) {
            return Err(ApiError::bad_request(
                "invalid_provider_order_id",
                "支付网关订单号格式无效",
            ));
        }
        let (base_url, app_id, app_secret) = self.require_creds()?;
        let ts_ms = chrono::Utc::now().timestamp_millis();
        let mut sign_params = BTreeMap::new();
        sign_params.insert("appId", app_id.to_string());
        sign_params.insert("orderId", provider_order_id.to_string());
        sign_params.insert("timestamp", ts_ms.to_string());
        let sig = compute_canonical_hmac_sha256(&sign_params, app_secret);

        let url = format!("{base_url}/api/v1/orders/{provider_order_id}/mark-paid");
        let resp = self
            .http
            .post(&url)
            .header("X-DoloPay-App-Id", app_id)
            .header("X-DoloPay-Timestamp", ts_ms.to_string())
            .header("X-DoloPay-Signature", sig)
            .send()
            .await
            .map_err(|e| {
                ApiError::service_unavailable(
                    "payment_gateway_error",
                    format!("通知支付网关失败: {e}"),
                )
            })?;

        let status = resp.status();
        let env: DoloPayApiEnvelope<DoloPayMarkPaidData> = resp.json().await.map_err(|e| {
            ApiError::service_unavailable(
                "payment_gateway_error",
                format!("解析支付网关响应失败: {e}"),
            )
        })?;

        if !status.is_success() || env.code != 0 {
            let msg = if env.msg.is_empty() {
                format!("提交已支付申报失败 (HTTP {status})")
            } else {
                env.msg
            };
            return if status.as_u16() == 429 {
                Err(ApiError::too_many_requests("mark_paid_cooldown", msg))
            } else {
                Err(ApiError::bad_request("mark_paid_rejected", msg))
            };
        }

        Ok(DoloPayMarkPaidResult {
            status: env
                .data
                .map(|d| d.status)
                .unwrap_or_else(|| "AWAITING_APPROVAL".to_string()),
            message: if env.msg.is_empty() {
                "已发送核销提醒，站长确认后自动到账".to_string()
            } else {
                env.msg
            },
        })
    }

    /// Fetches personal QR code image from DoloPay with a 5-minute in-memory cache.
    pub async fn fetch_qrcode_image(
        &self,
        channel: BillingChannel,
    ) -> Result<(Vec<u8>, String), ApiError> {
        let key = channel.as_str();
        {
            let guard = self.qr_cache.read().await;
            if let Some(cached) = guard.get(key) {
                if cached.fetched_at.elapsed() < QR_CACHE_TTL {
                    return Ok((cached.bytes.clone(), cached.content_type.clone()));
                }
            }
        }

        let (base_url, _, _) = self.require_creds()?;
        let url = format!("{base_url}/api/v1/public/qrcode/{key}");
        let resp = self.http.get(&url).send().await.map_err(|e| {
            ApiError::service_unavailable("payment_gateway_error", format!("获取收款码失败: {e}"))
        })?;

        if !resp.status().is_success() {
            return Err(ApiError::not_found(
                "qrcode_not_configured",
                format!("尚未配置 {} 收款码图片", key),
            ));
        }

        let raw_content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let content_type = match raw_content_type.as_str() {
            "image/png" | "image/jpeg" | "image/webp" => raw_content_type,
            _ => {
                return Err(ApiError::service_unavailable(
                    "invalid_qrcode_content_type",
                    "支付网关返回了非图片格式的收款码响应",
                ));
            }
        };
        if let Some(len) = resp.content_length() {
            if len > MAX_QR_IMAGE_BYTES as u64 {
                return Err(ApiError::service_unavailable(
                    "qrcode_too_large",
                    "收款码图片体积超过限制",
                ));
            }
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| {
                ApiError::service_unavailable(
                    "payment_gateway_error",
                    format!("读取收款码失败: {e}"),
                )
            })?
            .to_vec();
        if bytes.is_empty() || bytes.len() > MAX_QR_IMAGE_BYTES {
            return Err(ApiError::service_unavailable(
                "qrcode_too_large",
                "收款码图片大小异常",
            ));
        }

        {
            let mut guard = self.qr_cache.write().await;
            guard.insert(
                key.to_string(),
                CachedQrImage {
                    bytes: bytes.clone(),
                    content_type: content_type.clone(),
                    fetched_at: Instant::now(),
                },
            );
        }

        Ok((bytes, content_type))
    }

    /// Verifies an incoming `DOLOPAY_REST_V1` webhook signature, timestamp consistency, and appId.
    pub fn verify_webhook(
        &self,
        header_app_id: Option<&str>,
        header_timestamp: Option<&str>,
        header_signature: Option<&str>,
        payload: &DoloPayWebhookPayload,
    ) -> Result<(), ApiError> {
        let (_, expected_app_id, app_secret) = self.require_creds()?;

        if let Some(h_app) = header_app_id {
            if h_app != expected_app_id {
                return Err(ApiError::unauthorized(
                    "invalid_webhook_app_id",
                    "DoloPay AppID 不匹配",
                ));
            }
        }
        if let Some(h_ts) = header_timestamp {
            let parsed_ts = h_ts.trim().parse::<i64>().map_err(|_| {
                ApiError::unauthorized("invalid_webhook_timestamp", "回调时间戳请求头格式无效")
            })?;
            if parsed_ts != payload.timestamp {
                return Err(ApiError::unauthorized(
                    "mismatched_webhook_timestamp",
                    "回调时间戳请求头与载荷不一致",
                ));
            }
        }
        if payload.app_id != expected_app_id {
            return Err(ApiError::unauthorized(
                "invalid_webhook_app_id",
                "回调载荷 AppID 不匹配",
            ));
        }

        let provided_sig = header_signature
            .or(payload.sign.as_deref())
            .ok_or_else(|| ApiError::unauthorized("missing_webhook_signature", "缺少回调签名"))?;

        let mut params = BTreeMap::new();
        params.insert("appId", payload.app_id.clone());
        params.insert("orderId", payload.order_id.clone());
        params.insert("outTradeNo", payload.out_trade_no.clone());
        params.insert("channel", payload.channel.clone());
        params.insert(
            "nominalAmountCents",
            payload.nominal_amount_cents.to_string(),
        );
        params.insert("actualAmountCents", payload.actual_amount_cents.to_string());
        params.insert("actualAmountYuan", payload.actual_amount_yuan.clone());
        params.insert("remarkCode", payload.remark_code.clone());
        if let Some(attach) = payload.attach.as_deref().filter(|s| !s.trim().is_empty()) {
            params.insert("attach", attach.to_string());
        }
        params.insert("status", payload.status.clone());
        params.insert("timestamp", payload.timestamp.to_string());

        let expected_sig = compute_canonical_hmac_sha256(&params, app_secret);
        if !constant_time_eq(provided_sig.as_bytes(), expected_sig.as_bytes()) {
            return Err(ApiError::unauthorized(
                "invalid_webhook_signature",
                "DoloPay 回调签名校验失败",
            ));
        }

        // 防重放：校验签名覆盖的 timestamp 须在当前时间 ±5 分钟内（兼容毫秒/秒级时间戳）。
        let now_ms = chrono::Utc::now().timestamp_millis();
        let ts_ms = if payload.timestamp < 10_000_000_000 {
            payload.timestamp.saturating_mul(1000)
        } else {
            payload.timestamp
        };
        if (now_ms - ts_ms).abs() > 300_000 {
            return Err(ApiError::unauthorized(
                "expired_webhook_timestamp",
                "DoloPay 回调时间戳已过期或偏差过大",
            ));
        }

        Ok(())
    }
}

/// Computes `HMAC-SHA256(key = app_secret, msg = "k1=v1&k2=v2&key=<app_secret>")` as lowercase hex.
pub fn compute_canonical_hmac_sha256(params: &BTreeMap<&str, String>, app_secret: &str) -> String {
    let mut pairs = Vec::with_capacity(params.len());
    for (k, v) in params {
        if *k == "sign" || *k == "sign_type" {
            continue;
        }
        let trimmed = v.trim();
        if trimmed.is_empty() {
            continue;
        }
        pairs.push(format!("{k}={trimmed}"));
    }
    let canonical = format!("{}&key={app_secret}", pairs.join("&"));
    hmac_sha256_hex(app_secret.as_bytes(), canonical.as_bytes())
}

/// Pure RFC 2104 HMAC-SHA256 using `sha2::Sha256`.
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut o_key_pad = [0x5cu8; BLOCK_SIZE];
    let mut i_key_pad = [0x36u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        o_key_pad[i] ^= key_block[i];
        i_key_pad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(i_key_pad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_key_pad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4231_hmac_sha256_test_vector() {
        // RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
        let mac = hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn canonical_sign_sorts_keys_skips_empty_and_verifies_webhook() {
        let client = DoloPayClient::new(
            Some("https://pay.xiangqix.com".to_string()),
            Some("xiangqix_prod".to_string()),
            Some("test_secret_123456".to_string()),
            Some("https://api.xiangqix.com/v1/webhooks/dolopay".to_string()),
            None,
        );

        let mut params = BTreeMap::new();
        params.insert("appId", "xiangqix_prod".to_string());
        params.insert("orderId", "DP1234567890".to_string());
        params.insert("outTradeNo", "XQX20261201001".to_string());
        params.insert("channel", "alipay".to_string());
        params.insert("nominalAmountCents", "4400".to_string());
        params.insert("actualAmountCents", "4400".to_string());
        params.insert("actualAmountYuan", "44.00".to_string());
        params.insert("remarkCode", "839201".to_string());
        params.insert("status", "PAID".to_string());
        let now_ms = chrono::Utc::now().timestamp_millis();
        params.insert("timestamp", now_ms.to_string());
        // Empty attach should be skipped just like DoloPay's computeCanonicalOpenApiSign.
        params.insert("attach", "".to_string());

        let sig = compute_canonical_hmac_sha256(&params, "test_secret_123456");

        let payload = DoloPayWebhookPayload {
            app_id: "xiangqix_prod".to_string(),
            order_id: "DP1234567890".to_string(),
            out_trade_no: "XQX20261201001".to_string(),
            channel: "alipay".to_string(),
            nominal_amount_cents: 4400,
            actual_amount_cents: 4400,
            actual_amount_yuan: "44.00".to_string(),
            remark_code: "839201".to_string(),
            attach: None,
            status: "PAID".to_string(),
            timestamp: now_ms,
            sign: Some(sig.clone()),
        };

        let now_str = now_ms.to_string();
        assert!(client
            .verify_webhook(Some("xiangqix_prod"), Some(&now_str), Some(&sig), &payload)
            .is_ok());
        assert!(client
            .verify_webhook(
                Some("xiangqix_prod"),
                Some("9999999999999"),
                Some(&sig),
                &payload
            )
            .is_err());
        assert!(client
            .verify_webhook(
                Some("xiangqix_prod"),
                Some(&now_str),
                Some("0000deadbeef"),
                &payload
            )
            .is_err());

        // Expired timestamp (>5 min) must be rejected even with a valid signature.
        let stale_ms = now_ms - 600_000;
        params.insert("timestamp", stale_ms.to_string());
        let stale_sig = compute_canonical_hmac_sha256(&params, "test_secret_123456");
        let stale_payload = DoloPayWebhookPayload {
            timestamp: stale_ms,
            sign: Some(stale_sig.clone()),
            ..payload.clone()
        };
        assert!(client
            .verify_webhook(
                Some("xiangqix_prod"),
                None,
                Some(&stale_sig),
                &stale_payload
            )
            .is_err());
        assert!(client
            .verify_webhook(Some("wrong_app"), Some(&now_str), Some(&sig), &payload)
            .is_err());
    }

    #[test]
    fn provider_order_id_validator_blocks_path_traversal() {
        assert!(is_valid_provider_order_id("DP12345678ABCD"));
        assert!(is_valid_provider_order_id("order_2026-01"));
        assert!(!is_valid_provider_order_id("../admin/state"));
        assert!(!is_valid_provider_order_id("DP123/mark-paid"));
        assert!(!is_valid_provider_order_id("abc"));
    }
}
