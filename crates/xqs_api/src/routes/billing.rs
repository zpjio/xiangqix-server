//! Self-service QR billing routes (`/v1/billing/*`) and DoloPay webhook (`/v1/webhooks/dolopay`).

use std::net::SocketAddr;
use std::str::FromStr;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, Extensions, HeaderMap, StatusCode};
use axum::response::Response;
use axum::Json;
use serde_json::json;
use uuid::Uuid;
use xq_sync_proto::{
    BillingChannel, BillingOrderDto, BillingOrdersListResponse, BillingSkusResponse,
    CouponPreviewRequest, CouponPreviewResponse, CreateOrderRequest, MarkPaidResponse,
    ProblemDetails,
};

use crate::error::ApiError;
use crate::extractors::AuthUser;
use crate::providers::dolopay::DoloPayWebhookPayload;
use crate::services::billing as billing_svc;
use crate::state::AppState;

#[utoipa::path(
    get,
    path = "/v1/billing/skus",
    tag = "Billing",
    responses(
        (status = 200, description = "Active membership SKUs and supported payment channels", body = BillingSkusResponse)
    )
)]
pub async fn list_skus(
    State(state): State<AppState>,
) -> Result<Json<BillingSkusResponse>, ApiError> {
    let skus = billing_svc::list_active_skus(&state.db).await?;
    let plans = billing_svc::list_public_catalog_plans(&state.db).await?;
    Ok(Json(BillingSkusResponse {
        skus,
        channels: vec![BillingChannel::Alipay, BillingChannel::Wechat],
        plans,
    }))
}

#[utoipa::path(
    post,
    path = "/v1/billing/coupons/preview",
    tag = "Billing",
    request_body = CouponPreviewRequest,
    responses(
        (status = 200, description = "Coupon discount preview", body = CouponPreviewResponse),
        (status = 400, description = "Invalid coupon or SKU", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn preview_coupon(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<CouponPreviewRequest>,
) -> Result<Json<CouponPreviewResponse>, ApiError> {
    let res = billing_svc::preview_coupon(&state.db, auth.user_id, &req.sku_code, &req.coupon_code)
        .await?;
    Ok(Json(res))
}

#[utoipa::path(
    post,
    path = "/v1/billing/orders",
    tag = "Billing",
    request_body = CreateOrderRequest,
    responses(
        (status = 200, description = "Billing order created", body = BillingOrderDto),
        (status = 400, description = "Invalid SKU or channel", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Billing disabled", body = ProblemDetails)
    )
)]
pub async fn create_order(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<CreateOrderRequest>,
) -> Result<Json<BillingOrderDto>, ApiError> {
    let order = billing_svc::create_order(&state, auth.user_id, req).await?;
    Ok(Json(order))
}

#[utoipa::path(
    get,
    path = "/v1/billing/orders",
    tag = "Billing",
    responses(
        (status = 200, description = "Recent billing orders for the authenticated user", body = BillingOrdersListResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn list_my_orders(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<BillingOrdersListResponse>, ApiError> {
    let orders = billing_svc::list_user_orders(&state.db, auth.user_id).await?;
    Ok(Json(BillingOrdersListResponse { orders }))
}

#[utoipa::path(
    get,
    path = "/v1/billing/orders/{order_id}",
    tag = "Billing",
    params(
        ("order_id" = Uuid, Path, description = "Billing order UUID")
    ),
    responses(
        (status = 200, description = "Current order state for polling", body = BillingOrderDto),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Order not found", body = ProblemDetails)
    )
)]
pub async fn get_order(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(order_id): Path<Uuid>,
) -> Result<Json<BillingOrderDto>, ApiError> {
    let order = billing_svc::get_user_order(&state.db, auth.user_id, order_id).await?;
    Ok(Json(order))
}

#[utoipa::path(
    post,
    path = "/v1/billing/orders/{order_id}/mark-paid",
    tag = "Billing",
    params(
        ("order_id" = Uuid, Path, description = "Billing order UUID")
    ),
    responses(
        (status = 200, description = "Admin notification dispatched", body = MarkPaidResponse),
        (status = 400, description = "Order closed or expired", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 429, description = "Cooldown active", body = ProblemDetails)
    )
)]
pub async fn mark_paid(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(order_id): Path<Uuid>,
) -> Result<Json<MarkPaidResponse>, ApiError> {
    let res = billing_svc::mark_order_paid(&state, auth.user_id, order_id).await?;
    Ok(Json(res))
}

/// Proxies the personal Alipay/WeChat QR code image from DoloPay so desktop/H5 can render inline.
fn sanitize_qr_content_type(raw: &str) -> Option<&'static str> {
    let mime = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match mime.as_str() {
        "image/png" => Some("image/png"),
        "image/jpeg" | "image/jpg" => Some("image/jpeg"),
        "image/webp" => Some("image/webp"),
        "image/gif" => Some("image/gif"),
        _ => None,
    }
}

pub async fn proxy_qrcode(
    State(state): State<AppState>,
    Path(channel_str): Path<String>,
) -> Result<Response, ApiError> {
    let channel = BillingChannel::from_str(&channel_str)
        .map_err(|_| ApiError::bad_request("invalid_channel", "不支持的支付渠道"))?;
    let (bytes, raw_content_type) = state.dolopay.fetch_qrcode_image(channel).await?;
    let safe_content_type = sanitize_qr_content_type(&raw_content_type).ok_or_else(|| {
        ApiError::internal(format!(
            "upstream qr returned unsupported content-type: {raw_content_type}"
        ))
    })?;
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, safe_content_type)
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; sandbox",
        )
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CACHE_CONTROL, "public, max-age=300")
        .body(Body::from(bytes))
        .map_err(|e| ApiError::internal(format!("build qr response failed: {e}")))
}

/// DoloPay `DOLOPAY_REST_V1` settlement webhook (`POST /v1/webhooks/dolopay`).
pub async fn dolopay_webhook(
    State(state): State<AppState>,
    extensions: Extensions,
    headers: HeaderMap,
    Json(raw_json): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let peer = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0);
    let effective_trust_proxy = state.config.trust_proxy || peer.is_none();
    let client_ip = crate::routes::auth::extract_client_ip(&headers, effective_trust_proxy, peer);
    let wh_rate_key = format!("billing:webhook:{client_ip}");
    let wh_count = state
        .ephemeral
        .incr_with_ttl(&wh_rate_key, 60)
        .await
        .map_err(|e| ApiError::internal(format!("webhook rate limit error: {e}")))?;
    if wh_count > 120 {
        return Err(ApiError::too_many_requests(
            "webhook_rate_limited",
            "回调请求过于频繁，请稍后重试",
        ));
    }

    let payload: DoloPayWebhookPayload = serde_json::from_value(raw_json.clone()).map_err(|e| {
        ApiError::bad_request("invalid_webhook_payload", format!("回调参数解析失败: {e}"))
    })?;

    let header_app_id = headers
        .get("X-DoloPay-App-Id")
        .and_then(|v| v.to_str().ok());
    let header_ts = headers
        .get("X-DoloPay-Timestamp")
        .and_then(|v| v.to_str().ok());
    let header_sig = headers
        .get("X-DoloPay-Signature")
        .and_then(|v| v.to_str().ok());

    state
        .dolopay
        .verify_webhook(header_app_id, header_ts, header_sig, &payload)?;

    // 幂等键必须完全派生自签名覆盖的回调字段，避免未签名 HTTP Header 被伪造导致幂等表膨胀。
    let idempotency_key = format!(
        "dolopay:{}:{}:{}",
        payload.order_id, payload.status, payload.timestamp
    );

    billing_svc::settle_dolopay_webhook(&state, idempotency_key, &payload, raw_json).await?;

    Ok(Json(json!({ "ok": true })))
}
