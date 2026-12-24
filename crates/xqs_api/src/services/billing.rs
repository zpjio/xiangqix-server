//! Transactional billing order lifecycle, DoloPay webhook settlement, and entitlement granting.

use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use sqlx::{PgPool, Postgres, Row};
use uuid::Uuid;
use xq_sync_proto::{
    BillingChannel, BillingOrderDto, BillingOrderStatus, CatalogPlanDto, CouponPreviewResponse,
    CreateOrderRequest, MarkPaidResponse, PlanFeaturesDto, SkuDto,
};
use xqs_domain::PlanFeatures;

use crate::error::ApiError;
use crate::providers::dolopay::{DoloPayCreateOrderParams, DoloPayWebhookPayload};
use crate::state::AppState;

pub fn cents_to_yuan(cents: i32) -> String {
    let abs = i64::from(cents).unsigned_abs();
    let sign = if cents < 0 { "-" } else { "" };
    format!("{sign}{}.{:02}", abs / 100, abs % 100)
}

fn validate_return_url(raw: &str, allow_dev_auth: bool) -> Result<String, ApiError> {
    let parsed = url::Url::parse(raw)
        .map_err(|_| ApiError::bad_request("invalid_return_url", "returnUrl 格式无效"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ApiError::bad_request(
            "invalid_return_url",
            "returnUrl 禁止包含内嵌认证凭据",
        ));
    }
    let scheme = parsed.scheme();
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let allowed = match scheme {
        "https" => host == "xiangqix.com" || host.ends_with(".xiangqix.com"),
        "http" if allow_dev_auth => host == "localhost" || host == "127.0.0.1",
        "capacitor" if allow_dev_auth => host == "localhost",
        _ => false,
    };
    if !allowed {
        return Err(ApiError::bad_request(
            "invalid_return_url",
            "returnUrl 仅允许跳转至 xiangqix.com 域名",
        ));
    }
    Ok(parsed.to_string())
}

fn qr_proxy_url(channel: BillingChannel) -> String {
    format!("/v1/billing/qrcode/{}", channel.as_str())
}

pub async fn list_active_skus(pool: &PgPool) -> Result<Vec<SkuDto>, ApiError> {
    let rows = sqlx::query(
        r#"
        SELECT
          s.code,
          s.name,
          s.description,
          s.plan_code,
          s.duration_days,
          s.price_cents,
          s.original_price_cents,
          s.badge,
          s.recommended,
          COALESCE((p.features->>'link_auto_play')::boolean, false) AS includes_link_auto_play
        FROM billing_skus s
        JOIN plans p ON p.code = s.plan_code
        WHERE s.active = true
          AND p.active = true
          AND (s.starts_at IS NULL OR s.starts_at <= now())
          AND (s.ends_at IS NULL OR s.ends_at > now())
          AND (s.stock_limit IS NULL OR s.stock_sold < s.stock_limit)
        ORDER BY s.sort_order ASC, s.price_cents ASC
        "#,
    )
    .fetch_all(pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(SkuDto {
            code: row.get("code"),
            name: row.get("name"),
            description: row.get("description"),
            plan_code: row.get("plan_code"),
            duration_days: row.get("duration_days"),
            price_cents: row.get("price_cents"),
            original_price_cents: row.get("original_price_cents"),
            badge: row.get("badge"),
            recommended: row.get("recommended"),
            includes_link_auto_play: row.get("includes_link_auto_play"),
        });
    }
    Ok(out)
}

pub async fn create_order(
    state: &AppState,
    user_id: Uuid,
    req: CreateOrderRequest,
) -> Result<BillingOrderDto, ApiError> {
    if !state.config.features.billing_enabled {
        return Err(ApiError::forbidden(
            "billing_disabled",
            "自助续费入口当前未开放",
        ));
    }

    // Prevent lifetime Pro+ users from accidentally double-paying.
    let has_lifetime: Option<i32> = sqlx::query_scalar(
        r#"
        SELECT 1
        FROM entitlements
        WHERE user_id = $1 AND plan_code = 'member_yearly' AND ends_at IS NULL
        LIMIT 1
        "#,
    )
    .bind(user_id)
    .fetch_optional(&state.db)
    .await?;
    if has_lifetime.is_some() {
        return Err(ApiError::conflict(
            "already_lifetime_member",
            "您已是早鸟终身版会员，永久享有全部权益，无需重复购买",
        ));
    }

    // Per-user rate limit: max 3 orders per minute.
    let rate_key = format!("billing:create:{user_id}");
    let count = state
        .ephemeral
        .incr_with_ttl(&rate_key, 60)
        .await
        .map_err(|e| ApiError::internal(format!("rate limit error: {e}")))?;
    if count > 3 {
        return Err(ApiError::too_many_requests(
            "order_rate_limited",
            "下单过于频繁，请 1 分钟后再试",
        ));
    }

    let sku_row = sqlx::query(
        r#"
        SELECT code, name, plan_code, duration_days, price_cents
        FROM billing_skus
        WHERE code = $1
          AND active = true
          AND (starts_at IS NULL OR starts_at <= now())
          AND (ends_at IS NULL OR ends_at > now())
          AND (stock_limit IS NULL OR stock_sold < stock_limit)
        "#,
    )
    .bind(req.sku_code.trim())
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::bad_request("invalid_sku", "所选会员套餐不存在或已下架"))?;

    let sku_code: String = sku_row.get("code");
    let sku_name: String = sku_row.get("name");
    let plan_code: String = sku_row.get("plan_code");
    let duration_days: Option<i32> = sku_row.get("duration_days");
    let base_price_cents: i32 = sku_row.get("price_cents");

    let coupon_code_norm = req
        .coupon_code
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());

    let (applied_coupon_id, discount_cents, amount_cents) = match coupon_code_norm.as_deref() {
        Some(code) => {
            let eval =
                evaluate_coupon(&state.db, user_id, &sku_code, base_price_cents, code).await?;
            (Some(eval.coupon_id), eval.discount_cents, eval.final_cents)
        }
        None => (None, 0, base_price_cents),
    };

    // Reuse an existing unexpired pending order for the same SKU + channel to prevent flooding DoloPay.
    let existing_same = sqlx::query(
        r#"
        SELECT id, out_trade_no, sku_code, sku_name, plan_code, duration_days,
               amount_cents, channel, status, remark_code, cashier_url,
               expires_at, paid_at, created_at
        FROM billing_orders
        WHERE user_id = $1
          AND sku_code = $2
          AND channel = $3
          AND COALESCE(coupon_code, '') = COALESCE($4, '')
          AND status = 'pending'
          AND expires_at > now()
        ORDER BY created_at DESC
        LIMIT 1
        "#,
    )
    .bind(user_id)
    .bind(&sku_code)
    .bind(req.channel.as_str())
    .bind(coupon_code_norm.as_deref())
    .fetch_optional(&state.db)
    .await?;
    if let Some(row) = existing_same {
        return Ok(row_to_order_dto(&row));
    }

    let active_pending_count: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)
        FROM billing_orders
        WHERE user_id = $1
          AND status = 'pending'
          AND expires_at > now()
        "#,
    )
    .bind(user_id)
    .fetch_one(&state.db)
    .await?;
    if active_pending_count >= 2 {
        return Err(ApiError::too_many_requests(
            "too_many_pending_orders",
            "您有未支付的待处理订单，请先完成支付或等待原订单过期后再新建",
        ));
    }

    let nickname: String = sqlx::query_scalar("SELECT nickname FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(&state.db)
        .await?
        .unwrap_or_else(|| "象棋X棋友".to_string());

    let order_id = Uuid::new_v4();
    let now = Utc::now();
    let short_id = order_id.simple().to_string();
    let out_trade_no = format!("XQX{}{}", now.format("%Y%m%d%H%M%S"), &short_id[..8]);
    let amount_yuan = cents_to_yuan(amount_cents);
    let attach = format!("uid={user_id}&sku={sku_code}");
    let product_title = format!("象棋X · {sku_name}");

    let validated_return_url = match req
        .return_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(validate_return_url(raw, state.config.allow_dev_auth)?),
        None => None,
    };

    let created = state
        .dolopay
        .create_order(DoloPayCreateOrderParams {
            out_trade_no: &out_trade_no,
            channel: req.channel,
            amount_yuan: &amount_yuan,
            product_title: &product_title,
            attach: Some(&attach),
            return_url_override: validated_return_url.as_deref(),
            payer_nick_name: Some(&nickname),
        })
        .await?;

    let expires_at = DateTime::<Utc>::from_timestamp_millis(created.expires_at)
        .unwrap_or_else(|| now + Duration::minutes(15));

    // Resolve KOL/streamer affiliate attribution: coupon match takes precedence over download acquisition channel.
    let mut affiliate_code: Option<String> = None;
    if let Some(code) = coupon_code_norm.as_deref() {
        affiliate_code = sqlx::query_scalar(
            "SELECT code FROM affiliate_partners WHERE enabled = TRUE AND coupon_code = $1 LIMIT 1",
        )
        .bind(code)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    }
    if affiliate_code.is_none() {
        affiliate_code = sqlx::query_scalar(
            r#"
            SELECT ap.code
            FROM users u
            JOIN affiliate_partners ap ON ap.download_channel_code = u.acquisition_channel
            WHERE u.id = $1 AND ap.enabled = TRUE
            LIMIT 1
            "#,
        )
        .bind(user_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    }

    sqlx::query(
        r#"
        INSERT INTO billing_orders (
          id, out_trade_no, user_id, sku_code, sku_name, plan_code, duration_days,
          amount_cents, coupon_code, discount_cents, affiliate_code, channel, provider, provider_order_id,
          remark_code, cashier_url, status, expires_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $14, $15, $16, $9, 'dolopay', $10, $11, $12, 'pending', $13)
        "#,
    )
    .bind(order_id)
    .bind(&out_trade_no)
    .bind(user_id)
    .bind(&sku_code)
    .bind(&sku_name)
    .bind(&plan_code)
    .bind(duration_days)
    .bind(amount_cents)
    .bind(req.channel.as_str())
    .bind(&created.order_id)
    .bind(&created.remark_code)
    .bind(&created.cashier_url)
    .bind(expires_at)
    .bind(coupon_code_norm.as_deref())
    .bind(discount_cents)
    .bind(affiliate_code.as_deref())
    .execute(&state.db)
    .await?;

    if let Some(cid) = applied_coupon_id {
        let _ = sqlx::query(
            r#"
            INSERT INTO billing_coupon_redemptions (coupon_id, user_id, order_id, discount_cents)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (order_id) DO NOTHING
            "#,
        )
        .bind(cid)
        .bind(user_id)
        .bind(order_id)
        .bind(discount_cents)
        .execute(&state.db)
        .await;
    }

    Ok(BillingOrderDto {
        order_id,
        out_trade_no,
        sku_code,
        sku_name,
        plan_code,
        duration_days,
        amount_cents,
        amount_yuan,
        channel: req.channel,
        status: BillingOrderStatus::Pending,
        remark_code: Some(created.remark_code),
        qr_image_url: Some(qr_proxy_url(req.channel)),
        cashier_url: Some(created.cashier_url),
        expires_at: expires_at.timestamp_millis(),
        paid_at: None,
        created_at: now.timestamp_millis(),
    })
}

pub async fn mark_order_paid(
    state: &AppState,
    user_id: Uuid,
    order_id: Uuid,
) -> Result<MarkPaidResponse, ApiError> {
    let row = sqlx::query(
        r#"
        SELECT status, provider_order_id, expires_at
        FROM billing_orders
        WHERE id = $1 AND user_id = $2
        "#,
    )
    .bind(order_id)
    .bind(user_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("order_not_found", "订单不存在"))?;

    let status_str: String = row.get("status");
    let provider_order_id: Option<String> = row.get("provider_order_id");
    let expires_at: DateTime<Utc> = row.get("expires_at");

    if status_str == "paid" {
        return Ok(MarkPaidResponse {
            order_id,
            status: BillingOrderStatus::Paid,
            message: "该订单已完成核销，会员权益已生效".to_string(),
        });
    }
    if status_str == "expired" || status_str == "rejected" || status_str == "refunded" {
        return Err(ApiError::bad_request(
            "order_closed",
            "该订单已关闭，请重新创建订单",
        ));
    }
    if status_str == "pending" && expires_at <= Utc::now() {
        let _ = sqlx::query("UPDATE billing_orders SET status = 'expired', updated_at = now() WHERE id = $1 AND status = 'pending'")
            .bind(order_id)
            .execute(&state.db)
            .await;
        return Err(ApiError::bad_request(
            "order_expired",
            "订单已超时过期，请重新发起支付",
        ));
    }

    // Per-order 60s cooldown so repeated clicks don't spam admin notifications.
    let cooldown_key = format!("billing:markpaid:{order_id}");
    let clicks = state
        .ephemeral
        .incr_with_ttl(&cooldown_key, 60)
        .await
        .map_err(|e| ApiError::internal(format!("cooldown error: {e}")))?;
    if clicks > 1 {
        return Err(ApiError::too_many_requests(
            "mark_paid_cooldown",
            "已发送核销提醒，请耐心等待 1 分钟后再试",
        ));
    }

    let provider_id =
        provider_order_id.ok_or_else(|| ApiError::internal("order missing provider_order_id"))?;
    let res = state.dolopay.mark_paid(&provider_id).await?;

    // 注意：此处不直接将本地订单置为 `paid`（否则后续支付回调看到 status='paid' 会跳过权益发放），
    // 统一推进到 `awaiting_approval`（已 paid 的保持不变），由权威回调统一入账发权益。
    let next_status = BillingOrderStatus::AwaitingApproval;

    sqlx::query(
        r#"
        UPDATE billing_orders
        SET status = CASE WHEN status = 'paid' THEN 'paid' ELSE $2 END,
            expires_at = GREATEST(expires_at, now() + interval '10 minutes'),
            updated_at = now()
        WHERE id = $1
        "#,
    )
    .bind(order_id)
    .bind(next_status.as_str())
    .execute(&state.db)
    .await?;

    Ok(MarkPaidResponse {
        order_id,
        status: next_status,
        message: res.message,
    })
}

pub async fn get_user_order(
    pool: &PgPool,
    user_id: Uuid,
    order_id: Uuid,
) -> Result<BillingOrderDto, ApiError> {
    let row = sqlx::query(
        r#"
        SELECT id, out_trade_no, sku_code, sku_name, plan_code, duration_days,
               amount_cents, channel, status, remark_code, cashier_url,
               expires_at, paid_at, created_at
        FROM billing_orders
        WHERE id = $1 AND user_id = $2
        "#,
    )
    .bind(order_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| ApiError::not_found("order_not_found", "订单不存在"))?;

    Ok(row_to_order_dto(&row))
}

pub async fn list_user_orders(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<Vec<BillingOrderDto>, ApiError> {
    let rows = sqlx::query(
        r#"
        SELECT id, out_trade_no, sku_code, sku_name, plan_code, duration_days,
               amount_cents, channel, status, remark_code, cashier_url,
               expires_at, paid_at, created_at
        FROM billing_orders
        WHERE user_id = $1
        ORDER BY created_at DESC
        LIMIT 20
        "#,
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;

    Ok(rows.iter().map(row_to_order_dto).collect())
}

fn row_to_order_dto(row: &sqlx::postgres::PgRow) -> BillingOrderDto {
    let channel_str: String = row.get("channel");
    let channel = BillingChannel::from_str(&channel_str).unwrap_or(BillingChannel::Alipay);
    let mut status_str: String = row.get("status");
    let expires_at: DateTime<Utc> = row.get("expires_at");
    if status_str == "pending" && expires_at <= Utc::now() {
        status_str = "expired".to_string();
    }
    let status = BillingOrderStatus::from_str(&status_str).unwrap_or(BillingOrderStatus::Pending);
    let amount_cents: i32 = row.get("amount_cents");
    let paid_at: Option<DateTime<Utc>> = row.get("paid_at");
    let created_at: DateTime<Utc> = row.get("created_at");

    BillingOrderDto {
        order_id: row.get("id"),
        out_trade_no: row.get("out_trade_no"),
        sku_code: row.get("sku_code"),
        sku_name: row.get("sku_name"),
        plan_code: row.get("plan_code"),
        duration_days: row.get("duration_days"),
        amount_cents,
        amount_yuan: cents_to_yuan(amount_cents),
        channel,
        status,
        remark_code: row.get("remark_code"),
        qr_image_url: Some(qr_proxy_url(channel)),
        cashier_url: row.get("cashier_url"),
        expires_at: expires_at.timestamp_millis(),
        paid_at: paid_at.map(|dt| dt.timestamp_millis()),
        created_at: created_at.timestamp_millis(),
    }
}

/// Idempotent transactional webhook settlement from DoloPay (`DOLOPAY_REST_V1`).
pub async fn settle_dolopay_webhook(
    state: &AppState,
    idempotency_key: String,
    payload: &DoloPayWebhookPayload,
    raw_json: serde_json::Value,
) -> Result<(), ApiError> {
    let mut tx = state.db.begin().await?;

    // 1. Idempotency check.
    let existing: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM billing_webhook_events WHERE idempotency_key = $1")
            .bind(&idempotency_key)
            .fetch_optional(&mut *tx)
            .await?;
    if existing.is_some() {
        return Ok(());
    }

    // 2. Lock matching order row.
    let order_row = sqlx::query(
        r#"
        SELECT id, user_id, sku_code, plan_code, duration_days, amount_cents,
               channel, provider_order_id, entitlement_id, status, affiliate_code
        FROM billing_orders
        WHERE out_trade_no = $1
        FOR UPDATE
        "#,
    )
    .bind(&payload.out_trade_no)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("order_not_found", "未找到对应的商户订单"))?;

    let order_id: Uuid = order_row.get("id");
    let user_id: Uuid = order_row.get("user_id");
    let sku_code: String = order_row.get("sku_code");
    let plan_code: String = order_row.get("plan_code");
    let duration_days: Option<i32> = order_row.get("duration_days");
    let expected_amount_cents: i32 = order_row.get("amount_cents");
    let stored_channel: String = order_row.get("channel");
    let stored_provider_order_id: Option<String> = order_row.get("provider_order_id");
    let existing_entitlement_id: Option<Uuid> = order_row.get("entitlement_id");
    let current_status: String = order_row.get("status");
    let affiliate_code: Option<String> = order_row.get("affiliate_code");

    // 3. Cross-check provider_order_id, channel, nominal & actual amount, and attach binding.
    if let Some(expected_pid) = stored_provider_order_id.as_deref() {
        if expected_pid != payload.order_id {
            return Err(ApiError::bad_request(
                "provider_order_id_mismatch",
                "回调网关订单号与本地记录不一致",
            ));
        }
    }
    if !payload.channel.eq_ignore_ascii_case(&stored_channel) {
        return Err(ApiError::bad_request(
            "channel_mismatch",
            "回调支付渠道与订单记录不一致",
        ));
    }
    if payload.nominal_amount_cents != i64::from(expected_amount_cents) {
        return Err(ApiError::bad_request(
            "amount_mismatch",
            format!(
                "回调金额不匹配: expected {} cents, got {}",
                expected_amount_cents, payload.nominal_amount_cents
            ),
        ));
    }
    if payload.actual_amount_cents <= 0
        || (payload.actual_amount_cents - i64::from(expected_amount_cents)).abs() > 100
    {
        return Err(ApiError::bad_request(
            "actual_amount_out_of_range",
            format!(
                "实付金额异常: expected ~{} cents, got {}",
                expected_amount_cents, payload.actual_amount_cents
            ),
        ));
    }
    if let Some(attach) = payload
        .attach
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let expected_attach = format!("uid={user_id}&sku={sku_code}");
        if attach != expected_attach {
            return Err(ApiError::bad_request(
                "attach_mismatch",
                "回调业务绑定参数 attach 与订单不一致",
            ));
        }
    }

    let now = Utc::now();
    let mut granted_entitlement = false;
    let mut refunded_order = false;

    // 4. Only grant entitlement on PAID status when order is neither paid nor refunded and has no prior grant.
    if payload.status.eq_ignore_ascii_case("PAID")
        && current_status != "paid"
        && current_status != "refunded"
        && existing_entitlement_id.is_none()
    {
        let user_status: Option<String> =
            sqlx::query_scalar("SELECT status FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await?;

        if user_status.as_deref() == Some("active") {
            let ends_at: Option<DateTime<Utc>> = match duration_days {
                None => None, // Lifetime entitlement!
                Some(days) => {
                    // Stack onto existing active grant of the same plan_code so renewal never loses days.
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
                    // Cross-tier upgrade carryover: when upgrading from `member` to `member_yearly`,
                    // convert remaining active paid `member` days (50% fair upgrade ratio, min 1 day)
                    // onto the new `member_yearly` period and cap superseded `member` grants.
                    let mut upgrade_bonus_days: i64 = 0;
                    if plan_code == "member_yearly" {
                        let prev_member_max_end: Option<DateTime<Utc>> = sqlx::query_scalar(
                            r#"
                            SELECT MAX(ends_at)
                            FROM entitlements
                            WHERE user_id = $1 AND plan_code = 'member' AND source != 'trial' AND ends_at > $2
                            "#,
                        )
                        .bind(user_id)
                        .bind(now)
                        .fetch_one(&mut *tx)
                        .await?;
                        if let Some(prev_end) = prev_member_max_end {
                            let rem_hours = (prev_end - now).num_hours();
                            if rem_hours > 0 {
                                let rem_days = (rem_hours + 23) / 24;
                                upgrade_bonus_days = ((rem_days + 1) / 2).max(1);
                                sqlx::query(
                                    r#"
                                    UPDATE entitlements
                                    SET ends_at = $2
                                    WHERE user_id = $1 AND plan_code = 'member' AND ends_at > $2
                                    "#,
                                )
                                .bind(user_id)
                                .bind(now)
                                .execute(&mut *tx)
                                .await?;
                            }
                        }
                    }
                    let base_start = current_max_end.unwrap_or(now);
                    Some(base_start + Duration::days(i64::from(days.max(1)) + upgrade_bonus_days))
                }
            };

            let entitlement_id: Uuid = sqlx::query_scalar(
                r#"
                INSERT INTO entitlements (user_id, plan_code, source, source_ref, starts_at, ends_at)
                VALUES ($1, $2, 'purchase', $3, $4, $5)
                RETURNING id
                "#,
            )
            .bind(user_id)
            .bind(&plan_code)
            .bind(format!("dolopay:{}", payload.order_id))
            .bind(now)
            .bind(ends_at)
            .fetch_one(&mut *tx)
            .await?;

            sqlx::query(
                r#"
                UPDATE billing_orders
                SET status = 'paid',
                    provider_order_id = $2,
                    entitlement_id = $3,
                    paid_at = $4,
                    updated_at = $4
                WHERE id = $1
                "#,
            )
            .bind(order_id)
            .bind(&payload.order_id)
            .bind(entitlement_id)
            .bind(now)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                r#"
                INSERT INTO audit_log (user_id, actor, action, detail)
                VALUES ($1, 'dolopay_webhook', 'billing_order_paid', $2)
                "#,
            )
            .bind(user_id)
            .bind(json!({
                "orderId": order_id,
                "outTradeNo": payload.out_trade_no,
                "providerOrderId": payload.order_id,
                "skuCode": sku_code,
                "planCode": plan_code,
                "amountCents": expected_amount_cents,
                "entitlementId": entitlement_id,
                "endsAt": ends_at.map(|dt| dt.timestamp_millis()),
            }))
            .execute(&mut *tx)
            .await?;

            // Increment real SKU stock_sold & coupon used_count upon confirmed payment.
            let _ = sqlx::query(
                "UPDATE billing_skus SET stock_sold = stock_sold + 1, updated_at = now() WHERE code = $1",
            )
            .bind(&sku_code)
            .execute(&mut *tx)
            .await;

            let _ = sqlx::query(
                r#"
                UPDATE billing_coupons
                SET used_count = used_count + 1, updated_at = now()
                WHERE id IN (SELECT coupon_id FROM billing_coupon_redemptions WHERE order_id = $1)
                "#,
            )
            .bind(order_id)
            .execute(&mut *tx)
            .await;

            // Record CPS affiliate commission when order is attributed to an enabled partner.
            if let Some(ref partner_code) = affiliate_code {
                if let Ok(Some(bps)) = sqlx::query_scalar::<_, i32>(
                    "SELECT commission_bps FROM affiliate_partners WHERE code = $1 AND enabled = TRUE",
                )
                .bind(partner_code)
                .fetch_optional(&mut *tx)
                .await
                {
                    let commission_cents =
                        ((i64::from(expected_amount_cents) * i64::from(bps)) / 10_000) as i32;
                    let _ = sqlx::query(
                        r#"
                        INSERT INTO affiliate_commissions (
                            partner_code, order_id, user_id, order_amount_cents,
                            commission_bps, commission_cents, status
                        )
                        VALUES ($1, $2, $3, $4, $5, $6, 'pending')
                        ON CONFLICT (order_id) DO NOTHING
                        "#,
                    )
                    .bind(partner_code)
                    .bind(order_id)
                    .bind(user_id)
                    .bind(expected_amount_cents)
                    .bind(bps)
                    .bind(commission_cents)
                    .execute(&mut *tx)
                    .await;
                }
            }

            granted_entitlement = true;
        } else {
            sqlx::query(
                r#"
                UPDATE billing_orders
                SET status = 'paid',
                    provider_order_id = $2,
                    paid_at = $3,
                    updated_at = $3
                WHERE id = $1
                "#,
            )
            .bind(order_id)
            .bind(&payload.order_id)
            .bind(now)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                r#"
                INSERT INTO audit_log (user_id, actor, action, detail)
                VALUES ($1, 'dolopay_webhook', 'billing_order_paid_inactive_user', $2)
                "#,
            )
            .bind(user_id)
            .bind(json!({
                "orderId": order_id,
                "outTradeNo": payload.out_trade_no,
                "providerOrderId": payload.order_id,
                "skuCode": sku_code,
                "planCode": plan_code,
                "amountCents": expected_amount_cents,
                "userStatus": user_status,
            }))
            .execute(&mut *tx)
            .await?;
        }
    } else if payload.status.eq_ignore_ascii_case("REFUNDED") && current_status != "refunded" {
        sqlx::query("UPDATE billing_orders SET status = 'refunded', updated_at = $2 WHERE id = $1")
            .bind(order_id)
            .bind(now)
            .execute(&mut *tx)
            .await?;

        if let Some(ent_id) = existing_entitlement_id {
            sqlx::query(
                r#"
                UPDATE entitlements
                SET ends_at = LEAST(COALESCE(ends_at, $2), $2)
                WHERE id = $1
                "#,
            )
            .bind(ent_id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }

        // Reverse any unsettled CPS affiliate commission tied to the refunded order.
        let _ = sqlx::query(
            "UPDATE affiliate_commissions SET status = 'reversed' WHERE order_id = $1 AND status = 'pending'",
        )
        .bind(order_id)
        .execute(&mut *tx)
        .await;

        // Safely roll back SKU stock_sold & coupon used_count when a paid order is refunded.
        let _ = sqlx::query(
            "UPDATE billing_skus SET stock_sold = GREATEST(stock_sold - 1, 0), updated_at = now() WHERE code = $1",
        )
        .bind(&sku_code)
        .execute(&mut *tx)
        .await;

        let _ = sqlx::query(
            r#"
            UPDATE billing_coupons
            SET used_count = GREATEST(used_count - 1, 0), updated_at = now()
            WHERE id IN (SELECT coupon_id FROM billing_coupon_redemptions WHERE order_id = $1)
            "#,
        )
        .bind(order_id)
        .execute(&mut *tx)
        .await;

        sqlx::query(
            r#"
            INSERT INTO audit_log (user_id, actor, action, detail)
            VALUES ($1, 'dolopay_webhook', 'billing_order_refunded', $2)
            "#,
        )
        .bind(user_id)
        .bind(json!({
            "orderId": order_id,
            "outTradeNo": payload.out_trade_no,
            "providerOrderId": payload.order_id,
            "entitlementId": existing_entitlement_id,
        }))
        .execute(&mut *tx)
        .await?;

        refunded_order = true;
    } else if payload.status.eq_ignore_ascii_case("REJECTED") && current_status != "paid" {
        sqlx::query(
            "UPDATE billing_orders SET status = 'rejected', updated_at = now() WHERE id = $1",
        )
        .bind(order_id)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        r#"
        INSERT INTO billing_webhook_events (idempotency_key, provider, order_id, payload)
        VALUES ($1, 'dolopay', $2, $3)
        ON CONFLICT (idempotency_key) DO NOTHING
        "#,
    )
    .bind(&idempotency_key)
    .bind(order_id)
    .bind(raw_json)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    if refunded_order {
        let dedupe = format!("refunded:dolopay:{}", payload.order_id);
        crate::services::messages::notify_membership_refunded(
            &state.db,
            user_id,
            &payload.out_trade_no,
            Some(&dedupe),
        )
        .await;
        let _ = crate::services::messages::try_notify_weapp_account_change(
            &state.db,
            &state.wechat,
            state.ephemeral.as_ref(),
            &state.config.weapp_subscribe,
            user_id,
            "账号权益状态变更",
            "您的服务状态已同步更新，本地功能可继续使用",
            None,
        )
        .await;
    }

    if granted_entitlement {
        let end_ms_opt = sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
            "SELECT ends_at FROM entitlements WHERE user_id = $1 AND source_ref = $2 ORDER BY created_at DESC LIMIT 1",
        )
        .bind(user_id)
        .bind(format!("dolopay:{}", payload.order_id))
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
        let dedupe = format!("activated:dolopay:{}", payload.order_id);
        let effective_end = end_ms_opt.flatten();
        crate::services::messages::notify_membership_activated(
            &state.db,
            user_id,
            &plan_code,
            effective_end,
            "扫码支付",
            Some(&dedupe),
        )
        .await;
        let _ = crate::services::messages::try_notify_weapp_account_change(
            &state.db,
            &state.wechat,
            state.ephemeral.as_ref(),
            &state.config.weapp_subscribe,
            user_id,
            "账号权益已更新",
            "您的云同步与专业权益状态已生效",
            effective_end,
        )
        .await;
    }

    Ok(())
}

/// Admin order summary row for `/v1/admin/billing/orders`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminBillingOrderDto {
    pub order_id: Uuid,
    pub out_trade_no: String,
    pub user_id: Uuid,
    pub user_nickname: String,
    pub sku_code: String,
    pub sku_name: String,
    pub plan_code: String,
    pub amount_cents: i32,
    pub amount_yuan: String,
    pub coupon_code: Option<String>,
    pub discount_cents: i32,
    pub channel: String,
    pub provider: String,
    pub provider_order_id: Option<String>,
    pub remark_code: Option<String>,
    pub status: String,
    pub entitlement_id: Option<Uuid>,
    pub paid_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminBillingOrdersStatsDto {
    pub total_orders: i64,
    pub paid_orders: i64,
    pub paid_amount_cents: i64,
    pub awaiting_approval_orders: i64,
    pub pending_orders: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminBillingOrdersListResult {
    pub total: i64,
    pub stats: AdminBillingOrdersStatsDto,
    pub orders: Vec<AdminBillingOrderDto>,
}

pub async fn admin_list_orders(
    pool: &PgPool,
    status_filter: Option<&str>,
    channel_filter: Option<&str>,
    q_filter: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<AdminBillingOrdersListResult, ApiError> {
    let clamped = limit.clamp(1, 200);
    let safe_offset = offset.max(0);
    let status = status_filter
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all");
    let channel = channel_filter
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all");
    let q = q_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{s}%"));

    let stats_row = sqlx::query(
        r#"
        SELECT
            COUNT(*)::bigint AS total_orders,
            COUNT(*) FILTER (WHERE status = 'paid')::bigint AS paid_orders,
            COALESCE(SUM(amount_cents) FILTER (WHERE status = 'paid'), 0)::bigint AS paid_amount_cents,
            COUNT(*) FILTER (WHERE status = 'awaiting_approval')::bigint AS awaiting_approval_orders,
            COUNT(*) FILTER (WHERE status = 'pending')::bigint AS pending_orders
        FROM billing_orders
        "#,
    )
    .fetch_one(pool)
    .await?;

    let stats = AdminBillingOrdersStatsDto {
        total_orders: stats_row.get("total_orders"),
        paid_orders: stats_row.get("paid_orders"),
        paid_amount_cents: stats_row.get("paid_amount_cents"),
        awaiting_approval_orders: stats_row.get("awaiting_approval_orders"),
        pending_orders: stats_row.get("pending_orders"),
    };

    let total: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)::bigint
        FROM billing_orders o
        JOIN users u ON u.id = o.user_id
        WHERE ($1::text IS NULL OR o.status = $1)
          AND ($2::text IS NULL OR o.channel = $2)
          AND ($3::text IS NULL
               OR o.out_trade_no ILIKE $3
               OR COALESCE(o.provider_order_id, '') ILIKE $3
               OR COALESCE(o.remark_code, '') ILIKE $3
               OR COALESCE(o.coupon_code, '') ILIKE $3
               OR u.nickname ILIKE $3
               OR o.user_id::text ILIKE $3)
        "#,
    )
    .bind(status)
    .bind(channel)
    .bind(q.as_deref())
    .fetch_one(pool)
    .await?;

    let rows = sqlx::query(
        r#"
        SELECT o.id, o.out_trade_no, o.user_id, u.nickname AS user_nickname,
               o.sku_code, o.sku_name, o.plan_code, o.amount_cents,
               o.coupon_code, COALESCE(o.discount_cents, 0) AS discount_cents,
               o.channel, o.provider, o.provider_order_id, o.remark_code,
               o.status, o.entitlement_id, o.paid_at, o.created_at
        FROM billing_orders o
        JOIN users u ON u.id = o.user_id
        WHERE ($1::text IS NULL OR o.status = $1)
          AND ($2::text IS NULL OR o.channel = $2)
          AND ($3::text IS NULL
               OR o.out_trade_no ILIKE $3
               OR COALESCE(o.provider_order_id, '') ILIKE $3
               OR COALESCE(o.remark_code, '') ILIKE $3
               OR COALESCE(o.coupon_code, '') ILIKE $3
               OR u.nickname ILIKE $3
               OR o.user_id::text ILIKE $3)
        ORDER BY o.created_at DESC
        LIMIT $4 OFFSET $5
        "#,
    )
    .bind(status)
    .bind(channel)
    .bind(q.as_deref())
    .bind(clamped)
    .bind(safe_offset)
    .fetch_all(pool)
    .await?;

    let orders = rows
        .into_iter()
        .map(|row| {
            let amount_cents: i32 = row.get("amount_cents");
            let paid_at: Option<DateTime<Utc>> = row.get("paid_at");
            let created_at: DateTime<Utc> = row.get("created_at");
            AdminBillingOrderDto {
                order_id: row.get("id"),
                out_trade_no: row.get("out_trade_no"),
                user_id: row.get("user_id"),
                user_nickname: row.get("user_nickname"),
                sku_code: row.get("sku_code"),
                sku_name: row.get("sku_name"),
                plan_code: row.get("plan_code"),
                amount_cents,
                amount_yuan: cents_to_yuan(amount_cents),
                coupon_code: row.get("coupon_code"),
                discount_cents: row.get("discount_cents"),
                channel: row.get("channel"),
                provider: row.get("provider"),
                provider_order_id: row.get("provider_order_id"),
                remark_code: row.get("remark_code"),
                status: row.get("status"),
                entitlement_id: row.get("entitlement_id"),
                paid_at: paid_at.map(|dt| dt.timestamp_millis()),
                created_at: created_at.timestamp_millis(),
            }
        })
        .collect();

    Ok(AdminBillingOrdersListResult {
        total,
        stats,
        orders,
    })
}

// ---------------------------------------------------------------------------
// Admin SKU Pricing Management
// ---------------------------------------------------------------------------

const MAX_SKU_PRICE_CENTS: i32 = 10_000_000; // ¥100,000.00
const MAX_SKU_DURATION_DAYS: i32 = 36_500;

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Some(Option::<T>::deserialize(deserializer)?))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminBillingSkuDto {
    pub code: String,
    pub name: String,
    pub description: String,
    pub plan_code: String,
    pub duration_days: Option<i32>,
    pub price_cents: i32,
    pub original_price_cents: Option<i32>,
    pub badge: Option<String>,
    pub recommended: bool,
    pub sort_order: i32,
    pub active: bool,
    pub includes_link_auto_play: bool,
    pub updated_at: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateBillingSkuInput {
    pub code: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub plan_code: String,
    pub duration_days: Option<i32>,
    pub price_cents: i32,
    pub original_price_cents: Option<i32>,
    pub badge: Option<String>,
    #[serde(default)]
    pub recommended: bool,
    #[serde(default)]
    pub sort_order: i32,
    #[serde(default = "default_true")]
    pub active: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateBillingSkuInput {
    pub name: Option<String>,
    pub description: Option<String>,
    pub plan_code: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub duration_days: Option<Option<i32>>,
    pub price_cents: Option<i32>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub original_price_cents: Option<Option<i32>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub badge: Option<Option<String>>,
    pub recommended: Option<bool>,
    pub sort_order: Option<i32>,
    pub active: Option<bool>,
}

pub fn validate_sku_code(raw: &str) -> Result<String, ApiError> {
    let code = raw.trim().to_ascii_lowercase();
    if code.len() < 3 || code.len() > 40 {
        return Err(ApiError::bad_request(
            "invalid_sku_code",
            "套餐编码长度需在 3 ~ 40 个字符之间",
        ));
    }
    if !code
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(ApiError::bad_request(
            "invalid_sku_code",
            "套餐编码仅支持小写字母、数字与下划线",
        ));
    }
    Ok(code)
}

pub fn validate_sku_pricing(
    price_cents: i32,
    original_price_cents: Option<i32>,
    duration_days: Option<i32>,
) -> Result<(), ApiError> {
    if !(1..=MAX_SKU_PRICE_CENTS).contains(&price_cents) {
        return Err(ApiError::bad_request(
            "invalid_price",
            "售价需在 ¥0.01 ~ ¥100,000.00 之间",
        ));
    }
    if let Some(orig) = original_price_cents {
        if orig < price_cents || orig > MAX_SKU_PRICE_CENTS {
            return Err(ApiError::bad_request(
                "invalid_original_price",
                "划线原价不可低于现价，且不可超过 ¥100,000.00",
            ));
        }
    }
    if let Some(days) = duration_days {
        if !(1..=MAX_SKU_DURATION_DAYS).contains(&days) {
            return Err(ApiError::bad_request(
                "invalid_duration_days",
                "有效天数需在 1 ~ 36500 天之间（终身版请留空）",
            ));
        }
    }
    Ok(())
}

fn row_to_admin_sku_dto(row: &sqlx::postgres::PgRow) -> AdminBillingSkuDto {
    let updated_at: DateTime<Utc> = row.get("updated_at");
    AdminBillingSkuDto {
        code: row.get("code"),
        name: row.get("name"),
        description: row.get("description"),
        plan_code: row.get("plan_code"),
        duration_days: row.get("duration_days"),
        price_cents: row.get("price_cents"),
        original_price_cents: row.get("original_price_cents"),
        badge: row.get("badge"),
        recommended: row.get("recommended"),
        sort_order: row.get("sort_order"),
        active: row.get("active"),
        includes_link_auto_play: row.get("includes_link_auto_play"),
        updated_at: updated_at.timestamp_millis(),
    }
}

pub async fn admin_list_skus(pool: &PgPool) -> Result<Vec<AdminBillingSkuDto>, ApiError> {
    let rows = sqlx::query(
        r#"
        SELECT
          s.code,
          s.name,
          s.description,
          s.plan_code,
          s.duration_days,
          s.price_cents,
          s.original_price_cents,
          s.badge,
          s.recommended,
          s.sort_order,
          s.active,
          COALESCE((p.features->>'link_auto_play')::boolean, false) AS includes_link_auto_play,
          s.updated_at
        FROM billing_skus s
        JOIN plans p ON p.code = s.plan_code
        ORDER BY s.sort_order ASC, s.code ASC
        "#,
    )
    .fetch_all(pool)
    .await?;

    Ok(rows.iter().map(row_to_admin_sku_dto).collect())
}

async fn ensure_paid_plan_exists(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    plan_code: &str,
) -> Result<String, ApiError> {
    let clean = plan_code.trim();
    if clean.is_empty() || clean == "free" {
        return Err(ApiError::bad_request(
            "invalid_plan_code",
            "套餐关联权益档位仅支持 member 或 member_yearly",
        ));
    }
    let exists: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM plans WHERE code = $1 AND active = true")
            .bind(clean)
            .fetch_optional(&mut **tx)
            .await?;
    if exists.is_none() {
        return Err(ApiError::bad_request(
            "invalid_plan_code",
            format!("权益档位 '{clean}' 不存在或未启用"),
        ));
    }
    Ok(clean.to_string())
}

pub async fn admin_create_sku(
    pool: &PgPool,
    req: CreateBillingSkuInput,
) -> Result<AdminBillingSkuDto, ApiError> {
    let code = validate_sku_code(&req.code)?;
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 60 {
        return Err(ApiError::bad_request(
            "invalid_sku_name",
            "套餐名称长度需在 1 ~ 60 个字符之间",
        ));
    }
    let description = req.description.trim().chars().take(200).collect::<String>();
    let badge = req
        .badge
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(32).collect::<String>());
    validate_sku_pricing(req.price_cents, req.original_price_cents, req.duration_days)?;

    let mut tx = pool.begin().await?;
    let plan_code = ensure_paid_plan_exists(&mut tx, &req.plan_code).await?;

    let dup: Option<i32> = sqlx::query_scalar("SELECT 1 FROM billing_skus WHERE code = $1")
        .bind(&code)
        .fetch_optional(&mut *tx)
        .await?;
    if dup.is_some() {
        return Err(ApiError::conflict(
            "sku_already_exists",
            format!("套餐编码 '{code}' 已存在"),
        ));
    }

    sqlx::query(
        r#"
        INSERT INTO billing_skus (
          code, name, description, plan_code, duration_days,
          price_cents, original_price_cents, badge, recommended, sort_order, active
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        "#,
    )
    .bind(&code)
    .bind(&name)
    .bind(&description)
    .bind(&plan_code)
    .bind(req.duration_days)
    .bind(req.price_cents)
    .bind(req.original_price_cents)
    .bind(&badge)
    .bind(req.recommended)
    .bind(req.sort_order)
    .bind(req.active)
    .execute(&mut *tx)
    .await?;

    let row = sqlx::query(
        r#"
        SELECT
          s.code, s.name, s.description, s.plan_code, s.duration_days,
          s.price_cents, s.original_price_cents, s.badge, s.recommended,
          s.sort_order, s.active,
          COALESCE((p.features->>'link_auto_play')::boolean, false) AS includes_link_auto_play,
          s.updated_at
        FROM billing_skus s
        JOIN plans p ON p.code = s.plan_code
        WHERE s.code = $1
        "#,
    )
    .bind(&code)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(row_to_admin_sku_dto(&row))
}

pub async fn admin_update_sku(
    pool: &PgPool,
    raw_code: &str,
    req: UpdateBillingSkuInput,
) -> Result<(AdminBillingSkuDto, AdminBillingSkuDto), ApiError> {
    let code = raw_code.trim();
    let mut tx = pool.begin().await?;

    let before_row = sqlx::query(
        r#"
        SELECT
          s.code, s.name, s.description, s.plan_code, s.duration_days,
          s.price_cents, s.original_price_cents, s.badge, s.recommended,
          s.sort_order, s.active,
          COALESCE((p.features->>'link_auto_play')::boolean, false) AS includes_link_auto_play,
          s.updated_at
        FROM billing_skus s
        JOIN plans p ON p.code = s.plan_code
        WHERE s.code = $1
        FOR UPDATE OF s
        "#,
    )
    .bind(code)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("sku_not_found", format!("套餐 '{code}' 不存在")))?;

    let before = row_to_admin_sku_dto(&before_row);

    let next_name = match req.name {
        Some(n) => {
            let trimmed = n.trim().to_string();
            if trimmed.is_empty() || trimmed.len() > 60 {
                return Err(ApiError::bad_request(
                    "invalid_sku_name",
                    "套餐名称长度需在 1 ~ 60 个字符之间",
                ));
            }
            trimmed
        }
        None => before.name.clone(),
    };

    let next_description = match req.description {
        Some(d) => d.trim().chars().take(200).collect::<String>(),
        None => before.description.clone(),
    };

    let next_plan_code = match req.plan_code {
        Some(p) => ensure_paid_plan_exists(&mut tx, &p).await?,
        None => before.plan_code.clone(),
    };

    let next_duration_days = match req.duration_days {
        Some(d) => d,
        None => before.duration_days,
    };

    let next_price_cents = req.price_cents.unwrap_or(before.price_cents);
    let next_original_price_cents = match req.original_price_cents {
        Some(orig) => orig,
        None => before.original_price_cents,
    };

    validate_sku_pricing(
        next_price_cents,
        next_original_price_cents,
        next_duration_days,
    )?;

    let next_badge = match req.badge {
        Some(b) => b
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(32).collect::<String>()),
        None => before.badge.clone(),
    };

    let next_recommended = req.recommended.unwrap_or(before.recommended);
    let next_sort_order = req.sort_order.unwrap_or(before.sort_order);
    let next_active = req.active.unwrap_or(before.active);

    sqlx::query(
        r#"
        UPDATE billing_skus
        SET name = $2,
            description = $3,
            plan_code = $4,
            duration_days = $5,
            price_cents = $6,
            original_price_cents = $7,
            badge = $8,
            recommended = $9,
            sort_order = $10,
            active = $11,
            updated_at = now()
        WHERE code = $1
        "#,
    )
    .bind(code)
    .bind(&next_name)
    .bind(&next_description)
    .bind(&next_plan_code)
    .bind(next_duration_days)
    .bind(next_price_cents)
    .bind(next_original_price_cents)
    .bind(&next_badge)
    .bind(next_recommended)
    .bind(next_sort_order)
    .bind(next_active)
    .execute(&mut *tx)
    .await?;

    let after_row = sqlx::query(
        r#"
        SELECT
          s.code, s.name, s.description, s.plan_code, s.duration_days,
          s.price_cents, s.original_price_cents, s.badge, s.recommended,
          s.sort_order, s.active,
          COALESCE((p.features->>'link_auto_play')::boolean, false) AS includes_link_auto_play,
          s.updated_at
        FROM billing_skus s
        JOIN plans p ON p.code = s.plan_code
        WHERE s.code = $1
        "#,
    )
    .bind(code)
    .fetch_one(&mut *tx)
    .await?;

    let after = row_to_admin_sku_dto(&after_row);
    tx.commit().await?;
    Ok((before, after))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_sku_code_enforces_pattern() {
        assert_eq!(
            validate_sku_code("Pro_Annual_2026").unwrap(),
            "pro_annual_2026"
        );
        assert!(validate_sku_code("ab").is_err());
        assert!(validate_sku_code("bad-code!").is_err());
    }

    #[test]
    fn validate_sku_pricing_enforces_bounds_and_original_price() {
        // Allows ¥0.01 live testing price.
        assert!(validate_sku_pricing(1, None, Some(31)).is_ok());
        assert!(validate_sku_pricing(4400, Some(8800), None).is_ok());
        // Rejects zero/negative prices and original < price.
        assert!(validate_sku_pricing(0, None, Some(31)).is_err());
        assert!(validate_sku_pricing(-100, None, Some(31)).is_err());
        assert!(validate_sku_pricing(5000, Some(4000), Some(31)).is_err());
        // Rejects out-of-range duration.
        assert!(validate_sku_pricing(1000, None, Some(0)).is_err());
    }

    #[test]
    fn validate_return_url_blocks_credentials_and_external_hosts() {
        assert!(validate_return_url("https://xiangqix.com/billing/done", false).is_ok());
        assert!(validate_return_url("https://app.xiangqix.com/billing", false).is_ok());
        assert!(validate_return_url("https://user:pass@xiangqix.com/billing", false).is_err());
        assert!(validate_return_url("https://evil.example.com/phish", false).is_err());
        assert!(validate_return_url("javascript:alert(1)", false).is_err());
        assert!(validate_return_url("http://localhost:5173/billing", false).is_err());
        assert!(validate_return_url("http://localhost:5173/billing", true).is_ok());
    }
}

// ---- P1 Config Center: Public Catalog Plans, Coupon Engine & Admin Plan/Coupon Management ----

pub async fn list_public_catalog_plans(pool: &PgPool) -> Result<Vec<CatalogPlanDto>, ApiError> {
    let rows = sqlx::query(
        r#"
        SELECT code, name, features
        FROM plans
        WHERE active = true
        ORDER BY CASE code WHEN 'free' THEN 10 WHEN 'member' THEN 20 WHEN 'member_yearly' THEN 30 ELSE 90 END, code ASC
        "#,
    )
    .fetch_all(pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let code: String = row.get("code");
        let name: String = row.get("name");
        let features_val: serde_json::Value = row.get("features");
        let features: PlanFeatures = serde_json::from_value(features_val).unwrap_or_default();
        out.push(CatalogPlanDto {
            code,
            name,
            features: PlanFeaturesDto::from(&features),
        });
    }
    Ok(out)
}

struct EvaluatedCoupon {
    coupon_id: Uuid,
    code: String,
    description: String,
    discount_cents: i32,
    final_cents: i32,
}

async fn evaluate_coupon(
    pool: &PgPool,
    user_id: Uuid,
    sku_code: &str,
    base_price_cents: i32,
    raw_code: &str,
) -> Result<EvaluatedCoupon, ApiError> {
    let code = raw_code.trim().to_ascii_uppercase();
    if code.len() < 3 || code.len() > 32 {
        return Err(ApiError::bad_request("invalid_coupon", "优惠码格式无效"));
    }

    let row = sqlx::query(
        r#"
        SELECT id, code, description, discount_type, discount_value, min_amount_cents,
               sku_codes, max_uses, used_count, per_user_limit, starts_at, ends_at, active
        FROM billing_coupons
        WHERE code = $1
        "#,
    )
    .bind(&code)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| ApiError::bad_request("coupon_not_found", "优惠码不存在或已失效"))?;

    let active: bool = row.get("active");
    if !active {
        return Err(ApiError::bad_request("coupon_inactive", "该优惠码已停用"));
    }
    let now = Utc::now();
    let starts_at: Option<DateTime<Utc>> = row.get("starts_at");
    if let Some(s) = starts_at {
        if s > now {
            return Err(ApiError::bad_request(
                "coupon_not_started",
                "该优惠活动尚未开始",
            ));
        }
    }
    let ends_at: Option<DateTime<Utc>> = row.get("ends_at");
    if let Some(e) = ends_at {
        if e <= now {
            return Err(ApiError::bad_request("coupon_expired", "该优惠码已过期"));
        }
    }

    let max_uses: Option<i32> = row.get("max_uses");
    let used_count: i32 = row.get("used_count");
    if let Some(limit) = max_uses {
        if used_count >= limit {
            return Err(ApiError::conflict("coupon_exhausted", "该优惠码已被领完"));
        }
    }

    let min_amount_cents: i32 = row.get("min_amount_cents");
    if base_price_cents < min_amount_cents {
        return Err(ApiError::bad_request(
            "coupon_min_amount",
            format!("该优惠码需满 ¥{} 方可使用", cents_to_yuan(min_amount_cents)),
        ));
    }

    let sku_codes_val: serde_json::Value = row.get("sku_codes");
    if let Some(arr) = sku_codes_val.as_array() {
        if !arr.is_empty() && !arr.iter().any(|v| v.as_str() == Some(sku_code)) {
            return Err(ApiError::bad_request(
                "coupon_sku_mismatch",
                "该优惠码不适用于当前所选套餐",
            ));
        }
    }

    let coupon_id: Uuid = row.get("id");
    let per_user_limit: i32 = row.get("per_user_limit");
    let user_paid_uses: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)
        FROM billing_coupon_redemptions r
        JOIN billing_orders o ON o.id = r.order_id
        WHERE r.coupon_id = $1 AND r.user_id = $2 AND o.status = 'paid'
        "#,
    )
    .bind(coupon_id)
    .bind(user_id)
    .fetch_one(pool)
    .await?;
    if user_paid_uses >= i64::from(per_user_limit) {
        return Err(ApiError::conflict(
            "coupon_user_limit",
            "您已达到该优惠码的使用次数上限",
        ));
    }

    let discount_type: String = row.get("discount_type");
    let discount_value: i32 = row.get("discount_value");
    let raw_discount = match discount_type.as_str() {
        "fixed_cents" => discount_value,
        "percent_off" => {
            ((i64::from(base_price_cents) * i64::from(discount_value.clamp(1, 99))) / 100) as i32
        }
        _ => 0,
    };
    let discount_cents = raw_discount.clamp(0, (base_price_cents - 1).max(0));
    let final_cents = (base_price_cents - discount_cents).max(1);

    Ok(EvaluatedCoupon {
        coupon_id,
        code,
        description: row.get("description"),
        discount_cents,
        final_cents,
    })
}

pub async fn preview_coupon(
    pool: &PgPool,
    user_id: Uuid,
    sku_code: &str,
    coupon_code: &str,
) -> Result<CouponPreviewResponse, ApiError> {
    let base_price_cents: i32 = sqlx::query_scalar(
        "SELECT price_cents FROM billing_skus WHERE code = $1 AND active = true",
    )
    .bind(sku_code.trim())
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| ApiError::bad_request("invalid_sku", "所选会员套餐不存在或已下架"))?;

    let eval = evaluate_coupon(
        pool,
        user_id,
        sku_code.trim(),
        base_price_cents,
        coupon_code,
    )
    .await?;
    Ok(CouponPreviewResponse {
        coupon_code: eval.code,
        original_cents: base_price_cents,
        discount_cents: eval.discount_cents,
        final_cents: eval.final_cents,
        final_yuan: cents_to_yuan(eval.final_cents),
        description: eval.description,
    })
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminPlanDto {
    pub code: String,
    pub name: String,
    pub active: bool,
    pub features: PlanFeatures,
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdatePlanInput {
    pub name: Option<String>,
    pub active: Option<bool>,
    pub features: Option<PlanFeatures>,
}

pub async fn admin_list_plans(pool: &PgPool) -> Result<Vec<AdminPlanDto>, ApiError> {
    let rows = sqlx::query("SELECT code, name, active, features FROM plans ORDER BY code ASC")
        .fetch_all(pool)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let features_val: serde_json::Value = row.get("features");
        let features: PlanFeatures = serde_json::from_value(features_val).unwrap_or_default();
        out.push(AdminPlanDto {
            code: row.get("code"),
            name: row.get("name"),
            active: row.get("active"),
            features,
        });
    }
    Ok(out)
}

pub async fn admin_update_plan(
    pool: &PgPool,
    code: &str,
    input: UpdatePlanInput,
) -> Result<(AdminPlanDto, AdminPlanDto), ApiError> {
    let row = sqlx::query("SELECT code, name, active, features FROM plans WHERE code = $1")
        .bind(code.trim())
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| ApiError::not_found("plan_not_found", "套餐档位不存在"))?;

    let before = AdminPlanDto {
        code: row.get("code"),
        name: row.get("name"),
        active: row.get("active"),
        features: serde_json::from_value(row.get("features")).unwrap_or_default(),
    };
    let next_name = input
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| before.name.clone());
    let next_active = input.active.unwrap_or(before.active);
    if before.code == "free" && !next_active {
        return Err(ApiError::bad_request(
            "cannot_disable_free_plan",
            "基础免费档位不可停用",
        ));
    }
    let next_features = input.features.unwrap_or_else(|| before.features.clone());
    if next_features.max_synced_games == 0
        || next_features.max_devices == 0
        || next_features.snapshot_days == 0
    {
        return Err(ApiError::bad_request(
            "invalid_plan_quotas",
            "云棋谱上限、设备数与快照天数均须大于 0",
        ));
    }
    let features_json = serde_json::to_value(&next_features)
        .map_err(|e| ApiError::internal(format!("serialize plan features failed: {e}")))?;

    sqlx::query("UPDATE plans SET name = $2, active = $3, features = $4 WHERE code = $1")
        .bind(&before.code)
        .bind(&next_name)
        .bind(next_active)
        .bind(features_json)
        .execute(pool)
        .await?;

    let after = AdminPlanDto {
        code: before.code.clone(),
        name: next_name,
        active: next_active,
        features: next_features,
    };
    Ok((before, after))
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminBillingCouponDto {
    pub id: Uuid,
    pub code: String,
    pub description: String,
    pub discount_type: String,
    pub discount_value: i32,
    pub min_amount_cents: i32,
    pub sku_codes: serde_json::Value,
    pub max_uses: Option<i32>,
    pub used_count: i32,
    pub per_user_limit: i32,
    pub starts_at: Option<i64>,
    pub ends_at: Option<i64>,
    pub campaign_tag: String,
    pub active: bool,
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchCouponInput {
    pub active: bool,
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateCouponInput {
    pub code: String,
    #[serde(default)]
    pub description: String,
    pub discount_type: String,
    pub discount_value: i32,
    #[serde(default)]
    pub min_amount_cents: i32,
    #[serde(default)]
    pub sku_codes: Vec<String>,
    pub max_uses: Option<i32>,
    pub per_user_limit: Option<i32>,
    pub starts_at_ms: Option<i64>,
    pub ends_at_ms: Option<i64>,
    #[serde(default)]
    pub campaign_tag: String,
}

pub async fn admin_list_coupons(pool: &PgPool) -> Result<Vec<AdminBillingCouponDto>, ApiError> {
    let rows = sqlx::query(
        r#"
        SELECT id, code, description, discount_type, discount_value, min_amount_cents,
               sku_codes, max_uses, used_count, per_user_limit, starts_at, ends_at,
               campaign_tag, active
        FROM billing_coupons
        ORDER BY created_at DESC
        LIMIT 200
        "#,
    )
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| {
            let starts_at: Option<DateTime<Utc>> = row.get("starts_at");
            let ends_at: Option<DateTime<Utc>> = row.get("ends_at");
            AdminBillingCouponDto {
                id: row.get("id"),
                code: row.get("code"),
                description: row.get("description"),
                discount_type: row.get("discount_type"),
                discount_value: row.get("discount_value"),
                min_amount_cents: row.get("min_amount_cents"),
                sku_codes: row.get("sku_codes"),
                max_uses: row.get("max_uses"),
                used_count: row.get("used_count"),
                per_user_limit: row.get("per_user_limit"),
                starts_at: starts_at.map(|dt| dt.timestamp_millis()),
                ends_at: ends_at.map(|dt| dt.timestamp_millis()),
                campaign_tag: row.get("campaign_tag"),
                active: row.get("active"),
            }
        })
        .collect())
}

pub async fn admin_create_coupon(
    pool: &PgPool,
    input: CreateCouponInput,
) -> Result<AdminBillingCouponDto, ApiError> {
    let code = input.code.trim().to_ascii_uppercase();
    if code.len() < 3
        || code.len() > 32
        || !code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ApiError::bad_request(
            "invalid_coupon_code",
            "优惠码仅支持 3–32 位字母、数字、下划线或短横线",
        ));
    }
    if input.discount_type != "fixed_cents" && input.discount_type != "percent_off" {
        return Err(ApiError::bad_request(
            "invalid_discount_type",
            "discountType 须为 fixed_cents 或 percent_off",
        ));
    }
    if input.discount_value <= 0
        || (input.discount_type == "percent_off" && input.discount_value >= 100)
    {
        return Err(ApiError::bad_request(
            "invalid_discount_value",
            "折扣数值超出合理范围",
        ));
    }
    let starts_at = input
        .starts_at_ms
        .and_then(DateTime::<Utc>::from_timestamp_millis);
    let ends_at = input
        .ends_at_ms
        .and_then(DateTime::<Utc>::from_timestamp_millis);
    let per_user_limit = input.per_user_limit.unwrap_or(1).max(1);
    let sku_codes_json = serde_json::to_value(&input.sku_codes).unwrap_or_else(|_| json!([]));

    let id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO billing_coupons (
          code, description, discount_type, discount_value, min_amount_cents,
          sku_codes, max_uses, per_user_limit, starts_at, ends_at, campaign_tag
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        RETURNING id
        "#,
    )
    .bind(&code)
    .bind(input.description.trim())
    .bind(&input.discount_type)
    .bind(input.discount_value)
    .bind(input.min_amount_cents.max(0))
    .bind(&sku_codes_json)
    .bind(input.max_uses)
    .bind(per_user_limit)
    .bind(starts_at)
    .bind(ends_at)
    .bind(input.campaign_tag.trim())
    .fetch_one(pool)
    .await?;

    Ok(AdminBillingCouponDto {
        id,
        code,
        description: input.description.trim().to_string(),
        discount_type: input.discount_type,
        discount_value: input.discount_value,
        min_amount_cents: input.min_amount_cents.max(0),
        sku_codes: sku_codes_json,
        max_uses: input.max_uses,
        used_count: 0,
        per_user_limit,
        starts_at: starts_at.map(|dt| dt.timestamp_millis()),
        ends_at: ends_at.map(|dt| dt.timestamp_millis()),
        campaign_tag: input.campaign_tag.trim().to_string(),
        active: true,
    })
}

pub async fn admin_patch_coupon(
    pool: &PgPool,
    coupon_id: Uuid,
    input: PatchCouponInput,
) -> Result<AdminBillingCouponDto, ApiError> {
    let row = sqlx::query(
        r#"
        UPDATE billing_coupons
        SET active = $2, updated_at = now()
        WHERE id = $1
        RETURNING id, code, description, discount_type, discount_value, min_amount_cents,
                  sku_codes, max_uses, used_count, per_user_limit, starts_at, ends_at,
                  campaign_tag, active
        "#,
    )
    .bind(coupon_id)
    .bind(input.active)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| ApiError::not_found("coupon_not_found", "优惠码不存在"))?;

    let starts_at: Option<DateTime<Utc>> = row.get("starts_at");
    let ends_at: Option<DateTime<Utc>> = row.get("ends_at");
    Ok(AdminBillingCouponDto {
        id: row.get("id"),
        code: row.get("code"),
        description: row.get("description"),
        discount_type: row.get("discount_type"),
        discount_value: row.get("discount_value"),
        min_amount_cents: row.get("min_amount_cents"),
        sku_codes: row.get("sku_codes"),
        max_uses: row.get("max_uses"),
        used_count: row.get("used_count"),
        per_user_limit: row.get("per_user_limit"),
        starts_at: starts_at.map(|dt| dt.timestamp_millis()),
        ends_at: ends_at.map(|dt| dt.timestamp_millis()),
        campaign_tag: row.get("campaign_tag"),
        active: row.get("active"),
    })
}

// =========================================================================
// P2: KOL/Streamer CPS Affiliates & AI Compute Credits Admin Services
// =========================================================================

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminAffiliatePartnerDto {
    pub code: String,
    pub partner_name: String,
    pub download_channel_code: Option<String>,
    pub coupon_code: Option<String>,
    pub commission_bps: i32,
    pub enabled: bool,
    pub notes: Option<String>,
    pub total_orders: i64,
    pub pending_commission_cents: i64,
    pub settled_commission_cents: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminUpsertAffiliateInput {
    pub code: String,
    pub partner_name: String,
    #[serde(default)]
    pub download_channel_code: Option<String>,
    #[serde(default)]
    pub coupon_code: Option<String>,
    pub commission_bps: i32,
    #[serde(default = "default_true_p2")]
    pub enabled: bool,
    #[serde(default)]
    pub notes: Option<String>,
}

fn default_true_p2() -> bool {
    true
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminAffiliateCommissionDto {
    pub id: Uuid,
    pub partner_code: String,
    pub order_id: Uuid,
    pub user_id: Uuid,
    pub order_amount_cents: i32,
    pub commission_bps: i32,
    pub commission_cents: i32,
    pub status: String,
    pub created_at: i64,
    pub settled_at: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminAdjustCreditsInput {
    pub delta: i64,
    pub reason: String,
    #[serde(default)]
    pub ref_id: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminAdjustCreditsResponse {
    pub user_id: Uuid,
    pub delta: i64,
    pub balance_after: i64,
}

pub async fn admin_list_affiliates(
    pool: &PgPool,
) -> Result<Vec<AdminAffiliatePartnerDto>, ApiError> {
    let rows = sqlx::query(
        r#"
        SELECT
            ap.code,
            ap.partner_name,
            ap.download_channel_code,
            ap.coupon_code,
            ap.commission_bps,
            ap.enabled,
            ap.notes,
            COUNT(ac.id) FILTER (WHERE ac.status != 'reversed')::BIGINT AS total_orders,
            COALESCE(SUM(ac.commission_cents) FILTER (WHERE ac.status = 'pending'), 0)::BIGINT AS pending_cents,
            COALESCE(SUM(ac.commission_cents) FILTER (WHERE ac.status = 'settled'), 0)::BIGINT AS settled_cents
        FROM affiliate_partners ap
        LEFT JOIN affiliate_commissions ac ON ac.partner_code = ap.code
        GROUP BY ap.code
        ORDER BY ap.created_at DESC
        "#,
    )
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|r| AdminAffiliatePartnerDto {
            code: r.get("code"),
            partner_name: r.get("partner_name"),
            download_channel_code: r.get("download_channel_code"),
            coupon_code: r.get("coupon_code"),
            commission_bps: r.get("commission_bps"),
            enabled: r.get("enabled"),
            notes: r.get("notes"),
            total_orders: r.get("total_orders"),
            pending_commission_cents: r.get("pending_cents"),
            settled_commission_cents: r.get("settled_cents"),
        })
        .collect())
}

pub async fn admin_upsert_affiliate(
    pool: &PgPool,
    input: AdminUpsertAffiliateInput,
) -> Result<AdminAffiliatePartnerDto, ApiError> {
    let code = input.code.trim().to_ascii_uppercase();
    if code.len() < 2 || code.len() > 48 {
        return Err(ApiError::bad_request(
            "invalid_affiliate_code",
            "分销合作方编码长度须在 2-48 字符之间",
        ));
    }
    let partner_name = input.partner_name.trim().to_string();
    if partner_name.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_partner_name",
            "合作方名称不能为空",
        ));
    }
    if !(0..=5000).contains(&input.commission_bps) {
        return Err(ApiError::bad_request(
            "invalid_commission_bps",
            "佣金比例须在 0 - 5000 bps (0%-50%) 之间",
        ));
    }
    let coupon_code = input
        .coupon_code
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());
    let channel_code = input
        .download_channel_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    sqlx::query(
        r#"
        INSERT INTO affiliate_partners (
            code, partner_name, download_channel_code, coupon_code, commission_bps, enabled, notes, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, now())
        ON CONFLICT (code) DO UPDATE
        SET partner_name = EXCLUDED.partner_name,
            download_channel_code = EXCLUDED.download_channel_code,
            coupon_code = EXCLUDED.coupon_code,
            commission_bps = EXCLUDED.commission_bps,
            enabled = EXCLUDED.enabled,
            notes = EXCLUDED.notes,
            updated_at = now()
        "#,
    )
    .bind(&code)
    .bind(&partner_name)
    .bind(channel_code.as_deref())
    .bind(coupon_code.as_deref())
    .bind(input.commission_bps)
    .bind(input.enabled)
    .bind(input.notes.as_deref())
    .execute(pool)
    .await?;

    let list = admin_list_affiliates(pool).await?;
    list.into_iter()
        .find(|p| p.code == code)
        .ok_or_else(|| ApiError::internal("保存分销合作方后未能读回记录"))
}

pub async fn admin_list_affiliate_commissions(
    pool: &PgPool,
    partner_code: Option<&str>,
) -> Result<Vec<AdminAffiliateCommissionDto>, ApiError> {
    let rows = if let Some(pc) = partner_code.map(str::trim).filter(|s| !s.is_empty()) {
        sqlx::query(
            r#"
            SELECT id, partner_code, order_id, user_id, order_amount_cents,
                   commission_bps, commission_cents, status, created_at, settled_at
            FROM affiliate_commissions
            WHERE partner_code = $1
            ORDER BY created_at DESC
            LIMIT 200
            "#,
        )
        .bind(pc.to_ascii_uppercase())
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query(
            r#"
            SELECT id, partner_code, order_id, user_id, order_amount_cents,
                   commission_bps, commission_cents, status, created_at, settled_at
            FROM affiliate_commissions
            ORDER BY created_at DESC
            LIMIT 200
            "#,
        )
        .fetch_all(pool)
        .await?
    };

    Ok(rows
        .into_iter()
        .map(|r| {
            let created_at: DateTime<Utc> = r.get("created_at");
            let settled_at: Option<DateTime<Utc>> = r.get("settled_at");
            AdminAffiliateCommissionDto {
                id: r.get("id"),
                partner_code: r.get("partner_code"),
                order_id: r.get("order_id"),
                user_id: r.get("user_id"),
                order_amount_cents: r.get("order_amount_cents"),
                commission_bps: r.get("commission_bps"),
                commission_cents: r.get("commission_cents"),
                status: r.get("status"),
                created_at: created_at.timestamp_millis(),
                settled_at: settled_at.map(|dt| dt.timestamp_millis()),
            }
        })
        .collect())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchAffiliateCommissionInput {
    pub status: String,
}

pub async fn admin_update_affiliate_commission_status(
    pool: &PgPool,
    commission_id: Uuid,
    input: PatchAffiliateCommissionInput,
) -> Result<AdminAffiliateCommissionDto, ApiError> {
    let status = input.status.trim();
    if !matches!(status, "pending" | "settled" | "reversed") {
        return Err(ApiError::bad_request(
            "invalid_commission_status",
            "佣金状态仅支持 pending、settled 或 reversed",
        ));
    }

    let row = sqlx::query(
        r#"
        UPDATE affiliate_commissions
        SET status = $2,
            settled_at = CASE WHEN $2 = 'settled' THEN now() ELSE NULL END
        WHERE id = $1
        RETURNING id, partner_code, order_id, user_id, order_amount_cents,
                  commission_bps, commission_cents, status, created_at, settled_at
        "#,
    )
    .bind(commission_id)
    .bind(status)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| ApiError::not_found("commission_not_found", "分销佣金记录不存在"))?;

    let created_at: DateTime<Utc> = row.get("created_at");
    let settled_at: Option<DateTime<Utc>> = row.get("settled_at");
    Ok(AdminAffiliateCommissionDto {
        id: row.get("id"),
        partner_code: row.get("partner_code"),
        order_id: row.get("order_id"),
        user_id: row.get("user_id"),
        order_amount_cents: row.get("order_amount_cents"),
        commission_bps: row.get("commission_bps"),
        commission_cents: row.get("commission_cents"),
        status: row.get("status"),
        created_at: created_at.timestamp_millis(),
        settled_at: settled_at.map(|dt| dt.timestamp_millis()),
    })
}

pub async fn admin_adjust_user_credits(
    pool: &PgPool,
    user_id: Uuid,
    input: AdminAdjustCreditsInput,
) -> Result<AdminAdjustCreditsResponse, ApiError> {
    if input.delta == 0 {
        return Err(ApiError::bad_request(
            "invalid_credit_delta",
            "积分变动值不能为 0",
        ));
    }
    let reason = input.reason.trim();
    if reason.is_empty() || reason.len() > 120 {
        return Err(ApiError::bad_request(
            "invalid_credit_reason",
            "积分变动原因长度须在 1-120 字符之间",
        ));
    }
    let ref_id = input
        .ref_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut tx = pool.begin().await?;
    let user_exists: Option<i32> = sqlx::query_scalar("SELECT 1 FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
    if user_exists.is_none() {
        return Err(ApiError::not_found("user_not_found", "用户不存在"));
    }

    if let Some(ref rid) = ref_id {
        if let Some(existing_bal) = sqlx::query_scalar::<_, i64>(
            "SELECT balance_after FROM credit_ledger WHERE user_id = $1 AND ref_id = $2",
        )
        .bind(user_id)
        .bind(rid)
        .fetch_optional(&mut *tx)
        .await?
        {
            return Ok(AdminAdjustCreditsResponse {
                user_id,
                delta: 0,
                balance_after: existing_bal,
            });
        }
    }

    let current_bal: i64 =
        sqlx::query_scalar("SELECT balance FROM user_credit_wallets WHERE user_id = $1 FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?
            .unwrap_or(0);

    let next_bal = current_bal + input.delta;
    if next_bal < 0 {
        return Err(ApiError::bad_request(
            "insufficient_credits",
            format!("扣减后积分余额不足（当前 {current_bal}）"),
        ));
    }

    sqlx::query(
        r#"
        INSERT INTO user_credit_wallets (user_id, balance, updated_at)
        VALUES ($1, $2, now())
        ON CONFLICT (user_id) DO UPDATE
        SET balance = EXCLUDED.balance, updated_at = now()
        "#,
    )
    .bind(user_id)
    .bind(next_bal)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO credit_ledger (user_id, delta, balance_after, reason, ref_id)
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(user_id)
    .bind(input.delta)
    .bind(next_bal)
    .bind(reason)
    .bind(ref_id.as_deref())
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(AdminAdjustCreditsResponse {
        user_id,
        delta: input.delta,
        balance_after: next_bal,
    })
}
