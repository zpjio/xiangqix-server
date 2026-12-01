//! Transactional billing order lifecycle, DoloPay webhook settlement, and entitlement granting.

use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use serde_json::json;
use sqlx::{PgPool, Row};
use uuid::Uuid;
use xq_sync_proto::{
    BillingChannel, BillingOrderDto, BillingOrderStatus, CreateOrderRequest, MarkPaidResponse,
    SkuDto,
};

use crate::error::ApiError;
use crate::providers::dolopay::{DoloPayCreateOrderParams, DoloPayWebhookPayload};
use crate::state::AppState;

pub fn cents_to_yuan(cents: i32) -> String {
    let abs = i64::from(cents).unsigned_abs();
    let sign = if cents < 0 { "-" } else { "" };
    format!("{sign}{}.{:02}", abs / 100, abs % 100)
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
        WHERE s.active = true AND p.active = true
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
        WHERE code = $1 AND active = true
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
    let amount_cents: i32 = sku_row.get("price_cents");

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

    let created = state
        .dolopay
        .create_order(DoloPayCreateOrderParams {
            out_trade_no: &out_trade_no,
            channel: req.channel,
            amount_yuan: &amount_yuan,
            product_title: &product_title,
            attach: Some(&attach),
            return_url_override: req.return_url.as_deref(),
            payer_nick_name: Some(&nickname),
        })
        .await?;

    let expires_at = DateTime::<Utc>::from_timestamp_millis(created.expires_at)
        .unwrap_or_else(|| now + Duration::minutes(15));

    sqlx::query(
        r#"
        INSERT INTO billing_orders (
          id, out_trade_no, user_id, sku_code, sku_name, plan_code, duration_days,
          amount_cents, channel, provider, provider_order_id, remark_code, cashier_url,
          status, expires_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'dolopay', $10, $11, $12, 'pending', $13)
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
    .execute(&state.db)
    .await?;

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

    let next_status = if res.status.eq_ignore_ascii_case("PAID") {
        BillingOrderStatus::Paid
    } else {
        BillingOrderStatus::AwaitingApproval
    };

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
        SELECT id, user_id, sku_code, plan_code, duration_days, amount_cents, status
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
    let current_status: String = order_row.get("status");

    // 3. Verify nominal amount matches order amount (guards against tampered orders).
    if payload.nominal_amount_cents != i64::from(expected_amount_cents) {
        return Err(ApiError::bad_request(
            "amount_mismatch",
            format!(
                "回调金额不匹配: expected {} cents, got {}",
                expected_amount_cents, payload.nominal_amount_cents
            ),
        ));
    }

    let now = Utc::now();

    // 4. Only grant entitlement on PAID status and when order is not already paid.
    if payload.status.eq_ignore_ascii_case("PAID") && current_status != "paid" {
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
                let base_start = current_max_end.unwrap_or(now);
                Some(base_start + Duration::days(i64::from(days.max(1))))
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
    pub channel: String,
    pub provider: String,
    pub provider_order_id: Option<String>,
    pub remark_code: Option<String>,
    pub status: String,
    pub entitlement_id: Option<Uuid>,
    pub paid_at: Option<i64>,
    pub created_at: i64,
}

pub async fn admin_list_orders(
    pool: &PgPool,
    status_filter: Option<&str>,
    limit: i64,
) -> Result<Vec<AdminBillingOrderDto>, ApiError> {
    let clamped = limit.clamp(1, 200);
    let rows = if let Some(st) = status_filter.filter(|s| !s.trim().is_empty() && *s != "all") {
        sqlx::query(
            r#"
            SELECT o.id, o.out_trade_no, o.user_id, u.nickname AS user_nickname,
                   o.sku_code, o.sku_name, o.plan_code, o.amount_cents,
                   o.channel, o.provider, o.provider_order_id, o.remark_code,
                   o.status, o.entitlement_id, o.paid_at, o.created_at
            FROM billing_orders o
            JOIN users u ON u.id = o.user_id
            WHERE o.status = $1
            ORDER BY o.created_at DESC
            LIMIT $2
            "#,
        )
        .bind(st.trim())
        .bind(clamped)
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query(
            r#"
            SELECT o.id, o.out_trade_no, o.user_id, u.nickname AS user_nickname,
                   o.sku_code, o.sku_name, o.plan_code, o.amount_cents,
                   o.channel, o.provider, o.provider_order_id, o.remark_code,
                   o.status, o.entitlement_id, o.paid_at, o.created_at
            FROM billing_orders o
            JOIN users u ON u.id = o.user_id
            ORDER BY o.created_at DESC
            LIMIT $1
            "#,
        )
        .bind(clamped)
        .fetch_all(pool)
        .await?
    };

    Ok(rows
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
        .collect())
}
