//! Inbox / site messages service:
//! - Direct per-user messages (membership activation, expiry reminders, admin 1:1 DMs)
//! - Segmented broadcast campaigns (`inbox_campaigns`) with per-user read/delete tracking
//! - Platform filtering (`desktop` | `h5` | `weapp`) to keep WeChat Mini Program strictly compliant.

use sha2::{Digest, Sha256};
use std::collections::hash_map::DefaultHasher;
use std::collections::HashSet;
use std::hash::{Hash, Hasher};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;
use xq_sync_proto::{
    InboxListResponse, InboxMessageDto, MarkMessagesReadRequest, MessageActionType,
    MessageCategory, MessageSource,
};
use xqs_domain::EffectiveEntitlement;

use utoipa::ToSchema;

use crate::config::{WeappSubscribeConfig, WeappSubscribeFieldMap};
use crate::ephemeral::EphemeralStore;
use crate::error::ApiError;
use crate::providers::wechat::{WechatClient, WechatSubscribeSendOutcome};
use crate::services::entitlements::load_effective_entitlement_pool;

pub fn normalize_client_platform(raw: Option<&str>) -> &'static str {
    match raw
        .map(str::trim)
        .unwrap_or("desktop")
        .to_ascii_lowercase()
        .as_str()
    {
        "weapp" => "weapp",
        "h5" | "mobile-h5" => "h5",
        _ => "desktop",
    }
}

pub fn matches_audience(audience: &str, eff: &EffectiveEntitlement, now: DateTime<Utc>) -> bool {
    let is_paid = eff.plan_code != "free";
    match audience {
        "all" => true,
        "free" => !is_paid,
        "member" => is_paid,
        "member_only" => eff.plan_code == "member",
        "member_yearly" => eff.plan_code == "member_yearly",
        "expiring_soon" => {
            if !is_paid {
                return false;
            }
            match eff.expires_at {
                None => false, // Lifetime never expires
                Some(exp) => exp > now && exp <= now + Duration::days(7),
            }
        }
        _ => false,
    }
}

pub struct DirectMessageInsert<'a> {
    pub user_id: Uuid,
    pub category: MessageCategory,
    pub title: &'a str,
    pub body: &'a str,
    pub platforms: &'a [&'a str],
    pub action_type: MessageActionType,
    pub action_label: Option<&'a str>,
    pub action_target: Option<&'a str>,
    pub dedupe_key: Option<&'a str>,
}

/// Inserts a direct message inside an existing transaction (or idempotently ignores duplicates via `dedupe_key`).
pub async fn insert_direct_message_tx(
    tx: &mut PgConnection,
    msg: DirectMessageInsert<'_>,
) -> Result<(), ApiError> {
    let plats: Vec<String> = msg.platforms.iter().map(|s| (*s).to_string()).collect();
    sqlx::query(
        r#"
        INSERT INTO user_messages (
          user_id, category, title, body, platforms,
          action_type, action_label, action_target, dedupe_key
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        ON CONFLICT (user_id, dedupe_key) WHERE dedupe_key IS NOT NULL DO NOTHING
        "#,
    )
    .bind(msg.user_id)
    .bind(msg.category.as_str())
    .bind(msg.title)
    .bind(msg.body)
    .bind(&plats)
    .bind(msg.action_type.as_str())
    .bind(msg.action_label)
    .bind(msg.action_target)
    .bind(msg.dedupe_key)
    .execute(tx)
    .await?;
    Ok(())
}

/// Automatically sends a membership activation/renewal confirmation message.
pub async fn notify_membership_activated(
    pool: &PgPool,
    user_id: Uuid,
    plan_code: &str,
    ends_at: Option<DateTime<Utc>>,
    source_label: &str,
    dedupe_key: Option<&str>,
) {
    let plan_title = if plan_code == "member_yearly" {
        "象棋X Pro 年卡/终身"
    } else {
        "象棋X Pro"
    };
    let expiry_text = match ends_at {
        None => "永久有效（终身版）".to_string(),
        Some(dt) => {
            let utc8 = dt + Duration::hours(8);
            format!("有效期至 {}", utc8.format("%Y-%m-%d"))
        }
    };
    let title = format!("{plan_title}已生效");
    let auto_play_tip = if plan_code == "member_yearly" {
        "含桌面版连线「自动走棋」、"
    } else {
        ""
    };
    let body = format!(
        "感谢您的支持！已通过{source_label}为您开通 {plan_title}（{expiry_text}）。{auto_play_tip}5,000 局云同步棋谱、5 台设备、手机/小程序免积分复盘支招、云端 AI 教练免配置、整局复盘同步与 Pro 专业谱库已同步至您的桌面端与移动端。"
    );

    let Ok(mut conn) = pool.acquire().await else {
        return;
    };
    let _ = insert_direct_message_tx(
        &mut conn,
        DirectMessageInsert {
            user_id,
            category: MessageCategory::Membership,
            title: &title,
            body: &body,
            platforms: &["desktop", "h5", "weapp"],
            action_type: MessageActionType::OpenSync,
            action_label: Some("查看当前权益"),
            action_target: None,
            dedupe_key,
        },
    )
    .await;
}

/// Sends calm, platform-tailored welcome messages when a new user receives their welcome Pro trial:
/// - `weapp`: strictly compliant (no external download URLs); gently reminds unbound users they can
///   bind an email in Account Security as a backup login / cross-device recovery option.
/// - `h5`: includes the official desktop download link (`https://www.xiangqix.com`) plus email-bind
///   hint when unbound.
/// - `desktop`: concise trial welcome without redundant desktop download prompt.
pub async fn notify_welcome_trial(
    pool: &PgPool,
    user_id: Uuid,
    ends_at: DateTime<Utc>,
    days: u32,
    has_bound_email: bool,
) {
    let utc8_date = (ends_at + Duration::hours(8)).format("%Y-%m-%d");
    let title = format!("欢迎加入象棋X · 已为您准备 {days} 天 Pro 体验");
    let base_body = format!(
        "本地棋盘、引擎分析与棋谱库永久免费使用。为了方便您体验多端云同步、手机/小程序免积分复盘支招、云端 AI 教练免配置与专业谱库，已为您静默开启 {days} 天 Pro 体验（至 {utc8_date}），到期后自动恢复免费账号，绝不自动扣费。"
    );

    let weapp_body = if has_bound_email {
        format!("{base_body}祝您弈棋愉快。")
    } else {
        format!(
            "{base_body}如需多端找回或备用登录，可在「我的 → 账号安全」绑定常用邮箱，也可在电脑端直接微信扫码共用本账号与权益。"
        )
    };

    let h5_body = if has_bound_email {
        format!(
            "{base_body}在电脑端访问 https://www.xiangqix.com 可下载象棋X桌面版，同账号共享云端棋谱与会员权益。"
        )
    } else {
        format!(
            "{base_body}在电脑端访问 https://www.xiangqix.com 可下载象棋X桌面版；也建议在「我的 → 账号安全」绑定常用邮箱，方便跨端同步与找回。"
        )
    };

    let desktop_body = format!("{base_body}祝您弈棋愉快。");

    let Ok(mut conn) = pool.acquire().await else {
        return;
    };

    let variants: [(&str, &str, &[&str]); 3] = [
        ("weapp", &weapp_body, &["weapp"]),
        ("h5", &h5_body, &["h5"]),
        ("desktop", &desktop_body, &["desktop"]),
    ];

    for (tag, body, platforms) in variants {
        let dedupe = format!("welcome_trial:{tag}:{user_id}");
        let _ = insert_direct_message_tx(
            &mut conn,
            DirectMessageInsert {
                user_id,
                category: MessageCategory::System,
                title: &title,
                body,
                platforms,
                action_type: MessageActionType::None,
                action_label: None,
                action_target: None,
                dedupe_key: Some(&dedupe),
            },
        )
        .await;
    }
}

/// Sends a transparent inbox notification when a refunded order revokes its granted entitlement.
pub async fn notify_membership_refunded(
    pool: &PgPool,
    user_id: Uuid,
    out_trade_no: &str,
    dedupe_key: Option<&str>,
) {
    let title = "订单已退款，对应会员权益已回收";
    let body = format!(
        "您的订单（{out_trade_no}）已完成退款处理，该笔订单对应的会员权益已同步回收。如您仍有其他有效会员权益将不受影响，本地棋谱与引擎功能均可继续免费使用。"
    );

    let Ok(mut conn) = pool.acquire().await else {
        return;
    };
    let _ = insert_direct_message_tx(
        &mut conn,
        DirectMessageInsert {
            user_id,
            category: MessageCategory::Membership,
            title,
            body: &body,
            platforms: &["desktop", "h5", "weapp"],
            action_type: MessageActionType::OpenSync,
            action_label: Some("查看当前权益"),
            action_target: None,
            dedupe_key,
        },
    )
    .await;
}

/// Lazily checks if a paid non-lifetime user is within 7 days / 3 days of expiration
/// and inserts an idempotent reminder once per expiry cycle.
pub async fn ensure_expiry_reminders(
    pool: &PgPool,
    user_id: Uuid,
    eff: &EffectiveEntitlement,
    now: DateTime<Utc>,
) {
    if eff.plan_code == "free" {
        return;
    }
    let Some(exp) = eff.expires_at else {
        return;
    };
    if exp <= now {
        return;
    }
    let hours_left = (exp - now).num_hours();
    let (threshold_tag, days_label) = if hours_left <= 72 {
        ("3d", "不足 3 天")
    } else if hours_left <= 7 * 24 {
        ("7d", "不足 7 天")
    } else {
        return;
    };

    let utc8_date = (exp + Duration::hours(8)).format("%Y-%m-%d");
    let dedupe_key = format!("expiry:{threshold_tag}:{}", exp.format("%Y%m%d"));
    let title = format!("会员即将到期提醒（剩余{days_label}）");
    let body = format!(
        "您的「{}」将于 {} 到期。到期后本机棋谱与历史复盘报告永久保留不删档；如需延续 5,000 局云同步与 Pro 权益，可前往桌面端或 H5 续费，剩余天数将自动顺延。",
        eff.plan_name, utc8_date
    );

    let Ok(mut conn) = pool.acquire().await else {
        return;
    };
    // Keep promo/upgrade CTA off WeChat Mini Program (`weapp`), while still showing neutral reminder.
    let _ = insert_direct_message_tx(
        &mut conn,
        DirectMessageInsert {
            user_id,
            category: MessageCategory::Membership,
            title: &title,
            body: &body,
            platforms: &["desktop", "h5"],
            action_type: MessageActionType::OpenUpgrade,
            action_label: Some("立即续费（时长顺延）"),
            action_target: None,
            dedupe_key: Some(&format!("{dedupe_key}:paid_cta")),
        },
    )
    .await;

    let body_weapp = format!(
        "您的「{}」将于 {} 到期。到期后本机棋谱与历史复盘报告永久保留不删档，云端已同步数据仍可正常查看。",
        eff.plan_name, utc8_date
    );
    let _ = insert_direct_message_tx(
        &mut conn,
        DirectMessageInsert {
            user_id,
            category: MessageCategory::Membership,
            title: &title,
            body: &body_weapp,
            platforms: &["weapp"],
            action_type: MessageActionType::None,
            action_label: None,
            action_target: None,
            dedupe_key: Some(&format!("{dedupe_key}:weapp")),
        },
    )
    .await;
}

pub async fn list_user_inbox(
    pool: &PgPool,
    user_id: Uuid,
    platform_raw: Option<&str>,
    limit: i64,
) -> Result<InboxListResponse, ApiError> {
    let platform = normalize_client_platform(platform_raw);
    let now = Utc::now();
    let eff = load_effective_entitlement_pool(pool, user_id, now).await?;
    ensure_expiry_reminders(pool, user_id, &eff, now).await;

    let clamped = limit.clamp(1, 100);

    // 1. Direct messages for this user & platform.
    let direct_rows = sqlx::query(
        r#"
        SELECT id, category, title, body, action_type, action_label, action_target,
               read_at, created_at
        FROM user_messages
        WHERE user_id = $1
          AND deleted_at IS NULL
          AND $2 = ANY(platforms)
        ORDER BY created_at DESC
        LIMIT $3
        "#,
    )
    .bind(user_id)
    .bind(platform)
    .bind(clamped)
    .fetch_all(pool)
    .await?;

    let mut items: Vec<InboxMessageDto> = Vec::with_capacity(direct_rows.len() + 16);
    for row in direct_rows {
        let cat_str: String = row.get("category");
        let act_str: String = row.get("action_type");
        let read_at: Option<DateTime<Utc>> = row.get("read_at");
        let created_at: DateTime<Utc> = row.get("created_at");
        let mut action_type =
            MessageActionType::from_str(&act_str).unwrap_or(MessageActionType::None);
        let mut action_label: Option<String> = row.get("action_label");
        let mut action_target: Option<String> = row.get("action_target");
        // Hard compliance guard on weapp.
        if platform == "weapp" && action_type == MessageActionType::OpenUpgrade {
            action_type = MessageActionType::None;
            action_label = None;
            action_target = None;
        }
        items.push(InboxMessageDto {
            id: row.get("id"),
            source: MessageSource::Direct,
            category: MessageCategory::from_str(&cat_str).unwrap_or(MessageCategory::System),
            title: row.get("title"),
            body: row.get("body"),
            action_type,
            action_label,
            action_target,
            read: read_at.is_some(),
            created_at: created_at.timestamp_millis(),
        });
    }

    // 2. Active broadcast campaigns matching platform & audience.
    let campaign_rows = sqlx::query(
        r#"
        SELECT c.id, c.category, c.title, c.body, c.audience,
               c.action_type, c.action_label, c.action_target, c.published_at,
               r.read_at, r.deleted_at
        FROM inbox_campaigns c
        LEFT JOIN inbox_campaign_reads r
          ON r.campaign_id = c.id AND r.user_id = $1
        WHERE c.active = true
          AND c.published_at <= $2
          AND (c.expires_at IS NULL OR c.expires_at > $2)
          AND $3 = ANY(c.platforms)
        ORDER BY c.published_at DESC
        LIMIT 50
        "#,
    )
    .bind(user_id)
    .bind(now)
    .bind(platform)
    .fetch_all(pool)
    .await?;

    for row in campaign_rows {
        let deleted_at: Option<DateTime<Utc>> = row.get("deleted_at");
        if deleted_at.is_some() {
            continue;
        }
        let audience: String = row.get("audience");
        if !matches_audience(&audience, &eff, now) {
            continue;
        }
        let cat_str: String = row.get("category");
        let act_str: String = row.get("action_type");
        let read_at: Option<DateTime<Utc>> = row.get("read_at");
        let published_at: DateTime<Utc> = row.get("published_at");
        let mut action_type =
            MessageActionType::from_str(&act_str).unwrap_or(MessageActionType::None);
        let mut action_label: Option<String> = row.get("action_label");
        let mut action_target: Option<String> = row.get("action_target");
        if platform == "weapp" && action_type == MessageActionType::OpenUpgrade {
            action_type = MessageActionType::None;
            action_label = None;
            action_target = None;
        }
        items.push(InboxMessageDto {
            id: row.get("id"),
            source: MessageSource::Campaign,
            category: MessageCategory::from_str(&cat_str).unwrap_or(MessageCategory::System),
            title: row.get("title"),
            body: row.get("body"),
            action_type,
            action_label,
            action_target,
            read: read_at.is_some(),
            created_at: published_at.timestamp_millis(),
        });
    }

    items.sort_by_key(|m| std::cmp::Reverse(m.created_at));
    items.truncate(usize::try_from(clamped).unwrap_or(50));

    let unread_count = u32::try_from(items.iter().filter(|m| !m.read).count()).unwrap_or(0);
    Ok(InboxListResponse {
        messages: items,
        unread_count,
    })
}

pub async fn get_unread_count(
    pool: &PgPool,
    user_id: Uuid,
    platform_raw: Option<&str>,
) -> Result<u32, ApiError> {
    let inbox = list_user_inbox(pool, user_id, platform_raw, 50).await?;
    Ok(inbox.unread_count)
}

pub async fn mark_messages_read(
    pool: &PgPool,
    user_id: Uuid,
    platform_raw: Option<&str>,
    req: MarkMessagesReadRequest,
) -> Result<u32, ApiError> {
    let platform = normalize_client_platform(platform_raw);
    let now = Utc::now();

    if req.all {
        sqlx::query(
            r#"
            UPDATE user_messages
            SET read_at = $2
            WHERE user_id = $1 AND deleted_at IS NULL AND read_at IS NULL
              AND $3 = ANY(platforms)
            "#,
        )
        .bind(user_id)
        .bind(now)
        .bind(platform)
        .execute(pool)
        .await?;

        let eff = load_effective_entitlement_pool(pool, user_id, now).await?;
        let campaigns = sqlx::query(
            r#"
            SELECT id, audience
            FROM inbox_campaigns
            WHERE active = true
              AND published_at <= $1
              AND (expires_at IS NULL OR expires_at > $1)
              AND $2 = ANY(platforms)
            "#,
        )
        .bind(now)
        .bind(platform)
        .fetch_all(pool)
        .await?;

        for row in campaigns {
            let audience: String = row.get("audience");
            if !matches_audience(&audience, &eff, now) {
                continue;
            }
            let cid: Uuid = row.get("id");
            sqlx::query(
                r#"
                INSERT INTO inbox_campaign_reads (campaign_id, user_id, read_at)
                VALUES ($1, $2, $3)
                ON CONFLICT (campaign_id, user_id) DO UPDATE
                SET read_at = COALESCE(inbox_campaign_reads.read_at, excluded.read_at)
                "#,
            )
            .bind(cid)
            .bind(user_id)
            .bind(now)
            .execute(pool)
            .await?;
        }
    } else {
        for item in req.items {
            match item.source {
                MessageSource::Direct => {
                    sqlx::query(
                        r#"
                        UPDATE user_messages
                        SET read_at = COALESCE(read_at, $3)
                        WHERE id = $1 AND user_id = $2
                        "#,
                    )
                    .bind(item.id)
                    .bind(user_id)
                    .bind(now)
                    .execute(pool)
                    .await?;
                }
                MessageSource::Campaign => {
                    sqlx::query(
                        r#"
                        INSERT INTO inbox_campaign_reads (campaign_id, user_id, read_at)
                        VALUES ($1, $2, $3)
                        ON CONFLICT (campaign_id, user_id) DO UPDATE
                        SET read_at = COALESCE(inbox_campaign_reads.read_at, excluded.read_at)
                        "#,
                    )
                    .bind(item.id)
                    .bind(user_id)
                    .bind(now)
                    .execute(pool)
                    .await?;
                }
            }
        }
    }

    get_unread_count(pool, user_id, Some(platform)).await
}

pub async fn delete_user_message(
    pool: &PgPool,
    user_id: Uuid,
    source: MessageSource,
    id: Uuid,
) -> Result<(), ApiError> {
    let now = Utc::now();
    match source {
        MessageSource::Direct => {
            sqlx::query("UPDATE user_messages SET deleted_at = $3 WHERE id = $1 AND user_id = $2")
                .bind(id)
                .bind(user_id)
                .bind(now)
                .execute(pool)
                .await?;
        }
        MessageSource::Campaign => {
            sqlx::query(
                r#"
                INSERT INTO inbox_campaign_reads (campaign_id, user_id, deleted_at)
                VALUES ($1, $2, $3)
                ON CONFLICT (campaign_id, user_id) DO UPDATE
                SET deleted_at = excluded.deleted_at
                "#,
            )
            .bind(id)
            .bind(user_id)
            .bind(now)
            .execute(pool)
            .await?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Admin Message Push & Management
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminCampaignDto {
    pub id: Uuid,
    pub category: String,
    pub title: String,
    pub body: String,
    pub audience: String,
    pub platforms: Vec<String>,
    pub action_type: String,
    pub action_label: Option<String>,
    pub action_target: Option<String>,
    pub active: bool,
    pub read_count: i64,
    pub published_at: i64,
    pub expires_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminBroadcastInput {
    pub category: String,
    pub title: String,
    pub body: String,
    pub audience: String,
    pub platforms: Vec<String>,
    #[serde(default)]
    pub action_type: Option<String>,
    #[serde(default)]
    pub action_label: Option<String>,
    #[serde(default)]
    pub action_target: Option<String>,
    #[serde(default)]
    pub expires_in_days: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminDirectMessageInput {
    pub user_id: Uuid,
    pub category: String,
    pub title: String,
    pub body: String,
    pub platforms: Vec<String>,
    #[serde(default)]
    pub action_type: Option<String>,
    #[serde(default)]
    pub action_label: Option<String>,
    #[serde(default)]
    pub action_target: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminPatchCampaignInput {
    pub active: bool,
}

pub fn sanitize_platforms(raw: &[String]) -> Result<Vec<String>, ApiError> {
    let mut set = HashSet::new();
    let mut out = Vec::new();
    for p in raw {
        let clean = p.trim().to_ascii_lowercase();
        if matches!(clean.as_str(), "desktop" | "h5" | "weapp") && set.insert(clean.clone()) {
            out.push(clean);
        }
    }
    if out.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_platforms",
            "请至少选择一个目标平台（desktop / h5 / weapp）",
        ));
    }
    Ok(out)
}

struct ValidatedMessageFields {
    category: MessageCategory,
    title: String,
    body: String,
    action_type: MessageActionType,
    action_label: Option<String>,
    action_target: Option<String>,
}

fn validate_message_fields(
    category_raw: &str,
    title_raw: &str,
    body_raw: &str,
    action_type_raw: Option<&str>,
    action_label_raw: Option<&str>,
    action_target_raw: Option<&str>,
) -> Result<ValidatedMessageFields, ApiError> {
    let category = MessageCategory::from_str(category_raw)
        .map_err(|_| ApiError::bad_request("invalid_category", "消息分类无效"))?;
    let title = title_raw.trim().to_string();
    if title.is_empty() || title.chars().count() > 80 {
        return Err(ApiError::bad_request(
            "invalid_title",
            "消息标题长度需在 1 ~ 80 字之间",
        ));
    }
    let body = body_raw.trim().to_string();
    if body.is_empty() || body.chars().count() > 1000 {
        return Err(ApiError::bad_request(
            "invalid_body",
            "消息正文长度需在 1 ~ 1000 字之间",
        ));
    }
    let action_type = MessageActionType::from_str(action_type_raw.unwrap_or("none"))
        .map_err(|_| ApiError::bad_request("invalid_action_type", "动作类型无效"))?;
    let action_label = action_label_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(32).collect::<String>());
    let action_target = action_target_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(300).collect::<String>());

    if action_type == MessageActionType::OpenUrl {
        let ok = action_target
            .as_deref()
            .map(|u| u.starts_with("https://") || u.starts_with("http://"))
            .unwrap_or(false);
        if !ok {
            return Err(ApiError::bad_request(
                "invalid_action_target",
                "跳转链接必须以 https:// 或 http:// 开头",
            ));
        }
    }

    Ok(ValidatedMessageFields {
        category,
        title,
        body,
        action_type,
        action_label,
        action_target,
    })
}

pub async fn admin_list_campaigns(pool: &PgPool) -> Result<Vec<AdminCampaignDto>, ApiError> {
    let rows = sqlx::query(
        r#"
        SELECT c.id, c.category, c.title, c.body, c.audience, c.platforms,
               c.action_type, c.action_label, c.action_target, c.active,
               c.published_at, c.expires_at, c.created_at,
               (SELECT COUNT(*)::bigint FROM inbox_campaign_reads r WHERE r.campaign_id = c.id AND r.read_at IS NOT NULL) AS read_count
        FROM inbox_campaigns c
        ORDER BY c.created_at DESC
        LIMIT 100
        "#,
    )
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| {
            let published_at: DateTime<Utc> = row.get("published_at");
            let expires_at: Option<DateTime<Utc>> = row.get("expires_at");
            let created_at: DateTime<Utc> = row.get("created_at");
            AdminCampaignDto {
                id: row.get("id"),
                category: row.get("category"),
                title: row.get("title"),
                body: row.get("body"),
                audience: row.get("audience"),
                platforms: row.get("platforms"),
                action_type: row.get("action_type"),
                action_label: row.get("action_label"),
                action_target: row.get("action_target"),
                active: row.get("active"),
                read_count: row.get("read_count"),
                published_at: published_at.timestamp_millis(),
                expires_at: expires_at.map(|dt| dt.timestamp_millis()),
                created_at: created_at.timestamp_millis(),
            }
        })
        .collect())
}

pub async fn admin_create_campaign(
    pool: &PgPool,
    req: AdminBroadcastInput,
) -> Result<AdminCampaignDto, ApiError> {
    let audience = req.audience.trim().to_ascii_lowercase();
    if !matches!(
        audience.as_str(),
        "all" | "free" | "member" | "member_only" | "member_yearly" | "expiring_soon"
    ) {
        return Err(ApiError::bad_request("invalid_audience", "目标受众无效"));
    }
    let platforms = sanitize_platforms(&req.platforms)?;
    let ValidatedMessageFields {
        category,
        title,
        body,
        action_type,
        action_label,
        action_target,
    } = validate_message_fields(
        &req.category,
        &req.title,
        &req.body,
        req.action_type.as_deref(),
        req.action_label.as_deref(),
        req.action_target.as_deref(),
    )?;

    let now = Utc::now();
    let expires_at = req
        .expires_in_days
        .filter(|d| *d > 0)
        .map(|d| now + Duration::days(d.min(365)));

    let id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO inbox_campaigns (
          category, title, body, audience, platforms,
          action_type, action_label, action_target, active, published_at, expires_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, $9, $10)
        RETURNING id
        "#,
    )
    .bind(category.as_str())
    .bind(&title)
    .bind(&body)
    .bind(&audience)
    .bind(&platforms)
    .bind(action_type.as_str())
    .bind(&action_label)
    .bind(&action_target)
    .bind(now)
    .bind(expires_at)
    .fetch_one(pool)
    .await?;

    Ok(AdminCampaignDto {
        id,
        category: category.as_str().to_string(),
        title,
        body,
        audience,
        platforms,
        action_type: action_type.as_str().to_string(),
        action_label,
        action_target,
        active: true,
        read_count: 0,
        published_at: now.timestamp_millis(),
        expires_at: expires_at.map(|dt| dt.timestamp_millis()),
        created_at: now.timestamp_millis(),
    })
}

pub async fn admin_send_direct_message(
    pool: &PgPool,
    req: AdminDirectMessageInput,
) -> Result<Uuid, ApiError> {
    let exists: Option<i32> = sqlx::query_scalar("SELECT 1 FROM users WHERE id = $1")
        .bind(req.user_id)
        .fetch_optional(pool)
        .await?;
    if exists.is_none() {
        return Err(ApiError::not_found("user_not_found", "目标用户不存在"));
    }
    let platforms = sanitize_platforms(&req.platforms)?;
    let ValidatedMessageFields {
        category,
        title,
        body,
        action_type,
        action_label,
        action_target,
    } = validate_message_fields(
        &req.category,
        &req.title,
        &req.body,
        req.action_type.as_deref(),
        req.action_label.as_deref(),
        req.action_target.as_deref(),
    )?;

    let id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO user_messages (
          user_id, category, title, body, platforms,
          action_type, action_label, action_target
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        RETURNING id
        "#,
    )
    .bind(req.user_id)
    .bind(category.as_str())
    .bind(&title)
    .bind(&body)
    .bind(&platforms)
    .bind(action_type.as_str())
    .bind(&action_label)
    .bind(&action_target)
    .fetch_one(pool)
    .await?;

    Ok(id)
}

pub async fn admin_set_campaign_active(
    pool: &PgPool,
    id: Uuid,
    active: bool,
) -> Result<(), ApiError> {
    let affected = sqlx::query("UPDATE inbox_campaigns SET active = $2 WHERE id = $1")
        .bind(id)
        .bind(active)
        .execute(pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(ApiError::not_found("campaign_not_found", "消息公告不存在"));
    }
    Ok(())
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminDirectMessageDto {
    pub id: Uuid,
    pub user_id: Uuid,
    pub user_nickname: String,
    pub category: String,
    pub title: String,
    pub body: String,
    pub platforms: Vec<String>,
    pub action_type: String,
    pub action_label: Option<String>,
    pub action_target: Option<String>,
    pub dedupe_key: Option<String>,
    pub read_at: Option<i64>,
    pub created_at: i64,
}

pub async fn admin_list_direct_messages(
    pool: &PgPool,
    limit: i64,
) -> Result<Vec<AdminDirectMessageDto>, ApiError> {
    let safe_limit = limit.clamp(1, 200);
    let rows = sqlx::query(
        r#"
        SELECT m.id, m.user_id, u.nickname AS user_nickname, m.category, m.title, m.body,
               m.platforms, m.action_type, m.action_label, m.action_target,
               m.dedupe_key, m.read_at, m.created_at
        FROM user_messages m
        JOIN users u ON u.id = m.user_id
        WHERE m.deleted_at IS NULL
        ORDER BY m.created_at DESC
        LIMIT $1
        "#,
    )
    .bind(safe_limit)
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| {
            let read_at: Option<DateTime<Utc>> = row.get("read_at");
            let created_at: DateTime<Utc> = row.get("created_at");
            AdminDirectMessageDto {
                id: row.get("id"),
                user_id: row.get("user_id"),
                user_nickname: row.get("user_nickname"),
                category: row.get("category"),
                title: row.get("title"),
                body: row.get("body"),
                platforms: row.get("platforms"),
                action_type: row.get("action_type"),
                action_label: row.get("action_label"),
                action_target: row.get("action_target"),
                dedupe_key: row.get("dedupe_key"),
                read_at: read_at.map(|dt| dt.timestamp_millis()),
                created_at: created_at.timestamp_millis(),
            }
        })
        .collect())
}

pub async fn admin_delete_campaign(pool: &PgPool, id: Uuid) -> Result<String, ApiError> {
    let title: Option<String> =
        sqlx::query_scalar("DELETE FROM inbox_campaigns WHERE id = $1 RETURNING title")
            .bind(id)
            .fetch_optional(pool)
            .await?;
    title.ok_or_else(|| ApiError::not_found("campaign_not_found", "消息公告不存在"))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpiryReminderRunStats {
    pub scanned_users: u32,
    pub sent_messages: u32,
    pub weapp_sent: u32,
}

/// Scans active non-lifetime entitlements expiring within 7 days and sends calm, idempotent
/// inbox reminders (trial <= 2d, paid <= 7d / <= 3d / <= 1d) with zero pushy popups.
/// Also delivers a best-effort WeChat Mini Program `account` subscribe message when the user has quota.
pub async fn run_gentle_expiry_reminders(
    pool: &PgPool,
    wechat: &WechatClient,
    ephemeral: &dyn EphemeralStore,
    sub_cfg: &WeappSubscribeConfig,
) -> Result<ExpiryReminderRunStats, ApiError> {
    let now = Utc::now();
    let horizon = now + Duration::days(7);

    let rows = sqlx::query(
        r#"
        SELECT
            e.user_id,
            MAX(e.ends_at) AS max_end,
            BOOL_AND(e.source = 'trial') AS is_trial_only
        FROM entitlements e
        JOIN users u ON u.id = e.user_id AND u.status = 'active'
        WHERE e.ends_at > $1
          AND NOT EXISTS (
              SELECT 1 FROM entitlements l
              WHERE l.user_id = e.user_id AND l.ends_at IS NULL
          )
        GROUP BY e.user_id
        HAVING MAX(e.ends_at) <= $2
        LIMIT 500
        "#,
    )
    .bind(now)
    .bind(horizon)
    .fetch_all(pool)
    .await?;

    let mut sent_messages: u32 = 0;
    let mut weapp_sent: u32 = 0;
    let mut conn = pool.acquire().await?;

    for row in &rows {
        let user_id: Uuid = row.get("user_id");
        let max_end: DateTime<Utc> = row.get("max_end");
        let is_trial_only: bool = row.get("is_trial_only");
        let remaining_hours = (max_end - now).num_hours().max(0);
        let utc8_date = (max_end + Duration::hours(8)).format("%Y-%m-%d");

        let (bucket, title, body) = if is_trial_only {
            if remaining_hours > 48 {
                continue;
            }
            (
                "trial_2d",
                "Pro 新手体验即将结束",
                format!(
                    "您的 Pro 体验将于 {utc8_date} 到期并自动恢复免费账号，绝不会自动扣费。本地棋盘、引擎分析与棋谱库依然永久免费；如需继续使用多端云同步与更高 AI 额度，可随时按需开通。"
                ),
            )
        } else if remaining_hours <= 24 {
            (
                "paid_1d",
                "象棋X 会员将于明日到期",
                format!(
                    "您的会员权益将于 {utc8_date} 到期，到期后自动恢复免费版（不会自动扣费，云端历史棋谱仍安全保留）。如需续费可在账号设置中随时办理。"
                ),
            )
        } else if remaining_hours <= 72 {
            (
                "paid_3d",
                "象棋X 会员将于 3 天内到期",
                format!(
                    "您的会员权益将于 {utc8_date} 到期，到期不会自动扣费。如需延续云端同步与 AI 教练额度，可随时在账号面板续费。"
                ),
            )
        } else {
            (
                "paid_7d",
                "象棋X 会员到期提醒",
                format!(
                    "您的会员权益将于 {utc8_date} 到期，到期不会自动扣费。感谢您一直以来的支持，如需续费可随时按需办理。"
                ),
            )
        };

        let dedupe = format!("expiry_reminder:{user_id}:{bucket}:{utc8_date}");
        let res = sqlx::query(
            r#"
            INSERT INTO user_messages (
              user_id, category, title, body, platforms,
              action_type, action_label, action_target, dedupe_key
            )
            VALUES ($1, $2, $3, $4, $5, $6, NULL, NULL, $7)
            ON CONFLICT (user_id, dedupe_key) WHERE dedupe_key IS NOT NULL DO NOTHING
            "#,
        )
        .bind(user_id)
        .bind(MessageCategory::System.as_str())
        .bind(title)
        .bind(&body)
        .bind(vec![
            "desktop".to_string(),
            "h5".to_string(),
            "weapp".to_string(),
        ])
        .bind(MessageActionType::None.as_str())
        .bind(&dedupe)
        .execute(&mut *conn)
        .await?;

        if res.rows_affected() > 0 {
            sent_messages += 1;
            let wx_detail = format!("将于{utc8_date}到期自动恢复免费版");
            if try_notify_weapp_account_change(
                pool,
                wechat,
                ephemeral,
                sub_cfg,
                user_id,
                title,
                &wx_detail,
                Some(max_end),
            )
            .await
            {
                weapp_sent += 1;
            }
        }
    }

    Ok(ExpiryReminderRunStats {
        scanned_users: rows.len() as u32,
        sent_messages,
        weapp_sent,
    })
}

#[cfg(test)]
mod tests {
    use xqs_domain::PlanFeatures;

    use super::*;

    fn eff_with(plan_code: &str, expires_at: Option<DateTime<Utc>>) -> EffectiveEntitlement {
        EffectiveEntitlement {
            plan_code: plan_code.to_string(),
            plan_name: plan_code.to_string(),
            expires_at,
            features: PlanFeatures::default(),
        }
    }

    #[test]
    fn audience_matching_handles_tiers_and_expiring_soon() {
        let now = Utc::now();
        let free = eff_with("free", None);
        let monthly = eff_with("member", Some(now + Duration::days(20)));
        let expiring = eff_with("member", Some(now + Duration::days(3)));
        let lifetime = eff_with("member_yearly", None);

        assert!(matches_audience("all", &free, now));
        assert!(matches_audience("free", &free, now));
        assert!(!matches_audience("member", &free, now));

        assert!(matches_audience("member", &monthly, now));
        assert!(matches_audience("member_only", &monthly, now));
        assert!(!matches_audience("member_yearly", &monthly, now));
        assert!(!matches_audience("expiring_soon", &monthly, now));

        assert!(matches_audience("expiring_soon", &expiring, now));
        assert!(!matches_audience("expiring_soon", &lifetime, now));
        assert!(matches_audience("member_yearly", &lifetime, now));
    }

    #[test]
    fn sanitize_platforms_filters_and_rejects_empty() {
        let res = sanitize_platforms(&[
            "Desktop".to_string(),
            "H5".to_string(),
            "invalid".to_string(),
        ])
        .unwrap();
        assert_eq!(res, vec!["desktop".to_string(), "h5".to_string()]);
        assert!(sanitize_platforms(&["weapp_unknown".to_string()]).is_err());
    }

    #[test]
    fn handoff_action_target_appends_non_negative_ply() {
        assert_eq!(
            build_handoff_action_target("abc", None, None),
            "xiangqix://handoff/pgn/abc"
        );
        assert_eq!(
            build_handoff_action_target("abc", Some(0), Some(false)),
            "xiangqix://handoff/pgn/abc?ply=0"
        );
        assert_eq!(
            build_handoff_action_target("abc", Some(24), None),
            "xiangqix://handoff/pgn/abc?ply=24"
        );
        assert_eq!(
            build_handoff_action_target("abc", Some(24), Some(true)),
            "xiangqix://handoff/pgn/abc?ply=24&flipped=1"
        );
        assert_eq!(
            build_handoff_action_target("abc", None, Some(true)),
            "xiangqix://handoff/pgn/abc?flipped=1"
        );
    }
    #[test]
    fn weapp_subscribe_payload_respects_field_keys_and_limits() {
        let dt = chrono::DateTime::parse_from_rfc3339("2026-12-21T02:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let fields = WeappSubscribeFieldMap {
            template_id: None,
            title_key: "phrase1".to_string(),
            detail_key: "thing2".to_string(),
            time_key: Some("time3".to_string()),
        };
        let payload = build_weapp_subscribe_payload(
            &fields,
            "账号权益已更新123",
            "您的多端云同步与服务状态已生效，感谢支持象棋X长期使用",
            Some(dt),
        )
        .expect("payload should build");
        assert_eq!(payload["phrase1"]["value"], "账号权益已");
        assert_eq!(
            payload["thing2"]["value"].as_str().unwrap().chars().count(),
            20
        );
        assert_eq!(payload["time3"]["value"], "2026-12-21 10:30");

        let date_fields = WeappSubscribeFieldMap {
            template_id: None,
            title_key: "thing1".to_string(),
            detail_key: "thing4".to_string(),
            time_key: Some("date3".to_string()),
        };
        let date_payload = build_weapp_subscribe_payload(
            &date_fields,
            "服务即将到期提醒",
            "到期自动恢复免费版",
            Some(dt),
        )
        .expect("date payload should build");
        assert_eq!(date_payload["date3"]["value"], "2026-12-21");
        assert!(date_payload.get("thing2").is_none());
    }

    #[test]
    fn weapp_subscribe_name_field_enforces_wechat_rules() {
        assert_eq!(format_weapp_field_value("name1", "棋友Alex123"), "棋友");
        assert_eq!(
            format_weapp_field_value("name1", "GrandMaster99"),
            "GrandMaster"
        );
        assert_eq!(format_weapp_field_value("name1", "123456"), "棋友");
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WeappSubscriptionItem {
    pub template_id: String,
    pub scene: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReportWeappSubscriptionsRequest {
    pub platform: Option<String>,
    pub subscriptions: Vec<WeappSubscriptionItem>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReportWeappSubscriptionsResponse {
    pub ok: bool,
    pub recorded: usize,
}

fn is_valid_weapp_subscribe_scene(scene: &str) -> bool {
    matches!(scene, "daily_train" | "challenge" | "account")
}

/// Records accepted WeChat Mini Program one-time subscribe message grants for a user.
pub async fn record_weapp_subscriptions(
    pool: &PgPool,
    user_id: Uuid,
    req: ReportWeappSubscriptionsRequest,
) -> Result<usize, ApiError> {
    if req.subscriptions.is_empty() {
        return Ok(0);
    }
    if req.subscriptions.len() > 10 {
        return Err(ApiError::bad_request(
            "too_many_subscriptions",
            "单次上报订阅模板数不能超过 10 个",
        ));
    }

    let mut recorded = 0usize;
    for item in req.subscriptions {
        let scene = item.scene.trim();
        let template_id = item.template_id.trim();
        if !is_valid_weapp_subscribe_scene(scene) {
            return Err(ApiError::bad_request(
                "invalid_subscribe_scene",
                "不支持的订阅场景",
            ));
        }
        if template_id.is_empty() || template_id.len() > 128 {
            return Err(ApiError::bad_request(
                "invalid_template_id",
                "订阅模板 ID 无效",
            ));
        }

        sqlx::query(
            r#"
            INSERT INTO weapp_message_subscriptions (
                user_id, scene, template_id, remaining_quota, last_subscribed_at, updated_at
            )
            VALUES ($1, $2, $3, 1, now(), now())
            ON CONFLICT (user_id, scene, template_id) DO UPDATE SET
                remaining_quota = LEAST(weapp_message_subscriptions.remaining_quota + 1, 50),
                last_subscribed_at = now(),
                updated_at = now()
            "#,
        )
        .bind(user_id)
        .bind(scene)
        .bind(template_id)
        .execute(pool)
        .await?;
        recorded += 1;
    }

    Ok(recorded)
}

/// Consumes one available WeChat Mini Program subscribe quota for `(user_id, scene)` and sends
/// a service notification via `cgi-bin/message/subscribe/send`. Returns `Ok(true)` if delivered.
pub async fn send_weapp_subscribe_for_user(
    pool: &PgPool,
    wechat: &WechatClient,
    ephemeral: &dyn EphemeralStore,
    user_id: Uuid,
    scene: &str,
    page: Option<&str>,
    data: serde_json::Value,
) -> Result<bool, ApiError> {
    if !is_valid_weapp_subscribe_scene(scene) {
        return Ok(false);
    }

    let identity_uid: Option<String> = sqlx::query_scalar(
        r#"
        SELECT provider_uid
        FROM identities
        WHERE user_id = $1 AND provider = 'wechat_weapp'
        ORDER BY last_used_at DESC NULLS LAST, created_at DESC
        LIMIT 1
        "#,
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;

    let Some(provider_uid) = identity_uid else {
        return Ok(false);
    };
    let openid = provider_uid
        .split_once(':')
        .map(|(_, o)| o)
        .unwrap_or(&provider_uid);
    if openid.is_empty() {
        return Ok(false);
    }

    let sub_row: Option<String> = sqlx::query_scalar(
        r#"
        SELECT template_id
        FROM weapp_message_subscriptions
        WHERE user_id = $1 AND scene = $2 AND remaining_quota > 0
        ORDER BY updated_at DESC
        LIMIT 1
        "#,
    )
    .bind(user_id)
    .bind(scene)
    .fetch_optional(pool)
    .await?;

    let Some(template_id) = sub_row else {
        return Ok(false);
    };

    match wechat
        .send_subscribe_message(openid, &template_id, page, data, ephemeral)
        .await?
    {
        WechatSubscribeSendOutcome::Sent | WechatSubscribeSendOutcome::SkippedDevMode => {
            sqlx::query(
                r#"
                UPDATE weapp_message_subscriptions
                SET remaining_quota = GREATEST(remaining_quota - 1, 0),
                    last_sent_at = now(),
                    updated_at = now()
                WHERE user_id = $1 AND scene = $2 AND template_id = $3
                "#,
            )
            .bind(user_id)
            .bind(scene)
            .bind(&template_id)
            .execute(pool)
            .await?;
            Ok(true)
        }
        WechatSubscribeSendOutcome::RefusedOrExpired => {
            sqlx::query(
                r#"
                UPDATE weapp_message_subscriptions
                SET remaining_quota = 0,
                    updated_at = now()
                WHERE user_id = $1 AND scene = $2 AND template_id = $3
                "#,
            )
            .bind(user_id)
            .bind(scene)
            .bind(&template_id)
            .execute(pool)
            .await?;
            Ok(false)
        }
    }
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DesktopHandoffRequest {
    pub title: String,
    pub pgn: String,
    #[serde(default)]
    pub current_ply: Option<u32>,
    #[serde(default)]
    pub flipped: Option<bool>,
    #[serde(default)]
    pub total_moves: Option<u32>,
    #[serde(default)]
    pub branch_count: Option<u32>,
    #[serde(default)]
    pub annotation_count: Option<u32>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DesktopHandoffResponse {
    pub ok: bool,
    pub message_id: Uuid,
}

const MAX_HANDOFF_PGN_BYTES: usize = 32 * 1024;
const HANDOFF_TARGET_PREFIX: &str = "xiangqix://handoff/pgn/";

fn build_handoff_action_target(
    encoded_pgn: &str,
    current_ply: Option<u32>,
    flipped: Option<bool>,
) -> String {
    let mut query = Vec::new();
    if let Some(ply) = current_ply {
        query.push(format!("ply={ply}"));
    }
    if flipped == Some(true) {
        query.push("flipped=1".to_string());
    }
    if query.is_empty() {
        format!("{HANDOFF_TARGET_PREFIX}{encoded_pgn}")
    } else {
        format!("{HANDOFF_TARGET_PREFIX}{encoded_pgn}?{}", query.join("&"))
    }
}

fn format_weapp_field_value(key: &str, raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if key.starts_with("phrase") {
        let filtered: String = trimmed
            .chars()
            .filter(|c| c.is_alphabetic())
            .take(5)
            .collect();
        if filtered.is_empty() {
            "状态更新".to_string()
        } else {
            filtered
        }
    } else if key.starts_with("name") {
        // WeChat `name` rule: <=10 pure Chinese chars OR <=20 pure ASCII letters, no digits/mixing.
        let cjk: String = trimmed
            .chars()
            .filter(|c| ('\u{4E00}'..='\u{9FFF}').contains(c))
            .take(10)
            .collect();
        if !cjk.is_empty() {
            cjk
        } else {
            let ascii: String = trimmed
                .chars()
                .filter(|c| c.is_ascii_alphabetic())
                .take(20)
                .collect();
            if ascii.is_empty() {
                "棋友".to_string()
            } else {
                ascii
            }
        }
    } else if key.starts_with("character_string") {
        trimmed
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
            .take(32)
            .collect()
    } else if key.starts_with("number") {
        trimmed
            .chars()
            .filter(|c| c.is_ascii_digit() || matches!(c, '.' | '-'))
            .take(32)
            .collect()
    } else if key.starts_with("time") || key.starts_with("date") {
        trimmed.chars().take(32).collect()
    } else {
        trimmed.chars().take(20).collect()
    }
}

fn format_weapp_time_value(key: &str, dt: DateTime<Utc>) -> String {
    let utc8 = dt + Duration::hours(8);
    if key.starts_with("date") {
        utc8.format("%Y-%m-%d").to_string()
    } else {
        utc8.format("%Y-%m-%d %H:%M").to_string()
    }
}

/// Builds a WeChat subscribe message `data` JSON object using configurable template field keys
/// while respecting WeChat per-type length/character constraints (`thing`, `phrase`, `time`, `date`).
pub fn build_weapp_subscribe_payload(
    fields: &WeappSubscribeFieldMap,
    title: &str,
    detail: &str,
    event_time: Option<DateTime<Utc>>,
) -> Option<serde_json::Value> {
    let mut map = serde_json::Map::new();

    let title_key = fields.title_key.trim();
    if !title_key.is_empty() {
        let val = format_weapp_field_value(title_key, title);
        if !val.is_empty() {
            map.insert(title_key.to_string(), serde_json::json!({ "value": val }));
        }
    }

    let detail_key = fields.detail_key.trim();
    if !detail_key.is_empty() {
        let val = format_weapp_field_value(detail_key, detail);
        if !val.is_empty() {
            map.insert(detail_key.to_string(), serde_json::json!({ "value": val }));
        }
    }

    if let Some(time_key_raw) = fields.time_key.as_deref() {
        let time_key = time_key_raw.trim();
        if !time_key.is_empty() {
            let dt = event_time.unwrap_or_else(Utc::now);
            let val = format_weapp_time_value(time_key, dt);
            map.insert(time_key.to_string(), serde_json::json!({ "value": val }));
        }
    }

    if map.is_empty() {
        None
    } else {
        Some(serde_json::Value::Object(map))
    }
}

/// Best-effort wrapper to send a WeChat Mini Program `account` service notification
/// (e.g. after entitlement activation/renewal/refund or expiry reminder) without failing the primary transaction.
#[allow(clippy::too_many_arguments)]
pub async fn try_notify_weapp_account_change(
    pool: &PgPool,
    wechat: &WechatClient,
    ephemeral: &dyn EphemeralStore,
    sub_cfg: &WeappSubscribeConfig,
    user_id: Uuid,
    title: &str,
    detail: &str,
    event_time: Option<DateTime<Utc>>,
) -> bool {
    let Some(payload) = build_weapp_subscribe_payload(&sub_cfg.account, title, detail, event_time)
    else {
        return false;
    };
    match send_weapp_subscribe_for_user(
        pool,
        wechat,
        ephemeral,
        user_id,
        "account",
        Some("pages/index/index"),
        payload,
    )
    .await
    {
        Ok(sent) => sent,
        Err(err) => {
            tracing::warn!(%user_id, error = ?err, "weapp account subscribe send failed");
            false
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DailyTrainReminderRunStats {
    pub scanned_users: u32,
    pub sent_messages: u32,
    pub failed: u32,
}

/// Scans active users who hold `daily_train` WeChat subscribe quota and haven't been reminded
/// within the last 20 hours, then dispatches one gentle practice reminder per user.
pub async fn run_daily_train_reminders(
    pool: &PgPool,
    wechat: &WechatClient,
    ephemeral: &dyn EphemeralStore,
    sub_cfg: &WeappSubscribeConfig,
    limit: Option<i64>,
) -> Result<DailyTrainReminderRunStats, ApiError> {
    let batch_limit = limit.unwrap_or(200).clamp(1, 1000);
    let user_ids: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT s.user_id
        FROM weapp_message_subscriptions s
        JOIN users u ON u.id = s.user_id AND u.status = 'active'
        WHERE s.scene = 'daily_train'
          AND s.remaining_quota > 0
          AND (s.last_sent_at IS NULL OR s.last_sent_at < now() - interval '20 hours')
        GROUP BY s.user_id
        ORDER BY MIN(s.last_sent_at) ASC NULLS FIRST
        LIMIT $1
        "#,
    )
    .bind(batch_limit)
    .fetch_all(pool)
    .await?;

    let now = Utc::now();
    let now_ms = now.timestamp_millis();
    let Some(fallback_payload) = build_weapp_subscribe_payload(
        &sub_cfg.daily_train,
        "今日残局与错题巩固",
        "每天练 3 题，棋力稳步提升",
        Some(now),
    ) else {
        return Ok(DailyTrainReminderRunStats {
            scanned_users: user_ids.len() as u32,
            sent_messages: 0,
            failed: 0,
        });
    };

    let pending_mistakes_by_user: std::collections::HashMap<Uuid, i64> = if user_ids.is_empty() {
        std::collections::HashMap::new()
    } else {
        let rows: Vec<(Uuid, i64)> = sqlx::query_as(
            r#"
            SELECT user_id, COUNT(*)::bigint
            FROM sync_records
            WHERE user_id = ANY($1)
              AND entity_type = 'mistake_card'
              AND deleted = false
              AND (
                COALESCE(payload->'review'->>'mastered', 'false') <> 'true'
                OR (
                  (payload->'review'->>'nextReviewAt') ~ '^[0-9]+$'
                  AND (payload->'review'->>'nextReviewAt')::bigint <= $2
                )
              )
            GROUP BY user_id
            "#,
        )
        .bind(&user_ids)
        .bind(now_ms)
        .fetch_all(pool)
        .await?;
        rows.into_iter().collect()
    };

    let mut sent_messages: u32 = 0;
    let mut failed: u32 = 0;

    for user_id in &user_ids {
        let pending_mistakes = pending_mistakes_by_user.get(user_id).copied().unwrap_or(0);
        let (page, payload) = if pending_mistakes > 0 {
            let title = format!("你有 {} 处实战漏着待巩固", pending_mistakes);
            let mistake_payload = build_weapp_subscribe_payload(
                &sub_cfg.daily_train,
                &title,
                "3 分钟复盘上次失着，下次不再走漏",
                Some(now),
            )
            .unwrap_or_else(|| fallback_payload.clone());
            (Some("pages/index/index?shortcut=mistakes"), mistake_payload)
        } else {
            (Some("pages/index/index"), fallback_payload.clone())
        };

        match send_weapp_subscribe_for_user(
            pool,
            wechat,
            ephemeral,
            *user_id,
            "daily_train",
            page,
            payload,
        )
        .await
        {
            Ok(true) => sent_messages += 1,
            Ok(false) => {}
            Err(err) => {
                failed += 1;
                tracing::warn!(%user_id, error = ?err, "weapp daily_train subscribe send failed");
            }
        }
    }

    Ok(DailyTrainReminderRunStats {
        scanned_users: user_ids.len() as u32,
        sent_messages,
        failed,
    })
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WeappSubscriptionSceneStat {
    pub scene: String,
    pub active_users: i64,
    pub total_quota: i64,
    pub sent_last_7d: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WeappSubscriptionStatsResponse {
    pub scenes: Vec<WeappSubscriptionSceneStat>,
}

pub async fn get_weapp_subscription_stats(
    pool: &PgPool,
) -> Result<WeappSubscriptionStatsResponse, ApiError> {
    let rows = sqlx::query(
        r#"
        SELECT
            scene,
            COUNT(DISTINCT user_id) FILTER (WHERE remaining_quota > 0)::bigint AS active_users,
            COALESCE(SUM(remaining_quota), 0)::bigint AS total_quota,
            COUNT(*) FILTER (WHERE last_sent_at >= now() - interval '7 days')::bigint AS sent_last_7d
        FROM weapp_message_subscriptions
        GROUP BY scene
        ORDER BY scene ASC
        "#,
    )
    .fetch_all(pool)
    .await?;

    let mut by_scene = std::collections::HashMap::new();
    for row in rows {
        let scene: String = row.get("scene");
        by_scene.insert(
            scene.clone(),
            WeappSubscriptionSceneStat {
                scene,
                active_users: row.get("active_users"),
                total_quota: row.get("total_quota"),
                sent_last_7d: row.get("sent_last_7d"),
            },
        );
    }

    let scenes = ["daily_train", "challenge", "account"]
        .into_iter()
        .map(|scene| {
            by_scene
                .remove(scene)
                .unwrap_or_else(|| WeappSubscriptionSceneStat {
                    scene: scene.to_string(),
                    active_users: 0,
                    total_quota: 0,
                    sent_last_7d: 0,
                })
        })
        .collect();

    Ok(WeappSubscriptionStatsResponse { scenes })
}

/// Enqueues a desktop-only inbox message carrying the full PGN (preserving branches & comments)
/// so the user's desktop app can open it directly from the Titlebar inbox bell.
pub async fn create_desktop_handoff_message(
    pool: &PgPool,
    user_id: Uuid,
    req: DesktopHandoffRequest,
) -> Result<Uuid, ApiError> {
    let raw_title = req.title.trim();
    let title_core: String = if raw_title.is_empty() {
        "移动端续拆棋局".to_string()
    } else {
        raw_title.chars().take(60).collect()
    };
    let pgn = req.pgn.trim();
    if pgn.is_empty() {
        return Err(ApiError::bad_request("empty_pgn", "棋谱内容不能为空"));
    }
    if pgn.len() > MAX_HANDOFF_PGN_BYTES {
        return Err(ApiError::bad_request(
            "pgn_too_large",
            "棋谱内容过大，请通过导出文件方式传输",
        ));
    }

    let encoded_pgn = URL_SAFE_NO_PAD.encode(pgn.as_bytes());
    let action_target = build_handoff_action_target(&encoded_pgn, req.current_ply, req.flipped);
    let title = format!("电脑续拆 · {title_core}");

    let mut summary_parts = Vec::new();
    if let (Some(ply), Some(total)) = (req.current_ply, req.total_moves) {
        summary_parts.push(format!("第 {ply}/{total} 手"));
    } else if let Some(total) = req.total_moves {
        summary_parts.push(format!("共 {total} 手"));
    }
    if let Some(branches) = req.branch_count.filter(|&n| n > 0) {
        summary_parts.push(format!("{branches} 条分支"));
    }
    if let Some(notes) = req.annotation_count.filter(|&n| n > 0) {
        summary_parts.push(format!("{notes} 条批注"));
    }
    let body = if summary_parts.is_empty() {
        "来自移动端推送的续拆棋局。".to_string()
    } else {
        format!("移动端推送 · {}", summary_parts.join(" · "))
    };

    // 10-second dedupe bucket to guard against accidental double-taps.
    let bucket = Utc::now().timestamp() / 10;
    let mut hasher = DefaultHasher::new();
    title_core.hash(&mut hasher);
    pgn.hash(&mut hasher);
    req.current_ply.hash(&mut hasher);
    req.flipped.unwrap_or(false).hash(&mut hasher);
    let dedupe_key = format!("handoff:{bucket}:{:x}", hasher.finish());

    let platforms = vec!["desktop".to_string()];
    let inserted_id: Option<Uuid> = sqlx::query_scalar(
        r#"
        INSERT INTO user_messages (
            user_id, category, title, body, platforms,
            action_type, action_label, action_target, dedupe_key
        )
        VALUES ($1, 'content', $2, $3, $4, 'open_url', '立即打开续拆', $5, $6)
        ON CONFLICT (user_id, dedupe_key) WHERE dedupe_key IS NOT NULL DO NOTHING
        RETURNING id
        "#,
    )
    .bind(user_id)
    .bind(&title)
    .bind(&body)
    .bind(&platforms)
    .bind(&action_target)
    .bind(&dedupe_key)
    .fetch_optional(pool)
    .await?;

    if let Some(id) = inserted_id {
        return Ok(id);
    }

    let existing_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM user_messages WHERE user_id = $1 AND dedupe_key = $2 LIMIT 1",
    )
    .bind(user_id)
    .bind(&dedupe_key)
    .fetch_one(pool)
    .await?;
    Ok(existing_id)
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateShareSnapshotRequest {
    pub token: String,
    #[serde(default)]
    pub with_wxacode: bool,
    #[serde(default)]
    pub with_url_link: bool,
    #[serde(default)]
    pub referral_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateShareSnapshotResponse {
    pub code: String,
    pub scene: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wxacode_data_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_link: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ShareSnapshotResponse {
    pub code: String,
    pub token: String,
}

const MAX_SHARE_TOKEN_BYTES: usize = 32 * 1024;
const SHARE_SNAPSHOT_TTL_DAYS: i64 = 90;
const SHARE_WXACODE_CACHE_SECS: u64 = 24 * 3600;
const SHARE_URLLINK_TTL_DAYS: u32 = 30;
const SHARE_WEAPP_LANDING_PAGE: &str = "pages/index/index";

fn derive_share_snapshot_code(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = String::with_capacity(10);
    for b in &digest[..5] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn normalize_share_snapshot_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SHARE_TOKEN_BYTES {
        return None;
    }
    let is_b64_body = |body: &str| {
        !body.is_empty()
            && body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
    };
    if let Some(body) = trimmed.strip_prefix("XQX1_") {
        return is_b64_body(body).then(|| trimmed.to_string());
    }
    if let Some(body) = trimmed
        .strip_prefix("#share=")
        .or_else(|| trimmed.strip_prefix("share="))
    {
        return is_b64_body(body).then(|| format!("#share={body}"));
    }
    None
}

pub(crate) fn sanitize_referral_code(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

pub async fn create_share_snapshot(
    pool: &PgPool,
    wechat: &WechatClient,
    ephemeral: &dyn EphemeralStore,
    req: CreateShareSnapshotRequest,
) -> Result<CreateShareSnapshotResponse, ApiError> {
    let Some(token) = normalize_share_snapshot_token(&req.token) else {
        return Err(ApiError::bad_request(
            "invalid_share_token",
            "分享局面口令格式无效或过长",
        ));
    };

    let code = derive_share_snapshot_code(&token);
    let scene = format!("s_{code}");
    let expires_at = Utc::now() + Duration::days(SHARE_SNAPSHOT_TTL_DAYS);

    sqlx::query(
        r#"
        INSERT INTO share_snapshots (code, token, expires_at)
        VALUES ($1, $2, $3)
        ON CONFLICT (code) DO UPDATE SET
            expires_at = GREATEST(share_snapshots.expires_at, excluded.expires_at)
        "#,
    )
    .bind(&code)
    .bind(&token)
    .bind(expires_at)
    .execute(pool)
    .await?;

    let mut wxacode_data_url = None;
    if req.with_wxacode {
        let cache_key = format!("wx:share_qr:{code}");
        if let Ok(Some(cached)) = ephemeral.get(&cache_key).await {
            if !cached.is_empty() {
                wxacode_data_url = Some(cached);
            }
        }
        if wxacode_data_url.is_none() {
            if let Ok(generated) = wechat
                .mint_qr_code_data_url_for_page(&scene, SHARE_WEAPP_LANDING_PAGE, ephemeral)
                .await
            {
                // Dev-mode SVG placeholder is not usable by WeChat canvas drawImage; only return real PNGs.
                if generated.starts_with("data:image/png;base64,") {
                    let _ = ephemeral
                        .set_ex(&cache_key, &generated, SHARE_WXACODE_CACHE_SECS)
                        .await;
                    wxacode_data_url = Some(generated);
                }
            }
        }
    }

    let mut url_link = None;
    if req.with_url_link {
        let clean_ref = sanitize_referral_code(req.referral_code.as_deref());
        let cache_key = match clean_ref.as_deref() {
            Some(r) => format!("wx:share_urllink:{code}:{r}"),
            None => format!("wx:share_urllink:{code}"),
        };
        if let Ok(Some(cached)) = ephemeral.get(&cache_key).await {
            if cached.starts_with("https://") {
                url_link = Some(cached);
            }
        }
        if url_link.is_none() {
            let query = match clean_ref.as_deref() {
                Some(r) => format!("scene={scene}&src=desktop_share&ref={r}"),
                None => format!("scene={scene}&src=desktop_share"),
            };
            if let Ok(generated) = wechat
                .generate_url_link(
                    SHARE_WEAPP_LANDING_PAGE,
                    &query,
                    SHARE_URLLINK_TTL_DAYS,
                    ephemeral,
                )
                .await
            {
                if generated.starts_with("https://") {
                    let _ = ephemeral
                        .set_ex(&cache_key, &generated, SHARE_WXACODE_CACHE_SECS)
                        .await;
                    url_link = Some(generated);
                }
            }
        }
    }

    Ok(CreateShareSnapshotResponse {
        code,
        scene,
        wxacode_data_url,
        url_link,
    })
}

pub async fn get_share_snapshot(
    pool: &PgPool,
    raw_code: &str,
) -> Result<ShareSnapshotResponse, ApiError> {
    let code = raw_code.trim().to_ascii_lowercase();
    if code.is_empty() || code.len() > 24 || !code.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(ApiError::bad_request(
            "invalid_share_code",
            "无效的分享短码",
        ));
    }

    let token: Option<String> = sqlx::query_scalar(
        r#"
        SELECT token
        FROM share_snapshots
        WHERE code = $1 AND expires_at > now()
        LIMIT 1
        "#,
    )
    .bind(&code)
    .fetch_optional(pool)
    .await?;

    let Some(token) = token else {
        return Err(ApiError::not_found(
            "share_snapshot_not_found",
            "分享局面不存在或已过期",
        ));
    };

    Ok(ShareSnapshotResponse { code, token })
}

#[cfg(test)]
mod share_snapshot_tests {
    use super::*;

    #[test]
    fn normalize_share_snapshot_token_accepts_xqx1_and_desktop_hash() {
        assert_eq!(
            normalize_share_snapshot_token("XQX1_abc-123_XYZ=").as_deref(),
            Some("XQX1_abc-123_XYZ=")
        );
        assert_eq!(
            normalize_share_snapshot_token("#share=eyJ2IjoxfQ").as_deref(),
            Some("#share=eyJ2IjoxfQ")
        );
        assert_eq!(
            normalize_share_snapshot_token("share=eyJ2IjoxfQ").as_deref(),
            Some("#share=eyJ2IjoxfQ")
        );
        assert!(normalize_share_snapshot_token("invalid token!").is_none());
        assert!(normalize_share_snapshot_token("XQX1_").is_none());
        assert!(normalize_share_snapshot_token("#share=").is_none());
    }

    #[test]
    fn sanitize_referral_code_filters_invalid_chars() {
        assert_eq!(
            sanitize_referral_code(Some(" REF-AB12_cd ")).as_deref(),
            Some("REF-AB12_cd")
        );
        assert!(sanitize_referral_code(Some("REF?a=1&b=2")).is_none());
        assert!(sanitize_referral_code(Some("")).is_none());
        assert!(sanitize_referral_code(None).is_none());
    }
}
