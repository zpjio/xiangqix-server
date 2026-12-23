//! User inbox / site messages HTTP routes (`/v1/messages/*`).

use std::str::FromStr;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use uuid::Uuid;
use xq_sync_proto::{
    InboxListResponse, MarkMessagesReadRequest, MessageSource, ProblemDetails, UnreadCountResponse,
};

use crate::error::ApiError;
use crate::extractors::AuthUser;
use crate::routes::auth::{extract_client_ip, ClientPeer};
use crate::services::messages as msg_svc;
use crate::state::AppState;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboxQuery {
    pub platform: Option<String>,
    pub limit: Option<i64>,
}

#[utoipa::path(
    get,
    path = "/v1/messages",
    tag = "Messages",
    responses(
        (status = 200, description = "Inbox messages list with unread count", body = InboxListResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn list_messages(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(query): Query<InboxQuery>,
) -> Result<Json<InboxListResponse>, ApiError> {
    let res = msg_svc::list_user_inbox(
        &state.db,
        auth.user_id,
        query.platform.as_deref(),
        query.limit.unwrap_or(40),
    )
    .await?;
    Ok(Json(res))
}

#[utoipa::path(
    get,
    path = "/v1/messages/unread-count",
    tag = "Messages",
    responses(
        (status = 200, description = "Unread inbox count", body = UnreadCountResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn unread_count(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(query): Query<InboxQuery>,
) -> Result<Json<UnreadCountResponse>, ApiError> {
    let unread_count =
        msg_svc::get_unread_count(&state.db, auth.user_id, query.platform.as_deref()).await?;
    Ok(Json(UnreadCountResponse { unread_count }))
}

#[utoipa::path(
    post,
    path = "/v1/messages/read",
    tag = "Messages",
    request_body = MarkMessagesReadRequest,
    responses(
        (status = 200, description = "Updated unread count", body = UnreadCountResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn mark_read(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(query): Query<InboxQuery>,
    Json(req): Json<MarkMessagesReadRequest>,
) -> Result<Json<UnreadCountResponse>, ApiError> {
    let unread_count =
        msg_svc::mark_messages_read(&state.db, auth.user_id, query.platform.as_deref(), req)
            .await?;
    Ok(Json(UnreadCountResponse { unread_count }))
}

#[utoipa::path(
    delete,
    path = "/v1/messages/{source}/{id}",
    tag = "Messages",
    params(
        ("source" = String, Path, description = "direct or campaign"),
        ("id" = Uuid, Path, description = "Message UUID")
    ),
    responses(
        (status = 204, description = "Message deleted from user inbox"),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn delete_message(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((source_str, id)): Path<(String, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let source = MessageSource::from_str(&source_str)
        .map_err(|_| ApiError::bad_request("invalid_source", "无效的消息来源"))?;
    msg_svc::delete_user_message(&state.db, auth.user_id, source, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    path = "/v1/messages/subscribe",
    tag = "Messages",
    request_body = msg_svc::ReportWeappSubscriptionsRequest,
    responses(
        (status = 200, description = "WeChat Mini Program subscriptions recorded", body = msg_svc::ReportWeappSubscriptionsResponse),
        (status = 400, description = "Invalid subscription payload", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn report_weapp_subscribe(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<msg_svc::ReportWeappSubscriptionsRequest>,
) -> Result<Json<msg_svc::ReportWeappSubscriptionsResponse>, ApiError> {
    let recorded = msg_svc::record_weapp_subscriptions(&state.db, auth.user_id, req).await?;
    Ok(Json(msg_svc::ReportWeappSubscriptionsResponse {
        ok: true,
        recorded,
    }))
}

#[utoipa::path(
    post,
    path = "/v1/messages/handoff",
    tag = "Messages",
    request_body = msg_svc::DesktopHandoffRequest,
    responses(
        (status = 200, description = "Desktop handoff message queued", body = msg_svc::DesktopHandoffResponse),
        (status = 400, description = "Invalid PGN payload", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn create_desktop_handoff(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<msg_svc::DesktopHandoffRequest>,
) -> Result<Json<msg_svc::DesktopHandoffResponse>, ApiError> {
    let message_id = msg_svc::create_desktop_handoff_message(&state.db, auth.user_id, req).await?;
    Ok(Json(msg_svc::DesktopHandoffResponse {
        ok: true,
        message_id,
    }))
}

const SHARE_SNAPSHOT_RL_WINDOW_SEC: u64 = 60;
const SHARE_SNAPSHOT_RL_PER_MIN: i64 = 30;

#[utoipa::path(
    post,
    path = "/v1/share/snapshots",
    tag = "Messages",
    request_body = msg_svc::CreateShareSnapshotRequest,
    responses(
        (status = 200, description = "Share snapshot created (optionally with WeChat Mini Program sun code)", body = msg_svc::CreateShareSnapshotResponse),
        (status = 400, description = "Invalid share token", body = ProblemDetails)
    )
)]
pub async fn create_share_snapshot(
    State(state): State<AppState>,
    headers: HeaderMap,
    ClientPeer(peer): ClientPeer,
    Json(req): Json<msg_svc::CreateShareSnapshotRequest>,
) -> Result<Json<msg_svc::CreateShareSnapshotResponse>, ApiError> {
    let client_ip = extract_client_ip(&headers, state.config.trust_proxy, peer);
    let rl_key = format!("share:snap:rl:{client_ip}");
    if let Ok(cnt) = state
        .ephemeral
        .incr_with_ttl(&rl_key, SHARE_SNAPSHOT_RL_WINDOW_SEC)
        .await
    {
        if cnt > SHARE_SNAPSHOT_RL_PER_MIN {
            return Err(ApiError::too_many_requests(
                "share_rate_limited",
                "分享链接生成过于频繁，请稍后再试",
            ));
        }
    }

    let res = msg_svc::create_share_snapshot(
        &state.db,
        state.wechat.as_ref(),
        state.ephemeral.as_ref(),
        req,
    )
    .await?;
    Ok(Json(res))
}

#[utoipa::path(
    get,
    path = "/v1/share/snapshots/{code}",
    tag = "Messages",
    params(
        ("code" = String, Path, description = "10-character share snapshot short code")
    ),
    responses(
        (status = 200, description = "Share snapshot token", body = msg_svc::ShareSnapshotResponse),
        (status = 404, description = "Snapshot not found or expired", body = ProblemDetails)
    )
)]
pub async fn get_share_snapshot(
    State(state): State<AppState>,
    Path(code): Path<String>,
) -> Result<Json<msg_svc::ShareSnapshotResponse>, ApiError> {
    let res = msg_svc::get_share_snapshot(&state.db, &code).await?;
    Ok(Json(res))
}

const SHARE_EVENT_RL_WINDOW_SEC: u64 = 60;
const SHARE_EVENT_RL_PER_MIN: i64 = 60;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordShareEventRequest {
    pub direction: String,
    pub src: String,
    pub channel: String,
    pub platform: Option<String>,
}

fn is_valid_share_source(raw: &str) -> bool {
    matches!(
        raw,
        "duel_card"
            | "mystery_card"
            | "endgame_share"
            | "battle_report"
            | "mbti_card"
            | "quick_assessment"
            | "micro_practice"
            | "desktop_share"
            | "page_default"
            | "unknown"
    )
}

fn is_valid_share_channel(raw: &str) -> bool {
    matches!(raw, "weapp_card" | "weapp_timeline" | "poster" | "inbound")
}

/// Public lightweight endpoint (`POST /v1/share/events`) recording daily aggregated share
/// outbound/inbound funnel counts into `share_funnel_daily`.
pub async fn record_share_event(
    State(state): State<AppState>,
    headers: HeaderMap,
    ClientPeer(peer): ClientPeer,
    Json(req): Json<RecordShareEventRequest>,
) -> Result<StatusCode, ApiError> {
    let direction = req.direction.trim();
    if direction != "outbound" && direction != "inbound" {
        return Err(ApiError::bad_request(
            "invalid_direction",
            "direction must be outbound or inbound",
        ));
    }
    let src = req.src.trim();
    if !is_valid_share_source(src) {
        return Err(ApiError::bad_request(
            "invalid_src",
            "unsupported share src",
        ));
    }
    let channel = req.channel.trim();
    if !is_valid_share_channel(channel) {
        return Err(ApiError::bad_request(
            "invalid_channel",
            "unsupported share channel",
        ));
    }
    let platform = match req.platform.as_deref().map(str::trim) {
        Some("h5") => "h5",
        _ => "weapp",
    };

    let client_ip = extract_client_ip(&headers, state.config.trust_proxy, peer);
    let rl_key = format!("share:evt:rl:{client_ip}");
    if let Ok(cnt) = state
        .ephemeral
        .incr_with_ttl(&rl_key, SHARE_EVENT_RL_WINDOW_SEC)
        .await
    {
        if cnt > SHARE_EVENT_RL_PER_MIN {
            return Ok(StatusCode::NO_CONTENT);
        }
    }

    let utc8_day = (chrono::Utc::now() + chrono::Duration::hours(8)).date_naive();
    let _ = sqlx::query(
        r#"
        INSERT INTO share_funnel_daily (day, direction, src, channel, platform, hits, updated_at)
        VALUES ($1, $2, $3, $4, $5, 1, now())
        ON CONFLICT (day, direction, src, channel, platform)
        DO UPDATE SET hits = share_funnel_daily.hits + 1, updated_at = now()
        "#,
    )
    .bind(utc8_day)
    .bind(direction)
    .bind(src)
    .bind(channel)
    .bind(platform)
    .execute(&state.db)
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Mobile-first server-rendered share landing page (`GET /s/{code}`).
/// Lets anyone scanning a square QR or tapping a short link view the chessboard immediately,
/// long-press the WeChat Mini Program sun code, or copy the `XQX1_` command in one tap.
#[derive(Debug, Default, serde::Deserialize)]
pub struct ShareLandingQuery {
    #[serde(rename = "ref")]
    pub referral_code: Option<String>,
}

fn lookup_mbti_share_card(
    token: &str,
) -> Option<(
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
)> {
    let raw = token.trim().strip_prefix("XQX1_MBTI_")?;
    match raw.to_ascii_uppercase().as_str() {
        "ATRF" => Some((
            "ATRF",
            "烈风奇袭客",
            "炮",
            "气韵近于《橘中秘》· 中炮急攻流",
            "其疾如风，侵略如火，落子惊雷",
        )),
        "ATRM" => Some((
            "ATRM",
            "破军重炮手",
            "车",
            "气韵近于《适情雅趣》· 弃子破阵流",
            "静观其变，蓄势千钧，一炮破千军",
        )),
        "ATCF" => Some((
            "ATCF",
            "快剑寻隙客",
            "马",
            "气韵近于《百局象棋谱》· 灵动快杀流",
            "剑出无声，寸隙必争，快刃斩乱麻",
        )),
        "ATCM" => Some((
            "ATCM",
            "玉面算师",
            "帅",
            "气韵近于《橘中秘》· 精密入局流",
            "胸有成竹，纤毫不爽，谈笑定乾坤",
        )),
        "ASRF" => Some((
            "ASRF",
            "铁骑先锋",
            "车",
            "气韵近于《自出洞来无敌手》· 渡河强推流",
            "铁骑渡河，长驱直入，势如破竹",
        )),
        "ASRM" => Some((
            "ASRM",
            "破阵狂生",
            "车",
            "气韵近于《韬略元机》· 重兵破阵流",
            "重兵合围，胆气过人，破阵见真章",
        )),
        "ASCF" => Some((
            "ASCF",
            "清风布局师",
            "马",
            "气韵近于《事林广记》· 轻灵先手流",
            "行云流水，步步生风，先手入囊中",
        )),
        "ASCM" => Some((
            "ASCM",
            "经纬谋士",
            "帅",
            "气韵近于《梅花泉》· 经纬运子流",
            "经纬纵横，运筹帷幄，一子定河山",
        )),
        "DTRF" => Some((
            "DTRF",
            "诡道伏兵",
            "炮",
            "气韵近于《梅花谱》· 屏风马奇袭流",
            "藏锋于鞘，诱敌深入，反手定胜负",
        )),
        "DTRM" => Some((
            "DTRM",
            "藏锋刺客",
            "马",
            "气韵近于《心武残篇》· 藏锋反杀流",
            "静若处子，动如脱兔，后发先至",
        )),
        "DTCF" => Some((
            "DTCF",
            "幽谷捕手",
            "炮",
            "气韵近于《梅花谱》· 后发制人流",
            "波澜不惊，明察秋毫，一网收漏着",
        )),
        "DTCM" => Some((
            "DTCM",
            "冷面狙击客",
            "士",
            "气韵近于《渊深海阔》· 铁壁反制流",
            "铁壁合围，洞若观火，精准破来锋",
        )),
        "DSRF" => Some((
            "DSRF",
            "太极推手",
            "相",
            "气韵近于《崇本堂梅花秘谱》· 柔劲化锋流",
            "以柔克刚，随势而变，云淡风轻",
        )),
        "DSRM" => Some((
            "DSRM",
            "磐石诡士",
            "相",
            "气韵近于《竹香斋象戏谱》· 韧战缠斗流",
            "外守如山，内藏机锋，久战显神威",
        )),
        "DSCF" => Some((
            "DSCF",
            "禅意守门人",
            "仕",
            "气韵近于《无双品梅花谱》· 守拙藏巧流",
            "心静如水，守拙藏巧，举重若轻",
        )),
        "DSCM" => Some((
            "DSCM",
            "不动明王",
            "帅",
            "气韵近于《竹香斋象戏谱》· 滴水不漏流",
            "不动如山，滴水不漏，寸土化千钧",
        )),
        _ => None,
    }
}

pub async fn render_share_landing_page(
    State(state): State<AppState>,
    Path(code): Path<String>,
    Query(query): Query<ShareLandingQuery>,
) -> Response {
    let snap = match msg_svc::get_share_snapshot(&state.db, &code).await {
        Ok(s) => s,
        Err(_) => {
            let html = r#"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><title>象棋X · 分享局面已过期</title><style>body{font-family:-apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;background:#181410;color:#efe8dc;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px;text-align:center}.card{background:#241e18;border:1px solid #3c3228;border-radius:16px;padding:28px;max-width:380px}a{display:inline-block;margin-top:16px;padding:10px 20px;border-radius:999px;background:#9e2623;color:#fff;text-decoration:none;font-weight:600}</style></head><body><div class="card"><h2>该分享局面不存在或已过期</h2><p style="opacity:.75;font-size:14px">让好友重新生成最新局面链接即可立即拆招。</p><a href="https://xiangqix.com">了解象棋X</a></div></body></html>"#;
            return (
                StatusCode::NOT_FOUND,
                [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                html.to_string(),
            )
                .into_response();
        }
    };

    // Reuse cached or freshly minted WeChat Mini Program sun code when credentials are configured.
    let mut wxacode_data_url = String::new();
    let cache_key = format!("wx:share_qr:{}", snap.code);
    if let Ok(Some(cached)) = state.ephemeral.get(&cache_key).await {
        if cached.starts_with("data:image/png;base64,") {
            wxacode_data_url = cached;
        }
    }
    if wxacode_data_url.is_empty() {
        let scene = format!("s_{}", snap.code);
        if let Ok(generated) = state
            .wechat
            .mint_qr_code_data_url_for_page(&scene, "pages/index/index", state.ephemeral.as_ref())
            .await
        {
            if generated.starts_with("data:image/png;base64,") {
                let _ = state.ephemeral.set_ex(&cache_key, &generated, 86_400).await;
                wxacode_data_url = generated;
            }
        }
    }

    let token_json = serde_json::to_string(&snap.token)
        .unwrap_or_else(|_| "\"\"".to_string())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");
    let wxacode_block = if !wxacode_data_url.is_empty() {
        format!(
            r#"<div class="wxbox"><img src="{wxacode_data_url}" alt="象棋X练棋助手小程序码" /><div class="wxmeta"><div class="wxtitle"><b>长按识别小程序码</b><span class="rec-tag">推荐</span></div><p>进入「象棋X练棋助手」直接续拆此局</p></div></div>"#
        )
    } else {
        String::new()
    };

    let clean_ref = msg_svc::sanitize_referral_code(query.referral_code.as_deref());

    // Dedicated Xuan-paper chess-style landing page for `XQX1_MBTI_XXXX` poster links
    if let Some((mbti_code, mbti_title, piece_char, classic_echo, verse)) =
        lookup_mbti_share_card(&snap.token)
    {
        let mbti_web_url = match clean_ref.as_deref() {
            Some(r) => format!("https://app.xiangqix.com/?mbti={mbti_code}&ref={r}"),
            None => format!("https://app.xiangqix.com/?mbti={mbti_code}"),
        };
        let mbti_wxacode_block = if !wxacode_data_url.is_empty() {
            format!(
                r#"<div class="wxbox"><img src="{wxacode_data_url}" alt="象棋X练棋助手小程序码" /><div class="wxmeta"><div class="wxtitle"><b>长按识别小程序码</b><span class="rec-tag">推荐</span></div><p>15 秒初测你的棋风，看看咱俩是「棋逢知音」还是「宿命劲敌」</p></div></div>"#
            )
        } else {
            String::new()
        };
        let seal_top = &mbti_code[0..2];
        let seal_bot = &mbti_code[2..4];
        let html = format!(
            r##"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1" />
<title>象棋X · 棋风录 · {mbti_title}</title>
<meta property="og:title" content="象棋X · 棋风录 · {mbti_title} ({mbti_code})" />
<meta property="og:description" content="{verse}。长按测测你的棋风，看看咱俩是棋逢知音还是宿命劲敌。" />
<style>
  body {{ font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Noto Serif SC",sans-serif; background:#17130f; color:#231e18; margin:0; padding:20px 14px 36px; }}
  .scroll {{ max-width:440px; margin:0 auto; background:linear-gradient(180deg,#f6f0e2 0%,#efe7d4 55%,#e8ddc5 100%); border-radius:16px; padding:22px 20px; border:1.5px solid rgba(154,102,28,.34); box-shadow:0 18px 42px rgba(0,0,0,.44); }}
  .masthead {{ display:flex; align-items:center; justify-content:space-between; border-bottom:1px solid rgba(154,102,28,.26); padding-bottom:12px; margin-bottom:20px; }}
  .brand {{ font-family:"Noto Serif SC","Songti SC",serif; font-size:17px; font-weight:700; color:#231e18; }}
  .brand-sub {{ font-size:11.5px; color:#736859; margin-top:2px; }}
  .hero {{ display:flex; align-items:center; gap:14px; }}
  .piece {{ width:64px; height:64px; border-radius:50%; flex-shrink:0; display:flex; align-items:center; justify-content:center; background:radial-gradient(circle at 32% 28%,#fbf7ed 0%,#efe5cf 72%,#dfd0b1 100%); border:2px solid rgba(130,88,26,.45); box-shadow:inset 0 0 0 4px rgba(158,38,35,.48); font-family:"Noto Serif SC","Songti SC",serif; font-size:30px; font-weight:700; color:#9e2623; }}
  .hero-main {{ min-width:0; flex:1; }}
  .title {{ font-family:"Noto Serif SC","Songti SC",serif; font-size:30px; font-weight:700; line-height:1.15; color:#201b15; margin:0; }}
  .echo {{ font-family:"Noto Serif SC","Songti SC",serif; font-size:12.5px; color:#7b541b; margin-top:6px; }}
  .seal {{ width:54px; height:54px; border-radius:8px; background:#9e2623; color:#faf6ee; flex-shrink:0; display:flex; flex-direction:column; align-items:center; justify-content:center; font-family:"JetBrains Mono",monospace; font-size:16px; font-weight:700; letter-spacing:3px; line-height:1.25; box-shadow:inset 0 0 0 2px rgba(250,246,238,.45); }}
  .verse {{ margin:22px 0; padding:14px 12px; text-align:center; border-top:1px solid rgba(154,102,28,.28); border-bottom:1px solid rgba(154,102,28,.28); font-family:"Noto Serif SC","Songti SC",serif; font-size:17px; font-weight:600; color:#5e3e13; letter-spacing:1px; }}
  .wxbox {{ display:flex; align-items:center; gap:13px; background:rgba(255,253,248,.86); border:1.5px solid rgba(186,134,48,.48); border-radius:14px; padding:12px 13px; margin-top:14px; }}
  .wxbox img {{ width:90px; height:90px; border-radius:10px; flex-shrink:0; background:#fff; }}
  .wxmeta {{ min-width:0; flex:1; }}
  .wxtitle {{ display:flex; align-items:center; gap:6px; }}
  .wxbox b {{ font-size:15px; color:#231c14; }}
  .rec-tag {{ font-size:11px; font-weight:700; color:#fff; background:#9e2623; padding:1px 7px; border-radius:999px; }}
  .wxbox p {{ margin:5px 0 0; font-size:12.5px; color:#5e5040; line-height:1.45; }}
  .cta {{ display:block; width:100%; box-sizing:border-box; margin-top:14px; padding:13px 16px; border-radius:12px; text-align:center; text-decoration:none; font-size:14.5px; font-weight:600; background:linear-gradient(135deg,#9e2623 0%,#7e1c1a 100%); color:#faf6ee; }}
  .foot {{ text-align:center; margin-top:12px; }}
  .foot a {{ font-size:12px; color:#7a6e5e; text-decoration:none; border-bottom:1px dashed rgba(122,110,94,.45); padding-bottom:1px; }}
</style>
</head>
<body>
  <div class="scroll">
    <div class="masthead">
      <div>
        <div class="brand">象棋X · 棋风录</div>
        <div class="brand-sub">好友邀你测测象棋棋风与契合度</div>
      </div>
    </div>
    <div class="hero">
      <div class="piece">{piece_char}</div>
      <div class="hero-main">
        <h1 class="title">{mbti_title}</h1>
        <div class="echo">{classic_echo}</div>
      </div>
      <div class="seal"><span>{seal_top}</span><span>{seal_bot}</span></div>
    </div>
    <div class="verse">{verse}</div>
    {mbti_wxacode_block}
    <a class="cta" href="{mbti_web_url}">网页版直接测测我的棋风</a>
    <div class="foot"><a href="https://xiangqix.com">了解象棋X桌面版 · 专业引擎复盘</a></div>
  </div>
</body>
</html>"##
        );
        return (
            StatusCode::OK,
            [
                (axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (axum::http::header::CACHE_CONTROL, "public, max-age=300"),
            ],
            html,
        )
            .into_response();
    }

    let web_url = if snap.token.starts_with("#share=") {
        match clean_ref.as_deref() {
            Some(r) => format!("https://app.xiangqix.com/?ref={r}{}", snap.token),
            None => format!("https://app.xiangqix.com/{}", snap.token),
        }
    } else if snap.token.starts_with("XQX1_") {
        match clean_ref.as_deref() {
            Some(r) => format!("https://app.xiangqix.com/?xqx={}&ref={r}", snap.token),
            None => format!("https://app.xiangqix.com/?xqx={}", snap.token),
        }
    } else {
        match clean_ref.as_deref() {
            Some(r) => format!("https://app.xiangqix.com/?ref={r}"),
            None => "https://app.xiangqix.com".to_string(),
        }
    };

    let html = format!(
        r##"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1" />
<title>象棋X · 邀君共参此局</title>
<meta property="og:title" content="象棋X · 邀君共参此局" />
<meta property="og:description" content="纹枰方寸，暗藏玄机。长按识别小程序码，从当前局面继续拆招。" />
<style>
  body {{ font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Noto Serif SC",sans-serif; background:#17130f; color:#f3eadc; margin:0; padding:18px 14px 32px; }}
  .wrap {{ max-width:440px; margin:0 auto; background:#f2ead8; color:#2b231b; border-radius:20px; padding:18px; box-shadow:0 16px 40px rgba(0,0,0,.42); }}
  .head {{ display:flex; align-items:center; gap:12px; margin-bottom:12px; }}
  .logo {{ width:44px; height:44px; flex-shrink:0; display:block; border-radius:11px; box-shadow:0 2px 8px rgba(20,19,17,.22); }}
  .head-text {{ min-width:0; flex:1; }}
  h1 {{ font-size:18px; margin:0; line-height:1.3; font-weight:700; color:#231c14; }}
  .sub {{ font-size:12px; color:#6b5d4d; margin-top:3px; line-height:1.4; }}
  /* 桌面版默认「熟宣紫檀」棋盘与棋子工艺 */
  .board-frame {{ background:linear-gradient(145deg,#342219 0%,#241711 52%,#1B110D 100%); padding:11px; border-radius:14px; margin:12px 0; box-shadow:0 10px 24px rgba(10,6,3,.36), inset 0 1px 2px rgba(207,169,82,.22), inset 0 -2px 4px rgba(0,0,0,.55); }}
  .board-wrap {{ position:relative; background:linear-gradient(160deg,#E6D2B0 0%,#DBC299 52%,#C8AA7A 100%); border-radius:6px; aspect-ratio:9/10; overflow:hidden; box-shadow:inset 0 0 18px rgba(58,43,33,.16); }}
  .board-grid {{ position:absolute; inset:0; width:100%; height:100%; display:block; pointer-events:none; }}
  .board {{ position:relative; z-index:1; display:grid; grid-template-columns:repeat(9, 1fr); grid-template-rows:repeat(10, 1fr); width:100%; height:100%; }}
  .cell {{ display:flex; align-items:center; justify-content:center; padding:2px; box-sizing:border-box; }}
  .piece {{ position:relative; width:90%; height:90%; max-width:36px; max-height:36px; display:flex; align-items:center; justify-content:center; font-family:"Noto Serif SC","Songti SC","STSong",serif; font-size:15px; font-weight:700; border-radius:50%; line-height:1; user-select:none; }}
  .piece::after {{ content:""; position:absolute; inset:2.5px; border-radius:50%; pointer-events:none; }}
  .red {{ background:radial-gradient(circle at 32% 28%,#EEDBB9 0%,#DCC094 42%,#C2A06E 78%,#9D7B4E 100%); color:#9E2D29; box-shadow:0 4px 8px -2px rgba(37,34,28,.46),0 1px 3px rgba(37,34,28,.28),inset 0 1.5px 2px rgba(247,237,216,.52),inset 0 -2.5px 5px rgba(82,52,24,.48); }}
  .red::after {{ border:1.2px solid rgba(158,45,41,.82); }}
  .blk {{ background:radial-gradient(circle at 32% 28%,#413A34 0%,#2C2622 45%,#1F1B18 80%,#161311 100%); color:#CFA952; box-shadow:0 4px 8px -2px rgba(10,6,3,.56),0 1px 3px rgba(10,6,3,.36),inset 0 1.5px 2px rgba(242,232,214,.16),inset 0 -2.5px 5px rgba(0,0,0,.58); }}
  .blk::after {{ border:1.2px solid rgba(207,169,82,.76); }}
  /* 小程序太阳码主推荐卡 */
  .wxbox {{ display:flex; align-items:center; gap:13px; background:linear-gradient(135deg,#fffdf8 0%,#f7eedc 100%); border:1.5px solid rgba(186,134,48,.52); border-radius:14px; padding:12px 13px; margin-top:12px; box-shadow:0 4px 14px rgba(138,98,32,.10); }}
  .wxbox img {{ width:90px; height:90px; border-radius:10px; flex-shrink:0; background:#fff; }}
  .wxmeta {{ min-width:0; flex:1; }}
  .wxtitle {{ display:flex; align-items:center; gap:6px; flex-wrap:wrap; }}
  .wxbox b {{ font-size:15px; color:#231c14; }}
  .rec-tag {{ font-size:11px; font-weight:700; color:#fff; background:#9e2623; padding:1px 7px; border-radius:999px; line-height:1.5; }}
  .wxbox p {{ margin:5px 0 0; font-size:12.5px; color:#5e5040; line-height:1.45; }}
  /* 操作按钮：桌面版下载突出，口令次之，网页版低调收底 */
  .btns {{ display:flex; flex-direction:column; gap:8px; margin-top:12px; }}
  button, a.btn {{ width:100%; box-sizing:border-box; padding:12px 14px; border-radius:12px; font-size:14px; font-weight:600; text-align:center; text-decoration:none; border:none; cursor:pointer; display:block; }}
  .desktop-cta {{ background:linear-gradient(135deg,#241c15 0%,#14110e 100%); color:#f0d184; border:1px solid rgba(212,161,72,.45); box-shadow:0 4px 12px rgba(20,17,14,.22); }}
  .sec {{ background:#e4d7be; color:#2b231b; }}
  .toast {{ font-size:12px; color:#15803d; text-align:center; min-height:16px; margin-top:6px; }}
  .web-quiet {{ text-align:center; margin-top:6px; }}
  .web-quiet a {{ font-size:12px; color:#8a7c69; text-decoration:none; border-bottom:1px dashed rgba(138,124,105,.45); padding-bottom:1px; }}
</style>
</head>
<body>
  <div class="wrap">
    <div class="head">
      <svg class="logo" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" aria-label="象棋X">
        <defs>
          <linearGradient id="xqGoldRing" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stop-color="#F2D28B" />
            <stop offset="50%" stop-color="#D4A148" />
            <stop offset="100%" stop-color="#9A7026" />
          </linearGradient>
          <linearGradient id="xqSeal" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stop-color="#E55346" />
            <stop offset="100%" stop-color="#A82820" />
          </linearGradient>
          <clipPath id="xqSquircle"><rect x="2" y="2" width="60" height="60" rx="14" /></clipPath>
        </defs>
        <rect x="2" y="2" width="60" height="60" rx="14" fill="#141311" stroke="rgba(212,161,72,0.32)" stroke-width="1.5" />
        <g clip-path="url(#xqSquircle)">
          <rect x="9" y="9" width="46" height="46" rx="4" fill="none" stroke="#D4A148" stroke-width="1.15" stroke-opacity="0.28" />
          <g stroke="#D4A148" stroke-width="0.9" stroke-opacity="0.22">
            <line x1="20.5" y1="9" x2="20.5" y2="55" /><line x1="32" y1="9" x2="32" y2="55" /><line x1="43.5" y1="9" x2="43.5" y2="55" />
            <line x1="9" y1="20.5" x2="55" y2="20.5" /><line x1="9" y1="32" x2="55" y2="32" /><line x1="9" y1="43.5" x2="55" y2="43.5" />
          </g>
          <g stroke="#D4A148" stroke-width="1.15" stroke-opacity="0.36">
            <line x1="9" y1="9" x2="55" y2="55" /><line x1="55" y1="9" x2="9" y2="55" />
            <line x1="20.5" y1="9" x2="43.5" y2="20.5" /><line x1="43.5" y1="9" x2="20.5" y2="20.5" />
            <line x1="20.5" y1="43.5" x2="43.5" y2="55" /><line x1="43.5" y1="43.5" x2="20.5" y2="55" />
          </g>
        </g>
        <circle cx="32" cy="32" r="20.5" fill="#141311" fill-opacity="0.94" stroke="url(#xqGoldRing)" stroke-width="2.1" />
        <circle cx="32" cy="32" r="17.2" fill="none" stroke="#D4A148" stroke-width="0.7" stroke-opacity="0.34" />
        <text x="32" y="41.5" text-anchor="middle" fill="#F4EFE6" font-family="'PingFang SC','Noto Serif SC',sans-serif" font-size="27.5" font-weight="800">象</text>
        <rect x="46.2" y="46.2" width="9.6" height="9.6" rx="2.4" fill="#141311" />
        <rect x="47.5" y="47.5" width="7" height="7" rx="1.5" fill="url(#xqSeal)" />
      </svg>
      <div class="head-text">
        <h1 id="title">一方雅案 · 邀君共参</h1>
        <div class="sub" id="sub">纹枰方寸，暗藏玄机，落子见真章</div>
      </div>
    </div>
    <div class="board-frame">
      <div class="board-wrap">
        <svg class="board-grid" viewBox="0 0 900 1000" preserveAspectRatio="none" aria-hidden="true">
          <rect x="36" y="36" width="828" height="928" fill="none" stroke="#2B221C" stroke-opacity="0.82" stroke-width="4.5" />
          <g stroke="#2B221C" stroke-opacity="0.74" stroke-width="2.2">
            <line x1="50" y1="50" x2="850" y2="50" /><line x1="50" y1="150" x2="850" y2="150" />
            <line x1="50" y1="250" x2="850" y2="250" /><line x1="50" y1="350" x2="850" y2="350" />
            <line x1="50" y1="450" x2="850" y2="450" /><line x1="50" y1="550" x2="850" y2="550" />
            <line x1="50" y1="650" x2="850" y2="650" /><line x1="50" y1="750" x2="850" y2="750" />
            <line x1="50" y1="850" x2="850" y2="850" /><line x1="50" y1="950" x2="850" y2="950" />
            <line x1="50" y1="50" x2="50" y2="950" /><line x1="850" y1="50" x2="850" y2="950" />
            <line x1="150" y1="50" x2="150" y2="450" /><line x1="150" y1="550" x2="150" y2="950" />
            <line x1="250" y1="50" x2="250" y2="450" /><line x1="250" y1="550" x2="250" y2="950" />
            <line x1="350" y1="50" x2="350" y2="450" /><line x1="350" y1="550" x2="350" y2="950" />
            <line x1="450" y1="50" x2="450" y2="450" /><line x1="450" y1="550" x2="450" y2="950" />
            <line x1="550" y1="50" x2="550" y2="450" /><line x1="550" y1="550" x2="550" y2="950" />
            <line x1="650" y1="50" x2="650" y2="450" /><line x1="650" y1="550" x2="650" y2="950" />
            <line x1="750" y1="50" x2="750" y2="450" /><line x1="750" y1="550" x2="750" y2="950" />
            <line x1="350" y1="50" x2="550" y2="250" /><line x1="550" y1="50" x2="350" y2="250" />
            <line x1="350" y1="750" x2="550" y2="950" /><line x1="550" y1="750" x2="350" y2="950" />
          </g>
          <g id="star-marks" fill="none" stroke="#2B221C" stroke-opacity="0.72" stroke-width="2.2"></g>
          <text x="240" y="516" text-anchor="middle" fill="#3A2B21" fill-opacity="0.76" font-family="'Noto Serif SC','Songti SC',serif" font-size="44" font-weight="600" letter-spacing="18">楚河</text>
          <text x="660" y="516" text-anchor="middle" fill="#3A2B21" fill-opacity="0.76" font-family="'Noto Serif SC','Songti SC',serif" font-size="44" font-weight="600" letter-spacing="18">漢界</text>
        </svg>
        <div class="board" id="board"></div>
      </div>
    </div>
    {wxacode_block}
    <div class="btns">
      <a class="btn desktop-cta" href="https://xiangqix.com">了解象棋X桌面版 · 专业引擎复盘</a>
      <button class="sec" onclick="copyToken()">复制棋局口令</button>
    </div>
    <div class="toast" id="toast"></div>
    <div class="web-quiet"><a href="{web_url}">也可在网页版中打开</a></div>
  </div>
<script>
const TOKEN = {token_json};
const PIECE_MAP = {{K:'帥',A:'仕',B:'相',N:'傌',R:'俥',C:'炮',P:'兵',k:'將',a:'士',b:'象',n:'馬',r:'車',c:'砲',p:'卒'}};
const GENERIC_TITLES = new Set(['导入 PGN 棋谱','导入PGN棋谱','桌面端导入','自建棋局','分享续拆棋局','本地对局','未命名对局','桌面打谱','新建对局','棋局推演']);
function renderStarMarks() {{
  const pts = [[2,1],[2,7],[7,1],[7,7],[3,0],[3,2],[3,4],[3,6],[3,8],[6,0],[6,2],[6,4],[6,6],[6,8]];
  const g = document.getElementById('star-marks');
  if (!g) return;
  let d = '';
  const gap = 8, len = 14;
  for (const [r, c] of pts) {{
    const x = 50 + c * 100, y = 50 + r * 100;
    if (c > 0) {{
      d += 'M' + (x - gap - len) + ' ' + (y - gap) + 'H' + (x - gap) + 'V' + (y - gap - len);
      d += 'M' + (x - gap - len) + ' ' + (y + gap) + 'H' + (x - gap) + 'V' + (y + gap + len);
    }}
    if (c < 8) {{
      d += 'M' + (x + gap + len) + ' ' + (y - gap) + 'H' + (x + gap) + 'V' + (y - gap - len);
      d += 'M' + (x + gap + len) + ' ' + (y + gap) + 'H' + (x + gap) + 'V' + (y + gap + len);
    }}
  }}
  g.innerHTML = '<path d="' + d + '" />';
}}
function decodePayload(tok) {{
  try {{
    const raw = tok.startsWith('XQX1_')
      ? tok.slice(5)
      : tok.startsWith('#share=')
        ? tok.slice(7)
        : tok.startsWith('share=')
          ? tok.slice(6)
          : tok;
    const b64 = raw.replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
    const bin = atob(pad);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return JSON.parse(new TextDecoder().decode(bytes));
  }} catch {{ return null; }}
}}
function parseFenGrid(fen) {{
  const rows = (fen || 'rnbakabnr/9/1c5c1/p1p1p1p1p/9/9/P1P1P1P1P/1C5C1/9/RNBAKABNR').split(' ')[0].split('/');
  const grid = Array.from({{ length: 10 }}, () => Array(9).fill(''));
  for (let r = 0; r < 10; r++) {{
    let c = 0;
    for (const ch of (rows[r] || '9')) {{
      if (ch >= '1' && ch <= '9') c += Number(ch);
      else if (PIECE_MAP[ch] && c < 9) grid[r][c++] = ch;
    }}
  }}
  return grid;
}}
function renderBoard(payload) {{
  const grid = parseFenGrid(payload && (payload.f || payload.bf));
  if (payload && Array.isArray(payload.m) && payload.m.length > 0) {{
    const limit = typeof payload.p === 'number' ? Math.max(0, Math.min(payload.m.length, payload.p)) : payload.m.length;
    for (let i = 0; i < limit; i++) {{
      const mv = payload.m[i];
      if (Array.isArray(mv) && mv.length >= 4) {{
        const [fr, fc, tr, tc] = mv;
        if (fr >= 0 && fr < 10 && fc >= 0 && fc < 9 && tr >= 0 && tr < 10 && tc >= 0 && tc < 9) {{
          grid[tr][tc] = grid[fr][fc];
          grid[fr][fc] = '';
        }}
      }}
    }}
  }}
  const flipped = Boolean(payload && payload.fl === 1);
  const el = document.getElementById('board');
  let html = '';
  for (let dr = 0; dr < 10; dr++) {{
    for (let dc = 0; dc < 9; dc++) {{
      const r = flipped ? 9 - dr : dr;
      const c = flipped ? 8 - dc : dc;
      const ch = grid[r][c];
      if (!ch) {{
        html += '<div class="cell"></div>';
      }} else {{
        const cls = ch === ch.toUpperCase() ? 'red' : 'blk';
        html += '<div class="cell"><span class="piece ' + cls + '">' + PIECE_MAP[ch] + '</span></div>';
      }}
    }}
  }}
  el.innerHTML = html;
}}
renderStarMarks();
const data = decodePayload(TOKEN);
if (data) {{
  const cleanTitle = (s) => (typeof s === 'string' && s.trim() && !GENERIC_TITLES.has(s.trim()) ? s.trim() : '');
  const titleText = cleanTitle(data.t) || cleanTitle(data.o) || cleanTitle(data.e) || (data.r && data.b ? (data.r + ' vs ' + data.b) : '');
  const ply = typeof data.p === 'number' && data.p > 0 ? data.p : 0;
  if (titleText) {{
    document.getElementById('title').textContent = titleText;
  }} else if (ply > 0) {{
    document.getElementById('title').textContent = '第 ' + ply + ' 手 · 邀君共参';
  }}
  if (ply > 0) {{
    document.getElementById('sub').textContent = '第 ' + ply + ' 手关键局面 · 纹枰方寸，落子见真章';
  }}
  renderBoard(data);
}} else {{
  renderBoard(null);
}}
async function copyToken() {{
  try {{
    await navigator.clipboard.writeText(TOKEN);
    document.getElementById('toast').textContent = '已复制口令，打开「象棋X练棋助手」或桌面版即可自动入局';
  }} catch {{
    prompt('请长按复制下方棋局口令：', TOKEN);
  }}
}}
</script>
</body>
</html>"##
    );

    (
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (axum::http::header::CACHE_CONTROL, "public, max-age=300"),
        ],
        html,
    )
        .into_response()
}
