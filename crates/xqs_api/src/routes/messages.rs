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

/// Mobile-first server-rendered share landing page (`GET /s/{code}`).
/// Lets anyone scanning a square QR or tapping a short link view the chessboard immediately,
/// long-press the WeChat Mini Program sun code, or copy the `XQX1_` command in one tap.
#[derive(Debug, Default, serde::Deserialize)]
pub struct ShareLandingQuery {
    #[serde(rename = "ref")]
    pub referral_code: Option<String>,
}

pub async fn render_share_landing_page(
    State(state): State<AppState>,
    Path(code): Path<String>,
    Query(query): Query<ShareLandingQuery>,
) -> Response {
    let snap = match msg_svc::get_share_snapshot(&state.db, &code).await {
        Ok(s) => s,
        Err(_) => {
            let html = r#"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><title>象棋X · 分享局面已过期</title><style>body{font-family:-apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;background:#181410;color:#efe8dc;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px;text-align:center}.card{background:#241e18;border:1px solid #3c3228;border-radius:16px;padding:28px;max-width:380px}a{display:inline-block;margin-top:16px;padding:10px 20px;border-radius:999px;background:#9e2623;color:#fff;text-decoration:none;font-weight:600}</style></head><body><div class="card"><h2>该分享局面不存在或已过期</h2><p style="opacity:.75;font-size:14px">让好友重新生成最新局面链接即可立即拆招。</p><a href="https://xiangqix.com">前往象棋X官网</a></div></body></html>"#;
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
            r#"<div class="wxbox"><img src="{wxacode_data_url}" alt="微信小程序码" /><div><b>微信长按识别小程序码</b><p>直接进入象棋X小程序复刻此局</p></div></div>"#
        )
    } else {
        String::new()
    };

    let clean_ref = msg_svc::sanitize_referral_code(query.referral_code.as_deref());
    let web_open_btn = if snap.token.starts_with("#share=") {
        let web_url = match clean_ref.as_deref() {
            Some(r) => format!("https://app.xiangqix.com/?ref={r}{}", snap.token),
            None => format!("https://app.xiangqix.com/{}", snap.token),
        };
        format!(r#"<a class="btn sec" href="{web_url}">在网页版中直接互动续拆</a>"#)
    } else {
        String::new()
    };

    let html = format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1" />
<title>象棋X · 好友发来一局残局挑战</title>
<meta property="og:title" content="象棋X · 好友发来一局残局挑战" />
<meta property="og:description" content="点开查看当前棋盘局面，复制口令或扫码立即复刻拆招。" />
<style>
  body {{ font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Noto Serif SC",sans-serif; background:#17130f; color:#f3eadc; margin:0; padding:18px 14px 36px; }}
  .wrap {{ max-width:440px; margin:0 auto; background:#f2ead8; color:#2b231b; border-radius:20px; padding:18px; box-shadow:0 16px 40px rgba(0,0,0,.4); }}
  .head {{ display:flex; align-items:center; gap:10px; margin-bottom:12px; }}
  .logo {{ width:40px; height:40px; border-radius:10px; background:#9e2623; color:#faf4e8; display:flex; align-items:center; justify-content:center; font-size:22px; font-weight:700; flex-shrink:0; }}
  h1 {{ font-size:18px; margin:0; line-height:1.25; }}
  .sub {{ font-size:12px; color:#6b5d4d; margin-top:3px; }}
  .board-frame {{ background:#3a2417; padding:10px; border-radius:12px; margin:12px 0; }}
  .board {{ display:grid; grid-template-columns:repeat(9, 1fr); gap:2px; background:#dfc392; padding:6px; border-radius:6px; aspect-ratio:9/10; }}
  .cell {{ display:flex; align-items:center; justify-content:center; font-size:14px; font-weight:700; border-radius:50%; aspect-ratio:1/1; }}
  .red {{ background:#fcf5e6; color:#b3211e; border:1.5px solid #b3211e; }}
  .blk {{ background:#26211d; color:#fcebc8; border:1.5px solid #756553; }}
  .wxbox {{ display:flex; align-items:center; gap:12px; background:#fbf6ea; border:1px solid #dfd2b9; border-radius:12px; padding:10px; margin-top:12px; }}
  .wxbox img {{ width:88px; height:88px; border-radius:8px; flex-shrink:0; }}
  .wxbox p {{ margin:4px 0 0; font-size:12px; color:#6b5d4d; }}
  .btns {{ display:flex; flex-direction:column; gap:8px; margin-top:14px; }}
  button, a.btn {{ width:100%; box-sizing:border-box; padding:12px; border-radius:12px; font-size:14px; font-weight:600; text-align:center; text-decoration:none; border:none; cursor:pointer; }}
  .primary {{ background:#9e2623; color:#fff; }}
  .sec {{ background:#e4d7be; color:#2b231b; }}
  .toast {{ font-size:12px; color:#15803d; text-align:center; min-height:18px; margin-top:6px; }}
</style>
</head>
<body>
  <div class="wrap">
    <div class="head">
      <div class="logo">象</div>
      <div>
        <h1 id="title">象棋X · 残局拆招挑战</h1>
        <div class="sub" id="sub">复制口令后打开象棋X小程序 / App / 桌面版即可复刻此局</div>
      </div>
    </div>
    <div class="board-frame"><div class="board" id="board"></div></div>
    {wxacode_block}
    <div class="btns">
      <button class="primary" onclick="copyToken()">一键复制棋局口令（在象棋X中打开）</button>
      {web_open_btn}
      <a class="btn sec" href="https://xiangqix.com">了解 / 下载象棋X</a>
    </div>
    <div class="toast" id="toast"></div>
  </div>
<script>
const TOKEN = {token_json};
const PIECE_MAP = {{K:'帥',A:'仕',B:'相',N:'傌',R:'俥',C:'炮',P:'兵',k:'將',a:'士',b:'象',n:'馬',r:'車',c:'砲',p:'卒'}};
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
function renderFen(fen) {{
  const rows = (fen || 'rnbakabnr/9/1c5c1/p1p1p1p1p/9/9/P1P1P1P1P/1C5C1/9/RNBAKABNR').split(' ')[0].split('/');
  const el = document.getElementById('board');
  let html = '';
  for (let r = 0; r < 10; r++) {{
    const row = rows[r] || '9';
    for (const ch of row) {{
      if (ch >= '1' && ch <= '9') {{
        for (let k = 0; k < Number(ch); k++) html += '<div class="cell"></div>';
      }} else {{
        const label = PIECE_MAP[ch];
        if (!label) continue;
        const cls = ch === ch.toUpperCase() ? 'red' : 'blk';
        html += '<div class="cell ' + cls + '">' + label + '</div>';
      }}
    }}
  }}
  el.innerHTML = html;
}}
const data = decodePayload(TOKEN);
if (data) {{
  const titleText = data.t || data.o || data.e || (data.r && data.b ? (data.r + ' vs ' + data.b) : '');
  if (titleText) document.getElementById('title').textContent = titleText;
  renderFen(data.f || data.bf);
}} else {{
  renderFen();
}}
async function copyToken() {{
  try {{
    await navigator.clipboard.writeText(TOKEN);
    document.getElementById('toast').textContent = '已复制口令！打开象棋X小程序/App/桌面版即可自动识别入局';
  }} catch {{
    prompt('请长按复制下方棋局口令：', TOKEN);
  }}
}}
</script>
</body>
</html>"#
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
