//! `/v1/download/{key}` — OSS 内网流式转发下载。
//!
//! 客户端访问此接口时，xiangqix-server 通过 OSS **内网 endpoint** 拉取文件，
//! 再流式转发给客户端。这样 OSS 只产生内网下行流量（免费/极低），
//! 公网下行流量走 ECS 公网带宽（通常更便宜或已包月）。

use std::pin::Pin;
use std::task::{Context, Poll};

use axum::body::{Body, Bytes};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header::{
    ACCEPT_RANGES, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG,
    LAST_MODIFIED, RANGE, REFERER, USER_AGENT,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::stream::{Stream, StreamExt};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use xq_sync_proto::ProblemDetails;

use crate::ephemeral::EphemeralStore;
use crate::error::ApiError;
use crate::routes::auth::{extract_client_ip, ClientPeer};
use crate::routes::download_channel::{build_cdn_redirect, DownloadChannel};
use crate::state::AppState;

/// 同 IP+文件去重窗口（秒）：覆盖失败重试与 CDN 302 后的重复请求，合并为一次下载计数。
const DOWNLOAD_DEDUPE_TTL_SEC: u64 = 600;
/// 可选的回退通道请求头：`X-Download-Fallback: ecs` 时跳过 CDN 302，走 ECS 直连流式。
const DOWNLOAD_FALLBACK_HEADER: &str = "x-download-fallback";
/// 单 IP 每分钟最大下载请求数（防止恶意刷统计与带宽滥用）。
const DOWNLOAD_RATE_LIMIT_PER_MIN: i64 = 120;
const DOWNLOAD_RATE_LIMIT_WINDOW_SEC: u64 = 60;
/// CDN 跳转前对象存在性校验结果缓存（秒），防止伪造不存在的 key 污染下载统计。
const CDN_EXISTS_CACHE_TTL_SEC: u64 = 300;

/// 路由到独立分发桶（`XQS_OSS_DIST_BUCKET`，默认 `xiangqix-dist`）的 object 前缀。
/// 未配置分发桶时回落到主桶（`XQS_OSS_BUCKET`）。
const DIST_BUCKET_PREFIXES: &[&str] = &["xqnn/"];

/// 允许通过 `/v1/download/{*key}` 访问的公开对象前缀白名单（防止读取桶内其他对象）。
/// `assets/` 存放公开分发的加密引擎资产（`.xqpack`）与资产清单（`manifest.json`），
/// 客户端按 `engine-net.json` 钉扎的 SHA-256 校验后使用，必须可经代理下载。
const ALLOWED_KEY_PREFIXES: &[&str] = &["dl/", "xqnn/", "models/", "assets/"];
/// `latest.json` 是 tauri-plugin-updater 的唯一 endpoint（`tauri.conf.json`），
/// 与 `version.json` 一样放在 OSS 桶根，必须经代理可读，否则一键更新 400。
const ALLOWED_EXACT_KEYS: &[&str] = &["version.json", "latest.json"];

#[derive(Debug, Default, Deserialize)]
pub struct DownloadQuery {
    /// 可选：传 `ecs` 时跳过 CDN 302，强制走 ECS 内网代理直连（供客户端失败回退使用）。
    pub fallback: Option<String>,
}

fn wants_ecs_fallback(query: &DownloadQuery, headers: &HeaderMap) -> bool {
    let query_ecs = query
        .fallback
        .as_deref()
        .map(|v| v.trim().eq_ignore_ascii_case("ecs"))
        .unwrap_or(false);
    if query_ecs {
        return true;
    }
    headers
        .get(DOWNLOAD_FALLBACK_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().eq_ignore_ascii_case("ecs"))
        .unwrap_or(false)
}

/// 下载单个 OSS 对象：`GET|HEAD /v1/download/{*key}`。
///
/// `key` 是对象在 bucket 中的完整路径（不含 bucket 名），如
/// `dl/1.2.3/XiangqiX-1.2.3-universal.dmg`。
/// GET 支持转发 Range 头实现断点续传；HEAD 供下载预检（仅返回元信息）。
#[utoipa::path(
    get,
    path = "/v1/download/{key}",
    tag = "Download",
    params(
        (
            "key" = String,
            Path,
            description = "OSS object key（不含 bucket），如 dl/1.2.3/XiangqiX-1.2.3-universal.dmg"
        ),
        (
            "fallback" = Option<String>,
            Query,
            description = "可选：传 ecs 时跳过 CDN 302，强制走 ECS 内网代理直连"
        )
    ),
    responses(
        (status = 200, description = "安装包字节流"),
        (status = 206, description = "Range 部分内容（断点续传）"),
        (status = 400, description = "object key 非法", body = ProblemDetails),
        (status = 404, description = "对象不存在", body = ProblemDetails),
        (status = 416, description = "Range 范围无效", body = ProblemDetails),
        (status = 503, description = "OSS 内网下载未配置", body = ProblemDetails)
    )
)]
pub async fn download_file(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    ClientPeer(peer): ClientPeer,
    Query(query): Query<DownloadQuery>,
    AxumPath(key): AxumPath<String>,
) -> Result<Response, ApiError> {
    // 1. 路径安全校验（含前缀白名单）
    validate_key(&key)?;

    let client_ip = extract_client_ip(&headers, state.config.trust_proxy, peer);
    let ip_hash = compute_ip_hash(&client_ip, state.config.jwt_private_key_hex.as_deref());

    // 1.2 单 IP 限流（每分钟上限，防止刷榜与带宽滥用）
    let rl_key = format!("dl:rl:{ip_hash}");
    if let Ok(cnt) = state
        .ephemeral
        .incr_with_ttl(&rl_key, DOWNLOAD_RATE_LIMIT_WINDOW_SEC)
        .await
    {
        if cnt > DOWNLOAD_RATE_LIMIT_PER_MIN {
            return Err(ApiError::too_many_requests(
                "download_rate_limited",
                "下载请求过于频繁，请稍后再试",
            ));
        }
    }

    // 1.5 下载通道切换：cdn 模式命中白名单则 302 跳 CDN（HEAD 同样跳，让预检也落到 CDN）。
    //     若客户端显式请求回退 ECS（?fallback=ecs 或 X-Download-Fallback: ecs），跳过 CDN 302。
    let ecs_fallback = wants_ecs_fallback(&query, &headers);
    let channel = DownloadChannel::load(&state).await;
    if !ecs_fallback && channel.cdn_enabled() && channel.validate_redirect_target(&key).is_some() {
        // 若配置了 OSS 内网客户端，先走缓存/HEAD 确认对象存在，防止伪造路径污染统计
        if let Some(oss) = state.oss.as_ref() {
            if !verify_cdn_object_exists(&state, oss, &key).await? {
                return Err(ApiError::not_found(
                    "oss_object_not_found",
                    "文件不存在或已下线",
                ));
            }
        }
        tracing::info!(oss_key = %key, method = %method, mode = "cdn", "download redirect");
        if method == Method::GET {
            // cdn 跳转也记一次（source=cdn），10 分钟窗口去重，通道用量可与 ecs 比对
            record_download_event_cdn(state.clone(), key.clone(), &headers, ip_hash);
        }
        return build_cdn_redirect(&channel, &key);
        // 白名单未命中：不跳转，回落到 ecs 流式（若 OSS 已配置），保持老对象可下载
    }

    // 2. 确认 OSS 客户端可用（分发桶前缀优先走 XQS_OSS_DIST_BUCKET，未配置时回落主桶）
    let oss = if is_dist_bucket_key(&key) {
        state.oss_dist.as_ref().or(state.oss.as_ref())
    } else {
        state.oss.as_ref()
    }
    .ok_or_else(|| {
        ApiError::service_unavailable("oss_not_configured", "OSS 内网下载未配置，请联系管理员")
    })?;

    // 3. Range 透传（断点续传）。OSS v1 签名不覆盖 Range，无需参与签名。
    let range = headers.get(RANGE).and_then(|v| v.to_str().ok());

    // 4. 从 OSS 拉取（内网）：HEAD 预检走 head_object，避免触发完整 GET 流
    let oss_resp = if method == Method::HEAD {
        oss.head_object(&key, range).await
    } else {
        oss.get_object(&key, range).await
    }
    .map_err(|e| ApiError::internal(format!("oss request network: {e}")))?;

    let oss_status = oss_resp.status();
    match oss_status.as_u16() {
        200 | 206 => {
            // 官网桶开启静态站点后，不存在的 key 会返回 200 + index.html（而非 404 XML）。
            // 下载接口不能把 index.html 当成安装包/清单/权重转发给客户端，统一改写为 404。
            let fallback_ct = oss_resp
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok());
            if is_website_html_fallback(&key, fallback_ct) {
                tracing::warn!(
                    oss_bucket = oss.bucket(),
                    oss_key = %key,
                    "oss missing object fell back to website html, returning 404"
                );
                return Err(ApiError::not_found(
                    "oss_object_not_found",
                    "文件不存在或已下线",
                ));
            }
        }
        404 => {
            tracing::warn!(oss_bucket = oss.bucket(), oss_key = %key, "oss object not found");
            return Err(ApiError::not_found(
                "oss_object_not_found",
                "文件不存在或已下线",
            ));
        }
        403 => {
            tracing::warn!(oss_key = %key, "oss access denied");
            return Err(ApiError::forbidden("oss_access_denied", "无权访问该对象"));
        }
        416 => {
            return Err(ApiError::new(
                StatusCode::RANGE_NOT_SATISFIABLE,
                "https://xiangqix.com/errors/range-not-satisfiable",
                "Range Not Satisfiable",
                "invalid_range",
                Some("请求的文件范围无效".to_string()),
            ));
        }
        other => {
            tracing::warn!(oss_key = %key, oss_status = other, "oss request failed");
            return Err(ApiError::internal(format!("oss returned {other}")));
        }
    }

    // 5. 构造客户端响应头（透传 OSS 元信息）
    let source_headers = oss_resp.headers();
    let content_length = source_headers.get(CONTENT_LENGTH).cloned();
    let expected_len = content_length
        .as_ref()
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    let last_modified = source_headers.get(LAST_MODIFIED).cloned();
    let etag = source_headers.get(ETAG).cloned();
    let accept_ranges = source_headers.get(ACCEPT_RANGES).cloned();
    let content_range = source_headers.get(CONTENT_RANGE).cloned();
    let content_type = source_headers
        .get(CONTENT_TYPE)
        .cloned()
        .unwrap_or_else(|| HeaderValue::from_static(infer_mime(&key)));

    let raw_filename = key.rsplit('/').next().unwrap_or("download");
    let safe_filename = sanitize_disposition_filename(raw_filename);
    let disposition_value = format!(
        "attachment; filename=\"{}\"; filename*=UTF-8''{}",
        safe_filename,
        urlencode(&safe_filename),
    );
    let disposition = HeaderValue::from_str(&disposition_value)
        .unwrap_or_else(|_| HeaderValue::from_static("attachment"));

    let mut out_headers = HeaderMap::new();
    out_headers.insert(CONTENT_TYPE, content_type);
    if let Some(cl) = content_length {
        out_headers.insert(CONTENT_LENGTH, cl);
    }
    if let Some(lm) = last_modified {
        out_headers.insert(LAST_MODIFIED, lm);
    }
    if let Some(e) = etag {
        out_headers.insert(ETAG, e);
    }
    if let Some(ar) = accept_ranges {
        out_headers.insert(ACCEPT_RANGES, ar);
    }
    if let Some(cr) = content_range {
        out_headers.insert(CONTENT_RANGE, cr);
    }
    out_headers.insert(CONTENT_DISPOSITION, disposition);

    // 6. 响应 body：HEAD 只回元信息；GET 流式转发
    //    OSS 中途读错时必须让流报错终止连接，而不是静默截断 —
    //    否则客户端会把不完整的安装包当成下载成功。
    if method == Method::HEAD {
        return Ok((oss_status, out_headers, Body::empty()).into_response());
    }

    tracing::info!(
        oss_key = %key,
        method = %method,
        mode = "ecs",
        fallback = ecs_fallback,
        status = oss_status.as_u16(),
        content_length = expected_len,
        "download stream start"
    );

    // 4.5 下载统计：仅 GET 且回源 200，并且流完整传输结束（未出错且达到 Content-Length）
    //     后才记一次，避免中断/失败下载污染统计。HEAD 预检与 206 断点续传不重复计数。
    let on_complete: Option<Box<dyn FnOnce() + Send>> = if oss_status == StatusCode::OK {
        let ua = headers
            .get(USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.chars().take(256).collect::<String>());
        let referer = headers
            .get(REFERER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let state_cb = state.clone();
        let key_cb = key.clone();
        Some(Box::new(move || {
            record_download_event(state_cb, key_cb, ua, referer, ip_hash);
        }))
    } else {
        None
    };

    let raw_stream = oss_resp
        .bytes_stream()
        .map(|r| r.map_err(|e| std::io::Error::other(format!("oss stream read error: {e}"))));
    let tracked = DownloadTrackingStream::new(Box::pin(raw_stream), key, expected_len, on_complete);
    let body = Body::from_stream(tracked);

    Ok((oss_status, out_headers, body).into_response())
}

/// 该 key 是否应优先从分发桶（`xiangqix-dist`）读取。
fn is_dist_bucket_key(key: &str) -> bool {
    DIST_BUCKET_PREFIXES
        .iter()
        .any(|prefix| key.starts_with(prefix))
}

/// 判断 OSS 响应是否其实是官网桶静态站点的 index.html fallback。
///
/// 非 HTML 对象却返回 `text/html` 时，说明该 key 在 bucket 中并不存在。
fn is_website_html_fallback(key: &str, content_type: Option<&str>) -> bool {
    let ext = key
        .rsplit('.')
        .next()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(ext.as_str(), "html" | "htm") {
        return false;
    }
    let normalized = content_type
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    normalized == "text/html" || normalized == "application/xhtml+xml"
}

/// 校验 OSS object key 安全性：拒绝 `..`、控制字符、反斜杠，并强制命中公开前缀白名单。
fn validate_key(key: &str) -> Result<(), ApiError> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return Err(ApiError::bad_request("empty_key", "object key 不能为空"));
    }
    if trimmed.starts_with('/')
        || trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(ApiError::bad_request(
            "invalid_key",
            "object key 含非法字符",
        ));
    }
    // 拒绝任何 `..` 或 `.` 目录穿越片段
    for segment in trimmed.split('/') {
        if segment == ".." || segment == "." {
            return Err(ApiError::bad_request(
                "invalid_key",
                "object key 含非法路径片段",
            ));
        }
    }
    let allowed = ALLOWED_EXACT_KEYS.contains(&trimmed)
        || ALLOWED_KEY_PREFIXES
            .iter()
            .any(|prefix| trimmed.starts_with(prefix));
    if !allowed {
        return Err(ApiError::bad_request(
            "invalid_key_prefix",
            "仅允许下载公开分发目录中的对象",
        ));
    }
    Ok(())
}

fn sanitize_disposition_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| !matches!(c, '"' | '\\' | ';' | '\r' | '\n') && !c.is_control())
        .collect();
    if cleaned.is_empty() {
        "download".to_string()
    } else {
        cleaned
    }
}

fn compute_ip_hash(ip: &str, secret_opt: Option<&str>) -> String {
    let salt = secret_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("xiangqix-download-ip-salt-v1");
    let mut mac =
        Hmac::<Sha256>::new_from_slice(salt.as_bytes()).expect("HMAC accepts any key size");
    mac.update(b"dl-ip:");
    mac.update(ip.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

async fn verify_cdn_object_exists(
    state: &AppState,
    oss: &crate::providers::oss::OssClient,
    key: &str,
) -> Result<bool, ApiError> {
    let cache_key = format!("dl:exists:{key}");
    if let Ok(Some(val)) = state.ephemeral.get(&cache_key).await {
        return Ok(val == "1");
    }
    let resp = oss
        .head_object(key, None)
        .await
        .map_err(|e| ApiError::internal(format!("oss head check network: {e}")))?;
    let status = resp.status().as_u16();
    let ct = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let exists = (status == 200 || status == 206) && !is_website_html_fallback(key, ct);
    let _ = state
        .ephemeral
        .set_ex(
            &cache_key,
            if exists { "1" } else { "0" },
            CDN_EXISTS_CACHE_TTL_SEC,
        )
        .await;
    Ok(exists)
}

/// 根据文件扩展名推断 MIME type。
fn infer_mime(key: &str) -> &'static str {
    let ext = key
        .rsplit('.')
        .next()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "dmg" => "application/x-apple-diskimage",
        "pkg" => "application/x-xar",
        "apk" => "application/vnd.android.package-archive",
        "ipa" => "application/octet-stream",
        "msi" => "application/x-msdownload",
        "exe" => "application/octet-stream",
        "zip" => "application/zip",
        "gz" | "tgz" => "application/gzip",
        "tar" => "application/x-tar",
        "appimage" => "application/x-executable",
        "7z" => "application/x-7z-compressed",
        "deb" => "application/vnd.debian.binary-package",
        "rpm" => "application/x-redhat-package-manager",
        "json" => "application/json; charset=utf-8",
        "yml" | "yaml" => "application/yaml",
        _ => "application/octet-stream",
    }
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

type TrackedInnerStream = Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>>;

/// 包装 OSS 转发流：仅在流无错误到达 EOF 且满足 expected_len 时触发 `on_complete`，
/// 中断或读取出错时记录 warn 日志且不计数。
struct DownloadTrackingStream {
    inner: TrackedInnerStream,
    oss_key: String,
    bytes_sent: u64,
    expected_len: Option<u64>,
    had_error: bool,
    finished: bool,
    on_complete: Option<Box<dyn FnOnce() + Send>>,
}

impl DownloadTrackingStream {
    fn new(
        inner: TrackedInnerStream,
        oss_key: String,
        expected_len: Option<u64>,
        on_complete: Option<Box<dyn FnOnce() + Send>>,
    ) -> Self {
        Self {
            inner,
            oss_key,
            bytes_sent: 0,
            expected_len,
            had_error: false,
            finished: false,
            on_complete,
        }
    }
}

impl Stream for DownloadTrackingStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        match this.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(bytes))) => {
                this.bytes_sent = this.bytes_sent.saturating_add(bytes.len() as u64);
                Poll::Ready(Some(Ok(bytes)))
            }
            Poll::Ready(Some(Err(err))) => {
                this.had_error = true;
                tracing::warn!(
                    oss_key = %this.oss_key,
                    bytes_sent = this.bytes_sent,
                    expected_len = this.expected_len,
                    error = %err,
                    "download stream read error"
                );
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                this.finished = true;
                let complete =
                    !this.had_error && this.expected_len.is_none_or(|exp| this.bytes_sent >= exp);
                if complete {
                    if let Some(cb) = this.on_complete.take() {
                        cb();
                    }
                } else if !this.had_error {
                    tracing::warn!(
                        oss_key = %this.oss_key,
                        bytes_sent = this.bytes_sent,
                        expected_len = this.expected_len,
                        "download stream ended before expected content length"
                    );
                }
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for DownloadTrackingStream {
    fn drop(&mut self) {
        if !self.finished && !self.had_error {
            tracing::warn!(
                oss_key = %self.oss_key,
                bytes_sent = self.bytes_sent,
                expected_len = self.expected_len,
                "download stream aborted before completion"
            );
        }
    }
}

/// 异步记录一次下载事件：10 分钟同 IP+文件去重（EphemeralStore SETNX EX），
/// 写入失败仅 warn，不影响下载。隐私：IP 只存 sha256 哈希，不落明文。
fn record_download_event(
    state: AppState,
    key: String,
    ua: Option<String>,
    referer: Option<String>,
    ip_hash: String,
) {
    let platform = infer_platform(ua.as_deref(), &key);
    let source = infer_source(ua.as_deref(), referer.as_deref());

    record_download_event_with_source(state, key, ua, ip_hash, platform, source);
}

/// cdn 302 跳转时也记一次事件，source 固定为 `cdn`，便于比对两通道实际用量。
fn record_download_event_cdn(state: AppState, key: String, headers: &HeaderMap, ip_hash: String) {
    let ua = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(256).collect::<String>());
    let platform = infer_platform(ua.as_deref(), &key);
    record_download_event_with_source(state, key, ua, ip_hash, platform, "cdn");
}

fn record_download_event_with_source(
    state: AppState,
    key: String,
    ua: Option<String>,
    ip_hash: String,
    platform: &'static str,
    source: &'static str,
) {
    tokio::spawn(async move {
        // 同 IP+文件 10 分钟窗口去重；存储故障时放行记录（统计可用性优先于严格去重）
        let dedupe_key = download_dedupe_key(&ip_hash, &key);
        if !acquire_download_slot(state.ephemeral.as_ref(), &dedupe_key).await {
            return;
        }

        let res = sqlx::query(
            r#"
            INSERT INTO download_events (file_key, platform, source, ip_hash, user_agent)
            VALUES ($1, $2, $3, $4, $5)
            "#,
        )
        .bind(&key)
        .bind(platform)
        .bind(source)
        .bind(&ip_hash)
        .bind(ua.as_deref())
        .execute(&state.db)
        .await;

        if let Err(e) = res {
            tracing::warn!(file_key = %key, error = %e, "record download event failed");
        }
    });
}

fn download_dedupe_key(ip_hash: &str, file_key: &str) -> String {
    format!("dl:dedupe:{ip_hash}:{file_key}")
}

/// 抢占 10 分钟去重窗口：首次调用放行，窗口内重复调用丢弃。
/// EphemeralStore 故障时返回 true（宁可多记一条，不可丢统计）。
async fn acquire_download_slot(store: &dyn EphemeralStore, dedupe_key: &str) -> bool {
    match store
        .set_nx_ex(dedupe_key, "1", DOWNLOAD_DEDUPE_TTL_SEC)
        .await
    {
        Ok(created) => created,
        Err(e) => {
            tracing::warn!(error = %e, "download dedupe store unavailable");
            true
        }
    }
}

/// 推断下载平台。**优先用安装包扩展名**（下载对象是安装包，扩展名是平台的最可靠信号，
/// 且不受 UA 伪造/干扰词影响，如 iOS UA 含 "Macintosh"、Android UA 含 "Linux"）；
/// 无已知扩展名时回退到 UA 关键词。
fn infer_platform(ua: Option<&str>, key: &str) -> &'static str {
    let lower_key = key.to_ascii_lowercase();
    if lower_key.ends_with(".app.tar.gz") {
        return "macos";
    }
    let ext = lower_key.rsplit('.').next().unwrap_or_default();
    match ext {
        "dmg" | "pkg" => return "macos",
        "exe" | "msi" => return "windows",
        "appimage" | "deb" | "rpm" => return "linux",
        "apk" => return "android",
        "ipa" => return "ios",
        _ => {}
    }
    if let Some(ua) = ua.map(str::to_ascii_lowercase) {
        if ua.contains("windows") {
            return "windows";
        }
        if ua.contains("macintosh") || ua.contains("mac os") {
            return "macos";
        }
        if ua.contains("linux") || ua.contains("x11") {
            return "linux";
        }
    }
    "other"
}

/// 下载来源：桌面端 UA 前缀标识（含 tauri-plugin-updater）；官网 Referer；其余为直链 other。
fn infer_source(ua: Option<&str>, referer: Option<&str>) -> &'static str {
    if ua
        .map(|u| {
            let lc = u.to_ascii_lowercase();
            lc.starts_with("xiangqix-desktop") || lc.starts_with("tauri-plugin-updater")
        })
        .unwrap_or(false)
    {
        return "desktop";
    }
    if let Some(ref_url) = referer.and_then(|r| url::Url::parse(r).ok()) {
        if let Some(host) = ref_url.host_str() {
            let host_lc = host.to_ascii_lowercase();
            if host_lc == "xiangqix.com" || host_lc.ends_with(".xiangqix.com") {
                return "website";
            }
        }
    }
    "other"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ephemeral::MemoryStore;

    #[tokio::test]
    async fn download_dedupe_key_scopes_by_ip_and_file() {
        let hash = crate::jwt::sha256_hex("203.0.113.7");
        assert_eq!(
            download_dedupe_key(&hash, "dl/1.0.0/x.dmg"),
            format!("dl:dedupe:{hash}:dl/1.0.0/x.dmg")
        );
        assert_ne!(
            download_dedupe_key(&hash, "dl/1.0.0/x.dmg"),
            download_dedupe_key(&hash, "dl/1.0.0/x.exe")
        );
        assert_ne!(
            download_dedupe_key(&hash, "dl/1.0.0/x.dmg"),
            download_dedupe_key("other_hash", "dl/1.0.0/x.dmg")
        );
    }

    #[tokio::test]
    async fn download_dedupe_window_suppresses_only_same_ip_and_file() {
        let store = MemoryStore::new();
        let ip = crate::jwt::sha256_hex("203.0.113.7");
        let key = download_dedupe_key(&ip, "dl/1.0.0/x.dmg");

        assert!(acquire_download_slot(&store, &key).await);
        assert!(!acquire_download_slot(&store, &key).await);
        // 同一 IP 换文件、同一文件换 IP 都算独立下载
        assert!(acquire_download_slot(&store, &download_dedupe_key(&ip, "dl/1.0.0/x.exe")).await);
        assert!(
            acquire_download_slot(&store, &download_dedupe_key("other", "dl/1.0.0/x.dmg")).await
        );
        // 窗口释放后可再次计数
        store.del(&key).await.unwrap();
        assert!(acquire_download_slot(&store, &key).await);
    }

    #[test]
    fn infer_platform_recognizes_updater_tar_gz_and_mobile_packages() {
        assert_eq!(
            infer_platform(None, "dl/1.6.0/XiangqiX.app.tar.gz"),
            "macos"
        );
        assert_eq!(infer_platform(None, "dl/1.6.0/XiangqiX.dmg"), "macos");
        assert_eq!(
            infer_platform(None, "dl/1.6.0/XiangqiX-setup.exe"),
            "windows"
        );
        assert_eq!(infer_platform(None, "dl/1.6.0/XiangqiX.AppImage"), "linux");
        assert_eq!(infer_platform(None, "dl/1.6.0/XiangqiX.apk"), "android");
        assert_eq!(infer_platform(None, "dl/1.6.0/XiangqiX.ipa"), "ios");
        assert_eq!(
            infer_platform(None, "dl/assets/v7/xiangqix_v7_0.xqpack"),
            "other"
        );
    }

    #[test]
    fn dist_bucket_prefixes_route_xqnn_only() {
        assert!(is_dist_bucket_key(
            "xqnn/v6_0_small/xiangqix_v6_0_small.xqnn"
        ));
        assert!(is_dist_bucket_key("xqnn/v7_0/xiangqix_v7_0.xqnn"));
        assert!(!is_dist_bucket_key("dl/1.6.0/XiangqiX.dmg"));
        assert!(!is_dist_bucket_key("assets/v7/a.xqpack"));
        assert!(!is_dist_bucket_key("models/manifest.json"));
        assert!(!is_dist_bucket_key("xqnn"));
    }

    #[test]
    fn html_fallback_detection_rejects_missing_non_html_objects() {
        assert!(is_website_html_fallback(
            "models/manifest.json",
            Some("text/html; charset=utf-8")
        ));
        assert!(is_website_html_fallback(
            "xqnn/v6_0_small/xiangqix_v6_0_small.xqnn",
            Some("TEXT/HTML")
        ));
        assert!(is_website_html_fallback("version.json", Some("text/html")));
        // 合法 JSON / 二进制 / 显式 HTML 对象不应误判
        assert!(!is_website_html_fallback(
            "models/manifest.json",
            Some("application/json")
        ));
        assert!(!is_website_html_fallback(
            "xqnn/v6.xqnn",
            Some("application/octet-stream")
        ));
        assert!(!is_website_html_fallback("index.html", Some("text/html")));
        assert!(!is_website_html_fallback(
            "docs/page.htm",
            Some("text/html")
        ));
        assert!(!is_website_html_fallback("x.dmg", None));
    }

    #[test]
    fn validate_key_accepts_normal() {
        assert!(validate_key("dl/1.2.3/XiangqiX-1.2.3-universal.dmg").is_ok());
        assert!(validate_key("xqnn/v6_0/model.xqnn").is_ok());
        assert!(validate_key("models/manifest.json").is_ok());
        assert!(validate_key("version.json").is_ok());
        // updater 唯一 endpoint：latest.json 必须经代理可读。
        assert!(validate_key("latest.json").is_ok());
    }

    #[test]
    fn validate_key_accepts_public_asset_prefix() {
        // 公开分发的加密引擎资产与资产清单：engine-net.json / asset_catalog 依赖此前缀。
        assert!(validate_key("assets/v7/xiangqix_v7_0.xqpack").is_ok());
        assert!(validate_key("assets/v7/xiangqix_book_v7.xqpack").is_ok());
        assert!(validate_key("assets/v7/xiangqix_tb_v7.xqpack").is_ok());
        assert!(validate_key("assets/manifest.json").is_ok());
    }

    #[test]
    fn validate_key_rejects_disallowed_prefix() {
        assert!(validate_key("secrets/private.key").is_err());
        assert!(validate_key("releases/mac/arm64/build.zip").is_err());
        assert!(validate_key("xiangqix-app.tar.gz").is_err());
    }

    #[test]
    fn validate_key_rejects_traversal() {
        assert!(validate_key("../../etc/passwd").is_err());
        assert!(validate_key("releases/../../../secret").is_err());
    }

    #[test]
    fn validate_key_rejects_null() {
        assert!(validate_key("foo\0bar").is_err());
    }

    #[test]
    fn validate_key_rejects_empty() {
        assert!(validate_key("").is_err());
        assert!(validate_key("   ").is_err());
    }

    #[test]
    fn infer_mime_for_installers() {
        assert_eq!(infer_mime("x.dmg"), "application/x-apple-diskimage");
        assert_eq!(
            infer_mime("x.apk"),
            "application/vnd.android.package-archive"
        );
        assert_eq!(infer_mime("x.msi"), "application/x-msdownload");
        assert_eq!(infer_mime("x.zip"), "application/zip");
        assert_eq!(infer_mime("x.AppImage"), "application/x-executable");
        assert_eq!(infer_mime("x.unknown"), "application/octet-stream");
    }

    #[test]
    fn infer_platform_from_browser_ua() {
        assert_eq!(
            infer_platform(
                Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"),
                "dl/1.0.0/x.dmg"
            ),
            "macos"
        );
        assert_eq!(
            infer_platform(
                Some("Mozilla/5.0 (Windows NT 10.0; Win64; x64)"),
                "dl/1.0.0/x.exe"
            ),
            "windows"
        );
        assert_eq!(
            infer_platform(
                Some("Mozilla/5.0 (X11; Linux x86_64)"),
                "dl/1.0.0/x.AppImage"
            ),
            "linux"
        );
    }

    #[test]
    fn infer_platform_falls_back_to_file_extension_for_desktop_ua() {
        // 桌面端自定义 UA 不含 OS 信息，按安装包扩展名推断
        assert_eq!(
            infer_platform(
                Some("XiangqiX-Desktop/1.2.3"),
                "dl/1.2.3/XiangqiX-1.2.3-universal.dmg"
            ),
            "macos"
        );
        assert_eq!(
            infer_platform(
                Some("XiangqiX-Desktop/1.2.3"),
                "dl/1.2.3/XiangqiX-1.2.3-setup.exe"
            ),
            "windows"
        );
        assert_eq!(infer_platform(None, "dl/1.2.3/x.AppImage"), "linux");
        assert_eq!(infer_platform(None, "dl/1.2.3/unknown.bin"), "other");
    }

    #[test]
    fn infer_platform_prefers_extension_over_noisy_ua() {
        // 扩展名是平台最可靠信号，优先于 UA（含 iOS "Macintosh"、Android "Linux" 等干扰词）
        assert_eq!(
            infer_platform(
                Some("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)"),
                "dl/1.2.3/x.exe"
            ),
            "windows"
        );
        assert_eq!(
            infer_platform(Some("Mozilla/5.0 (Linux; Android 14)"), "dl/1.2.3/x.dmg"),
            "macos"
        );
    }

    #[test]
    fn infer_platform_ua_fallback_for_unknown_extension() {
        // 无已知扩展名时回退到 UA 关键词
        assert_eq!(
            infer_platform(Some("Mozilla/5.0 (Windows NT 10.0)"), "dl/1.2.3/x.bin"),
            "windows"
        );
        assert_eq!(
            infer_platform(Some("Mozilla/5.0 (X11; Linux)"), "dl/1.2.3/x.unknown"),
            "linux"
        );
    }

    #[test]
    fn infer_source_by_ua_prefix_and_referer() {
        assert_eq!(
            infer_source(Some("XiangqiX-Desktop/1.2.3"), None),
            "desktop"
        );
        assert_eq!(
            infer_source(Some("tauri-plugin-updater/2.14.1"), None),
            "desktop"
        );
        assert_eq!(
            infer_source(Some("Mozilla/5.0"), Some("https://xiangqix.com/?x=1")),
            "website"
        );
        assert_eq!(infer_source(None, None), "other");
        assert_eq!(infer_source(Some("curl/8.0"), None), "other");
    }

    #[test]
    fn wants_ecs_fallback_checks_query_and_header() {
        let empty = HeaderMap::new();
        assert!(!wants_ecs_fallback(&DownloadQuery::default(), &empty));
        assert!(!wants_ecs_fallback(
            &DownloadQuery {
                fallback: Some("cdn".to_string())
            },
            &empty
        ));
        assert!(wants_ecs_fallback(
            &DownloadQuery {
                fallback: Some("ecs".to_string())
            },
            &empty
        ));
        assert!(wants_ecs_fallback(
            &DownloadQuery {
                fallback: Some("ECS".to_string())
            },
            &empty
        ));

        let mut hdrs = HeaderMap::new();
        hdrs.insert(DOWNLOAD_FALLBACK_HEADER, HeaderValue::from_static("EcS"));
        assert!(wants_ecs_fallback(&DownloadQuery::default(), &hdrs));
    }

    #[tokio::test]
    async fn tracking_stream_records_only_on_complete_eof() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        // 1. 完整流达到 expected_len，触发一次回调
        let count = Arc::new(AtomicUsize::new(0));
        let count_cb = Arc::clone(&count);
        let s = futures_util::stream::iter(vec![
            Ok(Bytes::from_static(b"hello ")),
            Ok(Bytes::from_static(b"world")),
        ]);
        let mut tracked = DownloadTrackingStream::new(
            Box::pin(s),
            "dl/2.1.1/X.app.tar.gz".to_string(),
            Some(11),
            Some(Box::new(move || {
                count_cb.fetch_add(1, Ordering::SeqCst);
            })),
        );
        while let Some(item) = tracked.next().await {
            assert!(item.is_ok());
        }
        assert_eq!(count.load(Ordering::SeqCst), 1);

        // 2. 提前 drop（未读到 EOF），不触发回调
        let count = Arc::new(AtomicUsize::new(0));
        let count_cb = Arc::clone(&count);
        let s = futures_util::stream::iter(vec![
            Ok(Bytes::from_static(b"hello ")),
            Ok(Bytes::from_static(b"world")),
        ]);
        let mut tracked = DownloadTrackingStream::new(
            Box::pin(s),
            "dl/2.1.1/X.app.tar.gz".to_string(),
            Some(11),
            Some(Box::new(move || {
                count_cb.fetch_add(1, Ordering::SeqCst);
            })),
        );
        assert!(tracked.next().await.unwrap().is_ok());
        drop(tracked);
        assert_eq!(count.load(Ordering::SeqCst), 0);

        // 3. 流中出现错误，不触发回调
        let count = Arc::new(AtomicUsize::new(0));
        let count_cb = Arc::clone(&count);
        let s = futures_util::stream::iter(vec![
            Ok(Bytes::from_static(b"hello")),
            Err(std::io::Error::other("reset")),
        ]);
        let mut tracked = DownloadTrackingStream::new(
            Box::pin(s),
            "dl/2.1.1/X.app.tar.gz".to_string(),
            Some(5),
            Some(Box::new(move || {
                count_cb.fetch_add(1, Ordering::SeqCst);
            })),
        );
        assert!(tracked.next().await.unwrap().is_ok());
        assert!(tracked.next().await.unwrap().is_err());
        assert!(tracked.next().await.is_none());
        assert_eq!(count.load(Ordering::SeqCst), 0);

        // 4. EOF 但字节数小于 Content-Length（截断），不触发回调
        let count = Arc::new(AtomicUsize::new(0));
        let count_cb = Arc::clone(&count);
        let s = futures_util::stream::iter(vec![Ok(Bytes::from_static(b"short"))]);
        let mut tracked = DownloadTrackingStream::new(
            Box::pin(s),
            "dl/2.1.1/X.app.tar.gz".to_string(),
            Some(100),
            Some(Box::new(move || {
                count_cb.fetch_add(1, Ordering::SeqCst);
            })),
        );
        while let Some(item) = tracked.next().await {
            assert!(item.is_ok());
        }
        assert_eq!(count.load(Ordering::SeqCst), 0);
    }
}
