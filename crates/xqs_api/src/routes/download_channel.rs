//! 下载通道切换：ECS 直连流式转发 vs CDN 302 跳转。
//!
//! 配置存单行表 `download_channel`（mode/cdn_base/鉴权密钥）。
//! 版本号与安装包文件名由发布清单 `version.json` 唯一维护
//! （publish-release.sh 每次发版原子写入），这里不重复配置，
//! 因此发版无需再手工同步控制台。
//! `/v1/admin/download-channel` 读写通道配置；`/v1/download/{*key}`
//! 在 cdn 模式下生成带阿里云 URL 鉴权签名的 302 跳转，把流量切到 CDN。

use std::time::Duration;

use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, LOCATION};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use md5::Digest;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use utoipa::ToSchema;

use crate::error::ApiError;
use crate::routes::admin::{verify_admin_request, write_audit_log};
use crate::state::AppState;

/// 签名 URL 过期秒数（阿里云 URL 鉴权常见取值，10 分钟）。
const CDN_SIGN_TTL_SEC: u64 = 600;
/// 通道配置内存缓存 TTL：切换后最多此秒内生效，无需重启。
const CHANNEL_CACHE_TTL_SEC: u64 = 3;

#[derive(Debug, Clone, PartialEq)]
pub struct DownloadChannel {
    pub mode: String, // "ecs" | "cdn"
    pub cdn_base: String,
    pub cdn_auth_key_a: Option<String>,
    pub cdn_auth_key_b: Option<String>,
}

impl DownloadChannel {
    /// 从内存缓存读取通道配置；缓存过期则查库刷新。查库失败时回退到上次缓存值，
    /// 保证切换接口可用性优先（下载不能被配置读取故障阻断）。
    pub async fn load(state: &AppState) -> DownloadChannel {
        let cache = &state.download_channel;
        {
            let guard = cache.read().await;
            if let Some((cfg, at)) = guard.as_ref() {
                if at.elapsed() < Duration::from_secs(CHANNEL_CACHE_TTL_SEC) {
                    return cfg.clone();
                }
            }
        }
        // 查库刷新
        if let Some(cfg) = load_from_db(&state.db).await {
            let mut guard = cache.write().await;
            *guard = Some((cfg.clone(), std::time::Instant::now()));
            return cfg;
        }
        // 回退缓存（含已过期）
        cache
            .read()
            .await
            .as_ref()
            .map(|(c, _)| c.clone())
            .unwrap_or_else(|| DownloadChannel {
                mode: "ecs".to_string(),
                cdn_base: "https://cdn.xiangqix.com".to_string(),
                cdn_auth_key_a: None,
                cdn_auth_key_b: None,
            })
    }

    /// cdn 模式下是否应走 302 跳转：mode=cdn 且 cdn_base 已配置。
    pub fn cdn_enabled(&self) -> bool {
        self.mode == "cdn" && !self.cdn_base.is_empty()
    }

    /// 校验 key 是否为可安全跳转的安装包路径，返回规范化的文件名。
    ///
    /// 只做结构校验：`dl/<semver>/<安装包文件名>`。版本与文件名清单由
    /// `version.json` 的 `objectKeys` 维护，这里不比对清单，故发版零维护：
    /// 新版本安装包上传后自然命中，无需改控制台。
    ///
    /// 安全性：`cdn_base` 由管理员固定配置；文件名限定安全字符 + 已知安装包后缀，
    /// 版本号限定纯数字点分三段，杜绝 `?` `#` `//` 反斜杠等 URL 注入，
    /// 因此 Location 始终指向固定 CDN 域名下的安装包路径，无开放重定向风险。
    pub fn validate_redirect_target(&self, key: &str) -> Option<String> {
        let mut segs = key.split('/');
        if segs.next() != Some("dl") {
            return None;
        }
        let version = segs.next()?;
        let file = segs.next()?;
        if segs.next().is_some() {
            return None; // 必须恰好 dl/<version>/<file> 三段
        }
        if !is_semver(version) || !is_safe_installer_filename(file) {
            return None;
        }
        Some(file.to_string())
    }
}

fn is_semver(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

/// 安装包文件名：仅允许 `[A-Za-z0-9._-]`，且以已知安装包后缀结尾，长度不超过 256。
/// 拒绝 query/fragment/路径注入字符；覆盖 publish-release.sh 产出的 dmg/exe/AppImage/deb，
/// 以及 updater 的 `X.app.tar.gz` 和常见 pkg/msi/rpm/zip/7z。
fn is_safe_installer_filename(file: &str) -> bool {
    if file.is_empty() || file.len() > 256 || file == "." || file == ".." {
        return false;
    }
    if !file
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return false;
    }
    const SUFFIXES: &[&str] = &[
        ".dmg",
        ".pkg",
        ".exe",
        ".msi",
        ".appimage",
        ".deb",
        ".rpm",
        ".tar.gz",
        ".zip",
        ".7z",
    ];
    let lower = file.to_ascii_lowercase();
    SUFFIXES.iter().any(|s| lower.ends_with(s))
}

async fn load_from_db(db: &sqlx::PgPool) -> Option<DownloadChannel> {
    let row = sqlx::query(
        r#"
        SELECT mode, cdn_base, cdn_auth_key_a, cdn_auth_key_b
        FROM download_channel WHERE id = 1
        "#,
    )
    .fetch_optional(db)
    .await
    .ok()??;
    Some(DownloadChannel {
        mode: row.get("mode"),
        cdn_base: row.get("cdn_base"),
        cdn_auth_key_a: row.get("cdn_auth_key_a"),
        cdn_auth_key_b: row.get("cdn_auth_key_b"),
    })
}

/// 阿里云 CDN URL 鉴权（A 型）：`md5(相对路径 + "-" + 时间戳 + "-" + 随机 + "-" + 0 + "-" + 密钥)`。
/// 返回可直接拼接到 cdn_base 后面的 query 参数 `?auth_key=<timestamp>-<rand>-<uid>-<md5>`。
/// 参考阿里云「URL 鉴权」A 型算法（TypeA）。
pub fn aliyun_cdn_sign_with_rand(
    path: &str,
    key: &str,
    ttl_sec: u64,
    now: u64,
    rand_nonce: &str,
) -> String {
    let timestamp = now + ttl_sec;
    let uid = "0";
    let sign_str = format!("{path}-{timestamp}-{rand_nonce}-{uid}-{key}");
    let md5 = format!("{:x}", md5::Md5::digest(sign_str.as_bytes()));
    format!("{timestamp}-{rand_nonce}-{uid}-{md5}")
}

/// 兼容旧调用的确定性签名入口（`rand = "0"`）。
pub fn aliyun_cdn_sign(path: &str, key: &str, ttl_sec: u64, now: u64) -> String {
    aliyun_cdn_sign_with_rand(path, key, ttl_sec, now, "0")
}

fn validate_cdn_base(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| {
        ApiError::bad_request("invalid_cdn_base", "cdnBase 必须是合法的 https:// 域名地址")
    })?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(ApiError::bad_request(
            "invalid_cdn_base",
            "cdnBase 必须为不含查询参数与凭据的 https:// 域名",
        ));
    }
    Ok(trimmed.to_string())
}

/// 构造 302 跳转响应（cdn 模式），并加 Cache-Control: no-store 保证切换即时生效。
/// `key` 是完整 OSS object key（如 `dl/1.5.3/XiangqiX-1.5.3-setup.exe`），
/// 已通过 `validate_redirect_target` 结构校验，直接作为 CDN 相对路径。
pub fn build_cdn_redirect(channel: &DownloadChannel, key: &str) -> Result<Response, ApiError> {
    let base = channel.cdn_base.trim_end_matches('/');
    let path = format!("/{key}");

    let mut location = format!("{base}{path}");
    // 配置了鉴权密钥则追加签名
    if let Some(key) = channel.cdn_auth_key_a.as_deref().filter(|k| !k.is_empty()) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut nonce = [0u8; 8];
        rand::thread_rng().fill(&mut nonce);
        let rand_hex = hex::encode(nonce);
        let auth = aliyun_cdn_sign_with_rand(&path, key, CDN_SIGN_TTL_SEC, now, &rand_hex);
        location.push_str(&format!("?auth_key={auth}"));
    }

    let mut resp = StatusCode::FOUND.into_response();
    let headers = resp.headers_mut();
    if let Ok(loc) = HeaderValue::from_str(&location) {
        headers.insert(LOCATION, loc);
    }
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

// ---- Admin 管理端点 ----

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DownloadChannelDto {
    pub mode: String,
    pub cdn_base: String,
    /// 是否已配置 URL 鉴权主密钥 A（不回显密钥明文）
    pub cdn_auth_configured: bool,
    /// 是否已配置 URL 鉴权备密钥 B（不回显密钥明文）
    pub cdn_auth_key_b_configured: bool,
}

impl From<&DownloadChannel> for DownloadChannelDto {
    fn from(c: &DownloadChannel) -> Self {
        Self {
            mode: c.mode.clone(),
            cdn_base: c.cdn_base.clone(),
            cdn_auth_configured: c
                .cdn_auth_key_a
                .as_deref()
                .map(|k| !k.is_empty())
                .unwrap_or(false),
            cdn_auth_key_b_configured: c
                .cdn_auth_key_b
                .as_deref()
                .map(|k| !k.is_empty())
                .unwrap_or(false),
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDownloadChannelRequest {
    pub mode: Option<String>,
    pub cdn_base: Option<String>,
    /// 仅当需要更新鉴权密钥时传入（可选，空串视为清除）
    pub cdn_auth_key_a: Option<String>,
    pub cdn_auth_key_b: Option<String>,
}

#[utoipa::path(
    get,
    path = "/v1/admin/download-channel",
    tag = "Admin",
    responses(
        (status = 200, description = "当前下载通道配置", body = DownloadChannelDto),
        (status = 401, description = "缺少或无效管理员会话", body = xq_sync_proto::ProblemDetails)
    )
)]
pub async fn get_download_channel(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<DownloadChannelDto>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let channel = DownloadChannel::load(&state).await;
    Ok(Json(DownloadChannelDto::from(&channel)))
}

#[utoipa::path(
    put,
    path = "/v1/admin/download-channel",
    tag = "Admin",
    request_body = UpdateDownloadChannelRequest,
    responses(
        (status = 200, description = "更新后的下载通道配置", body = DownloadChannelDto),
        (status = 400, description = "参数非法（mode 取值）", body = xq_sync_proto::ProblemDetails),
        (status = 401, description = "缺少或无效管理员会话", body = xq_sync_proto::ProblemDetails)
    )
)]
pub async fn update_download_channel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UpdateDownloadChannelRequest>,
) -> Result<Json<DownloadChannelDto>, ApiError> {
    let ip = verify_admin_request(&state, &headers).await?;

    if let Some(mode) = req.mode.as_deref() {
        if mode != "ecs" && mode != "cdn" {
            return Err(ApiError::bad_request(
                "invalid_mode",
                "mode 须为 ecs 或 cdn",
            ));
        }
    }

    let validated_cdn_base = match req.cdn_base.as_deref() {
        Some(raw) => Some(validate_cdn_base(raw)?),
        None => None,
    };

    // 读当前配置，做部分更新
    let current = DownloadChannel::load(&state).await;
    let prev_mode = current.mode.clone();
    let auth_key_a_updated = req.cdn_auth_key_a.is_some();
    let auth_key_b_updated = req.cdn_auth_key_b.is_some();
    let mode = req.mode.unwrap_or(current.mode);
    let cdn_base = validated_cdn_base.unwrap_or(current.cdn_base);
    if mode == "cdn" && cdn_base.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_cdn_base",
            "启用 CDN 模式前必须配置合法的 https:// CDN 域名",
        ));
    }
    let cdn_auth_key_a = req
        .cdn_auth_key_a
        .unwrap_or(current.cdn_auth_key_a.unwrap_or_default());
    let cdn_auth_key_b = req
        .cdn_auth_key_b
        .unwrap_or(current.cdn_auth_key_b.unwrap_or_default());

    sqlx::query(
        r#"
        UPDATE download_channel
        SET mode = $1, cdn_base = $2, cdn_auth_key_a = NULLIF($3, ''),
            cdn_auth_key_b = NULLIF($4, ''), updated_at = now()
        WHERE id = 1
        "#,
    )
    .bind(&mode)
    .bind(&cdn_base)
    .bind(&cdn_auth_key_a)
    .bind(&cdn_auth_key_b)
    .execute(&state.db)
    .await?;

    // 立即失效缓存，切换即时生效
    let mut guard = state.download_channel.write().await;
    *guard = None;
    drop(guard);

    let detail = json!({
        "prevMode": prev_mode,
        "mode": mode,
        "cdnBase": cdn_base,
        "authKeyAUpdated": auth_key_a_updated,
        "authKeyBUpdated": auth_key_b_updated,
        "authKeyAConfigured": !cdn_auth_key_a.is_empty(),
        "authKeyBConfigured": !cdn_auth_key_b.is_empty(),
    });
    write_audit_log(
        &state.db,
        None,
        "admin",
        "admin.download_channel.update",
        &ip,
        detail,
    )
    .await;

    let updated = DownloadChannel {
        mode,
        cdn_base,
        cdn_auth_key_a: if cdn_auth_key_a.is_empty() {
            None
        } else {
            Some(cdn_auth_key_a)
        },
        cdn_auth_key_b: if cdn_auth_key_b.is_empty() {
            None
        } else {
            Some(cdn_auth_key_b)
        },
    };
    Ok(Json(DownloadChannelDto::from(&updated)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_validation() {
        assert!(is_semver("1.5.3"));
        assert!(!is_semver("1.5"));
        assert!(!is_semver("v1.5.3"));
        assert!(!is_semver("1.5.3.1"));
        assert!(!is_semver("1.5.3/.."));
        assert!(!is_semver("1.5.x"));
    }

    #[test]
    fn safe_installer_filename_validation() {
        // publish-release.sh 产物 + updater bundle
        for name in [
            "XiangqiX-1.5.3-universal.dmg",
            "XiangqiX-1.5.3-setup.exe",
            "XiangqiX-1.5.3.AppImage",
            "X_1.5.3_amd64.deb",
            "X.app.tar.gz",
            "foo.pkg",
            "foo.msi",
            "foo.rpm",
        ] {
            assert!(is_safe_installer_filename(name), "should accept {name}");
        }
        // 非安装包后缀 / 注入字符 / 路径片段
        for name in [
            "",
            ".",
            "..",
            "evil.txt",
            "evil.exe?x=1",
            "evil.exe#frag",
            "evil.exe\\..",
            "evil.exe/..",
            "evil@evil.com.exe",
            "evil exe.exe",
        ] {
            assert!(!is_safe_installer_filename(name), "should reject {name}");
        }
    }

    #[test]
    fn aliyun_cdn_sign_is_deterministic() {
        let path = "/dl/1.5.3/XiangqiX-1.5.3-setup.exe";
        let a = aliyun_cdn_sign(path, "secret", 600, 1000);
        let b = aliyun_cdn_sign(path, "secret", 600, 1000);
        assert_eq!(a, b);
        // 结构：<timestamp>-<rand>-<uid>-<md5>
        assert_eq!(a.split('-').count(), 4);
        assert!(a.starts_with("1600-0-0-"));
    }

    #[test]
    fn aliyun_cdn_sign_changes_with_key_and_time() {
        let path = "/dl/1.5.3/x.exe";
        let a = aliyun_cdn_sign(path, "secret_a", 600, 1000);
        let b = aliyun_cdn_sign(path, "secret_b", 600, 1000);
        let c = aliyun_cdn_sign(path, "secret_a", 600, 2000);
        assert_ne!(a, b);
        assert_ne!(a, c);
    }

    fn test_channel(mode: &str) -> DownloadChannel {
        DownloadChannel {
            mode: mode.to_string(),
            cdn_base: "https://cdn.xiangqix.com".to_string(),
            cdn_auth_key_a: None,
            cdn_auth_key_b: None,
        }
    }

    #[test]
    fn validate_redirect_target_accepts_current_and_past_installers() {
        let c = test_channel("cdn");
        // 不再比对清单：任意 semver + 合法安装包后缀都跳转，发版零维护。
        assert_eq!(
            c.validate_redirect_target("dl/1.5.3/XiangqiX-1.5.3-setup.exe"),
            Some("XiangqiX-1.5.3-setup.exe".to_string())
        );
        assert_eq!(
            c.validate_redirect_target("dl/1.5.2/XiangqiX-1.5.2-universal.dmg"),
            Some("XiangqiX-1.5.2-universal.dmg".to_string())
        );
        assert_eq!(
            c.validate_redirect_target("dl/9.9.9/X.app.tar.gz"),
            Some("X.app.tar.gz".to_string())
        );
    }

    #[test]
    fn validate_redirect_target_rejects_non_installer_file() {
        let c = test_channel("cdn");
        assert_eq!(c.validate_redirect_target("dl/1.5.3/evil.txt"), None);
        assert_eq!(c.validate_redirect_target("dl/1.5.3/evil.exe?x=1"), None);
        assert_eq!(c.validate_redirect_target("dl/1.5.3/evil.exe#frag"), None);
    }

    #[test]
    fn validate_redirect_target_rejects_traversal() {
        let c = test_channel("cdn");
        assert_eq!(
            c.validate_redirect_target("dl/1.5.3/../../../etc/passwd"),
            None
        );
        assert_eq!(c.validate_redirect_target("dl/1.5.3/x.exe/extra"), None);
        assert_eq!(c.validate_redirect_target("notdl/1.5.3/x.exe"), None);
        assert_eq!(c.validate_redirect_target("dl/1.5/x.exe"), None);
    }

    #[test]
    fn download_channel_dto_exposes_key_a_and_b_status() {
        let mut c = test_channel("cdn");
        let dto = DownloadChannelDto::from(&c);
        assert!(!dto.cdn_auth_configured);
        assert!(!dto.cdn_auth_key_b_configured);

        c.cdn_auth_key_a = Some("secret_a".to_string());
        c.cdn_auth_key_b = Some(String::new());
        let dto = DownloadChannelDto::from(&c);
        assert!(dto.cdn_auth_configured);
        assert!(!dto.cdn_auth_key_b_configured);

        c.cdn_auth_key_b = Some("secret_b".to_string());
        let dto = DownloadChannelDto::from(&c);
        assert!(dto.cdn_auth_configured);
        assert!(dto.cdn_auth_key_b_configured);
    }
}
