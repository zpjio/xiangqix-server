//! WeChat Mini Program authentication (`jscode2session`) and QR code minting (`getwxacodeunlimit`).

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::json;

use crate::ephemeral::EphemeralStore;
use crate::error::ApiError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WechatSubscribeSendOutcome {
    Sent,
    RefusedOrExpired,
    SkippedDevMode,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WechatSession {
    pub appid: String,
    pub openid: String,
    pub unionid: Option<String>,
}

#[derive(Clone)]
pub struct WechatClient {
    http: reqwest::Client,
    appid: Option<String>,
    secret: Option<String>,
    qr_page: String,
    env_version: String,
    allow_dev_auth: bool,
}

#[derive(Debug, Deserialize)]
struct Code2SessionResp {
    #[serde(default)]
    openid: Option<String>,
    #[serde(default)]
    unionid: Option<String>,
    #[serde(default)]
    errcode: Option<i64>,
    #[serde(default)]
    errmsg: Option<String>,
}

#[derive(Debug, Deserialize)]
struct StableTokenResp {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    errcode: Option<i64>,
    #[serde(default)]
    errmsg: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WxApiErrorResp {
    #[serde(default)]
    errcode: Option<i64>,
    #[serde(default)]
    errmsg: Option<String>,
}

impl WechatClient {
    pub fn new(
        appid: Option<String>,
        secret: Option<String>,
        qr_page: String,
        env_version: String,
        allow_dev_auth: bool,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .expect("build reqwest client");
        Self {
            http,
            appid,
            secret,
            qr_page,
            env_version,
            allow_dev_auth,
        }
    }

    pub fn is_configured(&self) -> bool {
        self.appid.is_some() && self.secret.is_some()
    }

    pub async fn code2session(&self, js_code: &str) -> Result<WechatSession, ApiError> {
        let code = js_code.trim();
        if code.is_empty() || code.len() > 256 {
            return Err(ApiError::bad_request(
                "invalid_weapp_code",
                "missing or invalid weapp code",
            ));
        }

        let (Some(appid), Some(secret)) = (self.appid.as_deref(), self.secret.as_deref()) else {
            if self.allow_dev_auth {
                let dev_openid = code.strip_prefix("dev:").ok_or_else(|| {
                    ApiError::bad_request(
                        "invalid_weapp_code",
                        "dev auth requires code starting with 'dev:'",
                    )
                })?;
                if dev_openid.trim().is_empty() {
                    return Err(ApiError::bad_request(
                        "invalid_weapp_code",
                        "dev weapp openid must not be empty",
                    ));
                }
                return Ok(WechatSession {
                    appid: "wx_dev".to_string(),
                    openid: dev_openid.trim().to_string(),
                    unionid: None,
                });
            }
            return Err(ApiError::service_unavailable(
                "wechat_not_configured",
                "WX_APPID / WX_SECRET are not configured",
            ));
        };

        let resp = self
            .http
            .get("https://api.weixin.qq.com/sns/jscode2session")
            .query(&[
                ("appid", appid),
                ("secret", secret),
                ("js_code", code),
                ("grant_type", "authorization_code"),
            ])
            .send()
            .await
            .map_err(|e| {
                ApiError::service_unavailable(
                    "wechat_upstream_error",
                    format!("jscode2session request failed: {e}"),
                )
            })?;

        let bytes = resp.bytes().await.map_err(|e| {
            ApiError::service_unavailable(
                "wechat_upstream_error",
                format!("read jscode2session body failed: {e}"),
            )
        })?;
        let parsed: Code2SessionResp = serde_json::from_slice(&bytes).map_err(|e| {
            ApiError::service_unavailable(
                "wechat_upstream_error",
                format!("parse jscode2session JSON failed: {e}"),
            )
        })?;

        if let Some(errcode) = parsed.errcode.filter(|&c| c != 0) {
            let msg = parsed.errmsg.unwrap_or_else(|| "unknown error".to_string());
            return Err(ApiError::unauthorized(
                "weapp_code_rejected",
                format!("WeChat rejected code ({errcode}): {msg}"),
            ));
        }

        let openid = parsed.openid.filter(|s| !s.is_empty()).ok_or_else(|| {
            ApiError::service_unavailable("wechat_upstream_error", "missing openid from WeChat")
        })?;

        Ok(WechatSession {
            appid: appid.to_string(),
            openid,
            unionid: parsed.unionid.filter(|s| !s.is_empty()),
        })
    }

    pub async fn mint_qr_code_data_url(
        &self,
        scene: &str,
        store: &dyn EphemeralStore,
    ) -> Result<String, ApiError> {
        self.mint_qr_code_data_url_for_page(scene, &self.qr_page, store)
            .await
    }

    pub async fn mint_qr_code_data_url_for_page(
        &self,
        scene: &str,
        page: &str,
        store: &dyn EphemeralStore,
    ) -> Result<String, ApiError> {
        let scene = scene.trim();
        let page = page.trim();
        if scene.is_empty() || scene.len() > 32 {
            return Err(ApiError::bad_request(
                "invalid_qr_scene",
                "Mini Program QR scene must be 1..=32 bytes",
            ));
        }

        let (Some(appid), Some(secret)) = (self.appid.as_deref(), self.secret.as_deref()) else {
            if self.allow_dev_auth {
                let svg = format!(
                    r##"<svg xmlns="http://www.w3.org/2000/svg" width="220" height="220" viewBox="0 0 220 220"><rect width="220" height="220" fill="#fff"/><rect x="14" y="14" width="192" height="192" fill="none" stroke="#111" stroke-width="4"/><text x="110" y="96" font-family="monospace" font-size="14" text-anchor="middle" fill="#111">DEV QR</text><text x="110" y="122" font-family="monospace" font-size="10" text-anchor="middle" fill="#444">{scene}</text></svg>"##
                );
                return Ok(format!(
                    "data:image/svg+xml;base64,{}",
                    STANDARD.encode(svg.as_bytes())
                ));
            }
            return Err(ApiError::service_unavailable(
                "wechat_not_configured",
                "WX_APPID / WX_SECRET are not configured",
            ));
        };

        let token = self.get_stable_token(appid, secret, store, false).await?;
        let target_page = if page.is_empty() {
            self.qr_page.as_str()
        } else {
            page
        };
        match self.fetch_wxacode(&token, scene, target_page).await {
            Ok(data_url) => Ok(data_url),
            Err(RetryOrError::ExpiredToken) => {
                let fresh = self.get_stable_token(appid, secret, store, true).await?;
                self.fetch_wxacode(&fresh, scene, target_page)
                    .await
                    .map_err(|e| match e {
                        RetryOrError::ExpiredToken => ApiError::service_unavailable(
                            "wechat_upstream_error",
                            "WeChat access_token remained invalid after refresh",
                        ),
                        RetryOrError::Fatal(api_err) => api_err,
                    })
            }
            Err(RetryOrError::Fatal(api_err)) => Err(api_err),
        }
    }

    async fn get_stable_token(
        &self,
        appid: &str,
        secret: &str,
        store: &dyn EphemeralStore,
        force_refresh: bool,
    ) -> Result<String, ApiError> {
        let cache_key = format!("wx:stable_token:{appid}");
        if !force_refresh {
            if let Ok(Some(cached)) = store.get(&cache_key).await {
                if !cached.is_empty() {
                    return Ok(cached);
                }
            }
        }

        let resp = self
            .http
            .post("https://api.weixin.qq.com/cgi-bin/stable_token")
            .json(&json!({
                "grant_type": "client_credential",
                "appid": appid,
                "secret": secret,
                "force_refresh": force_refresh,
            }))
            .send()
            .await
            .map_err(|e| {
                ApiError::service_unavailable(
                    "wechat_upstream_error",
                    format!("stable_token request failed: {e}"),
                )
            })?;

        let bytes = resp.bytes().await.map_err(|e| {
            ApiError::service_unavailable(
                "wechat_upstream_error",
                format!("read stable_token body failed: {e}"),
            )
        })?;
        let parsed: StableTokenResp = serde_json::from_slice(&bytes).map_err(|e| {
            ApiError::service_unavailable(
                "wechat_upstream_error",
                format!("parse stable_token JSON failed: {e}"),
            )
        })?;

        if let Some(errcode) = parsed.errcode.filter(|&c| c != 0) {
            let msg = parsed.errmsg.unwrap_or_else(|| "unknown error".to_string());
            return Err(ApiError::service_unavailable(
                "wechat_upstream_error",
                format!("WeChat stable_token error ({errcode}): {msg}"),
            ));
        }

        let access_token = parsed
            .access_token
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ApiError::service_unavailable(
                    "wechat_upstream_error",
                    "missing access_token in stable_token response",
                )
            })?;
        let ttl = parsed
            .expires_in
            .unwrap_or(7200)
            .saturating_sub(300)
            .max(60);
        let _ = store.set_ex(&cache_key, &access_token, ttl).await;
        Ok(access_token)
    }

    async fn fetch_wxacode(
        &self,
        access_token: &str,
        scene: &str,
        page: &str,
    ) -> Result<String, RetryOrError> {
        let check_path = self.env_version == "release";
        let resp = self
            .http
            .post("https://api.weixin.qq.com/wxa/getwxacodeunlimit")
            .query(&[("access_token", access_token)])
            .json(&json!({
                "scene": scene,
                "page": page,
                "env_version": &self.env_version,
                "check_path": check_path,
                "width": 280,
            }))
            .send()
            .await
            .map_err(|e| {
                RetryOrError::Fatal(ApiError::service_unavailable(
                    "wechat_upstream_error",
                    format!("getwxacodeunlimit failed: {e}"),
                ))
            })?;

        let bytes = resp.bytes().await.map_err(|e| {
            RetryOrError::Fatal(ApiError::service_unavailable(
                "wechat_upstream_error",
                format!("read wxacode bytes failed: {e}"),
            ))
        })?;

        if bytes.starts_with(b"{") {
            if let Ok(err) = serde_json::from_slice::<WxApiErrorResp>(&bytes) {
                let code = err.errcode.unwrap_or(-1);
                if matches!(code, 40001 | 40014 | 42001) {
                    return Err(RetryOrError::ExpiredToken);
                }
                let msg = err.errmsg.unwrap_or_else(|| "unknown error".to_string());
                return Err(RetryOrError::Fatal(ApiError::service_unavailable(
                    "wechat_qr_failed",
                    format!("WeChat getwxacodeunlimit error ({code}): {msg}"),
                )));
            }
        }

        if bytes.is_empty() {
            return Err(RetryOrError::Fatal(ApiError::service_unavailable(
                "wechat_qr_failed",
                "WeChat returned empty QR image",
            )));
        }

        Ok(format!("data:image/png;base64,{}", STANDARD.encode(&bytes)))
    }
    pub async fn send_subscribe_message(
        &self,
        openid: &str,
        template_id: &str,
        page: Option<&str>,
        data: serde_json::Value,
        store: &dyn EphemeralStore,
    ) -> Result<WechatSubscribeSendOutcome, ApiError> {
        let openid = openid.trim();
        let template_id = template_id.trim();
        if openid.is_empty() || template_id.is_empty() {
            return Err(ApiError::bad_request(
                "invalid_subscribe_payload",
                "openid and template_id must not be empty",
            ));
        }

        let (Some(appid), Some(secret)) = (self.appid.as_deref(), self.secret.as_deref()) else {
            if self.allow_dev_auth {
                return Ok(WechatSubscribeSendOutcome::SkippedDevMode);
            }
            return Err(ApiError::service_unavailable(
                "wechat_not_configured",
                "WX_APPID / WX_SECRET are not configured",
            ));
        };

        let token = self.get_stable_token(appid, secret, store, false).await?;
        match self
            .post_subscribe_message(&token, openid, template_id, page, &data)
            .await
        {
            Ok(outcome) => Ok(outcome),
            Err(RetryOrError::ExpiredToken) => {
                let fresh = self.get_stable_token(appid, secret, store, true).await?;
                self.post_subscribe_message(&fresh, openid, template_id, page, &data)
                    .await
                    .map_err(|e| match e {
                        RetryOrError::ExpiredToken => ApiError::service_unavailable(
                            "wechat_upstream_error",
                            "WeChat access_token remained invalid after refresh",
                        ),
                        RetryOrError::Fatal(api_err) => api_err,
                    })
            }
            Err(RetryOrError::Fatal(api_err)) => Err(api_err),
        }
    }

    async fn post_subscribe_message(
        &self,
        access_token: &str,
        openid: &str,
        template_id: &str,
        page: Option<&str>,
        data: &serde_json::Value,
    ) -> Result<WechatSubscribeSendOutcome, RetryOrError> {
        let miniprogram_state = match self.env_version.as_str() {
            "release" => "formal",
            "develop" => "developer",
            _ => "trial",
        };
        let mut body = json!({
            "touser": openid,
            "template_id": template_id,
            "miniprogram_state": miniprogram_state,
            "lang": "zh_CN",
            "data": data,
        });
        if let Some(p) = page.map(str::trim).filter(|s| !s.is_empty()) {
            body["page"] = json!(p);
        }

        let resp = self
            .http
            .post("https://api.weixin.qq.com/cgi-bin/message/subscribe/send")
            .query(&[("access_token", access_token)])
            .json(&body)
            .send()
            .await
            .map_err(|e| {
                RetryOrError::Fatal(ApiError::service_unavailable(
                    "wechat_upstream_error",
                    format!("subscribe/send failed: {e}"),
                ))
            })?;

        let bytes = resp.bytes().await.map_err(|e| {
            RetryOrError::Fatal(ApiError::service_unavailable(
                "wechat_upstream_error",
                format!("read subscribe/send body failed: {e}"),
            ))
        })?;
        let parsed: WxApiErrorResp = serde_json::from_slice(&bytes).map_err(|e| {
            RetryOrError::Fatal(ApiError::service_unavailable(
                "wechat_upstream_error",
                format!("parse subscribe/send JSON failed: {e}"),
            ))
        })?;

        match parsed.errcode.unwrap_or(0) {
            0 => Ok(WechatSubscribeSendOutcome::Sent),
            43101 => Ok(WechatSubscribeSendOutcome::RefusedOrExpired),
            40001 | 40014 | 42001 => Err(RetryOrError::ExpiredToken),
            code => {
                let msg = parsed.errmsg.unwrap_or_else(|| "unknown error".to_string());
                Err(RetryOrError::Fatal(ApiError::service_unavailable(
                    "wechat_subscribe_failed",
                    format!("WeChat subscribe/send error ({code}): {msg}"),
                )))
            }
        }
    }

    /// Generate a WeChat Mini Program URL Link (`https://wxaurl.cn/...`) that opens the
    /// Mini Program directly when tapped in WeChat chats or mobile browsers.
    /// Max validity enforced by WeChat is 30 days (`expire_type = 1`).
    pub async fn generate_url_link(
        &self,
        path: &str,
        query: &str,
        expire_interval_days: u32,
        store: &dyn EphemeralStore,
    ) -> Result<String, ApiError> {
        let (appid, secret) = match (&self.appid, &self.secret) {
            (Some(a), Some(s)) if !a.is_empty() && !s.is_empty() => (a.as_str(), s.as_str()),
            _ => {
                return Err(ApiError::service_unavailable(
                    "wechat_not_configured",
                    "WeChat Mini Program credentials are not configured",
                ));
            }
        };

        let page_path = path.trim().trim_start_matches('/');
        let query_str = query.trim();
        let days = expire_interval_days.clamp(1, 30);

        for attempt in 0..2 {
            let access_token = self
                .get_stable_token(appid, secret, store, attempt > 0)
                .await?;
            match self
                .fetch_url_link(&access_token, page_path, query_str, days)
                .await
            {
                Ok(link) => return Ok(link),
                Err(RetryOrError::ExpiredToken) if attempt == 0 => {
                    tracing::warn!("WeChat access_token rejected by generate_urllink, refreshing");
                    continue;
                }
                Err(RetryOrError::ExpiredToken) => {
                    return Err(ApiError::service_unavailable(
                        "wechat_upstream_error",
                        "WeChat access_token remained invalid after refresh",
                    ));
                }
                Err(RetryOrError::Fatal(e)) => return Err(e),
            }
        }
        unreachable!()
    }

    async fn fetch_url_link(
        &self,
        access_token: &str,
        path: &str,
        query: &str,
        expire_interval_days: u32,
    ) -> Result<String, RetryOrError> {
        let resp = self
            .http
            .post("https://api.weixin.qq.com/wxa/generate_urllink")
            .query(&[("access_token", access_token)])
            .json(&json!({
                "path": path,
                "query": query,
                "env_version": &self.env_version,
                "expire_type": 1,
                "expire_interval": expire_interval_days,
            }))
            .send()
            .await
            .map_err(|e| {
                RetryOrError::Fatal(ApiError::service_unavailable(
                    "wechat_upstream_error",
                    format!("generate_urllink failed: {e}"),
                ))
            })?;

        let bytes = resp.bytes().await.map_err(|e| {
            RetryOrError::Fatal(ApiError::service_unavailable(
                "wechat_upstream_error",
                format!("read generate_urllink body failed: {e}"),
            ))
        })?;

        let parsed: UrlLinkResp = serde_json::from_slice(&bytes).map_err(|e| {
            RetryOrError::Fatal(ApiError::service_unavailable(
                "wechat_upstream_error",
                format!("parse generate_urllink JSON failed: {e}"),
            ))
        })?;

        if let Some(code) = parsed.errcode.filter(|&c| c != 0) {
            if matches!(code, 40001 | 40014 | 42001) {
                return Err(RetryOrError::ExpiredToken);
            }
            let msg = parsed.errmsg.unwrap_or_else(|| "unknown error".to_string());
            return Err(RetryOrError::Fatal(ApiError::service_unavailable(
                "wechat_urllink_failed",
                format!("WeChat generate_urllink error ({code}): {msg}"),
            )));
        }

        parsed
            .url_link
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                RetryOrError::Fatal(ApiError::service_unavailable(
                    "wechat_urllink_failed",
                    "WeChat returned empty url_link",
                ))
            })
    }
}

#[derive(Debug, Deserialize)]
struct UrlLinkResp {
    errcode: Option<i64>,
    errmsg: Option<String>,
    url_link: Option<String>,
}

enum RetryOrError {
    ExpiredToken,
    Fatal(ApiError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ephemeral::MemoryStore;

    #[tokio::test]
    async fn dev_mode_weapp_and_qr_mint_work_without_wechat_creds() {
        let client = WechatClient::new(
            None,
            None,
            "pages/qr-confirm/index".to_string(),
            "trial".to_string(),
            true,
        );
        let sess = client.code2session("dev:tester1").await.unwrap();
        assert_eq!(sess.appid, "wx_dev");
        assert_eq!(sess.openid, "tester1");
        assert!(client.code2session("real_code").await.is_err());

        let store = MemoryStore::new();
        let data_url = client
            .mint_qr_code_data_url("0123456789abcdef0123456789abcdef", &store)
            .await
            .unwrap();
        assert!(data_url.starts_with("data:image/svg+xml;base64,"));

        let outcome = client
            .send_subscribe_message(
                "tester1",
                "tmpl_daily_001",
                Some("pages/index/index"),
                json!({ "thing1": { "value": "今日象棋残局已更新" } }),
                &store,
            )
            .await
            .unwrap();
        assert_eq!(outcome, WechatSubscribeSendOutcome::SkippedDevMode);
        assert!(client
            .send_subscribe_message("", "tmpl_daily_001", None, json!({}), &store)
            .await
            .is_err());
        assert!(client
            .generate_url_link("pages/index/index", "scene=s_0123456789", 30, &store)
            .await
            .is_err());
    }
}
