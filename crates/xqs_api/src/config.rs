//! Environment configuration for `xiangqix-server`.

use std::path::PathBuf;

use xq_sync_proto::{MetaFeatureFlags, MetaMinClientVersions};

pub const DEFAULT_CORS_ORIGINS: &[&str] = &[
    "capacitor://localhost",
    "https://localhost",
    "https://appassets.xiangqix.local",
    "https://xiangqix.com",
    "https://www.xiangqix.com",
    "https://m.xiangqix.com",
    "http://localhost:10086",
];

pub fn default_cors_origins() -> Vec<String> {
    DEFAULT_CORS_ORIGINS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

fn merge_cors_origins(extra_csv: Option<&str>) -> Vec<String> {
    let mut out = default_cors_origins();
    if let Some(raw) = extra_csv {
        for origin in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if !out.iter().any(|existing| existing == origin) {
                out.push(origin.to_string());
            }
        }
    }
    out
}

#[derive(Clone, Debug)]
pub struct WeappSubscribeFieldMap {
    pub template_id: Option<String>,
    pub title_key: String,
    pub detail_key: String,
    pub time_key: Option<String>,
}

impl Default for WeappSubscribeFieldMap {
    fn default() -> Self {
        Self {
            template_id: None,
            title_key: "thing1".to_string(),
            detail_key: "thing2".to_string(),
            time_key: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct WeappSubscribeConfig {
    pub account: WeappSubscribeFieldMap,
    pub daily_train: WeappSubscribeFieldMap,
    pub challenge: WeappSubscribeFieldMap,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub bind_addr: String,
    pub database_url: String,
    pub redis_url: String,
    pub auto_migrate: bool,
    pub log_json: bool,
    pub cors_origins: Vec<String>,
    pub cors_allow_any: bool,
    pub jwt_private_key_hex: Option<String>,
    pub jwt_issuer: String,
    pub access_ttl_sec: u64,
    pub refresh_ttl_days: i64,
    pub allow_dev_auth: bool,
    pub wx_appid: Option<String>,
    pub wx_secret: Option<String>,
    pub wx_qr_page: String,
    pub wx_env_version: String,
    pub weapp_subscribe: WeappSubscribeConfig,
    /// Sign in with Apple configuration (dedicated Sign in with Apple .p8 key from developer.apple.com/account/resources/authkeys/list).
    pub apple_team_id: Option<String>,
    pub apple_key_id: Option<String>,
    pub apple_private_key_p8: Option<String>,
    pub apple_client_ids: Vec<String>,
    pub smtp_host: Option<String>,
    pub smtp_port: u16,
    pub smtp_user: Option<String>,
    pub smtp_pass: Option<String>,
    pub smtp_from: Option<String>,
    pub dolopay_base_url: Option<String>,
    pub dolopay_app_id: Option<String>,
    pub dolopay_app_secret: Option<String>,
    pub dolopay_notify_url: Option<String>,
    pub dolopay_return_url: Option<String>,
    pub admin_token: Option<String>,
    pub admin_access_mode: String,
    pub admin_session_ttl_sec: u64,
    /// Directory containing the built Vite admin SPA (`index.html` + `assets/`).
    pub admin_dist: Option<PathBuf>,
    /// When true, OTP rate limits use the rightmost valid `X-Forwarded-For` hop,
    /// otherwise a valid `X-Real-IP`. Enable only behind Caddy. A process exposed
    /// directly to the internet must leave this false.
    pub trust_proxy: bool,
    /// Whether `GET /openapi.json` is served. Defaults to `allow_dev_auth` in `from_env()`.
    pub expose_openapi: bool,
    /// Cross-address ceiling for email OTP sends per rolling hour. Minimum 1.
    pub email_otp_global_hourly_cap: u64,
    /// Optional store-review demo email (normalized lowercase). Active only when paired with `review_demo_otp`.
    pub review_demo_email: Option<String>,
    /// Fixed OTP code for `review_demo_email` (login purpose only; never applies to email bind).
    pub review_demo_otp: Option<String>,
    /// Optional Unix timestamp (seconds) after which the review demo OTP expires; `None` means no expiry.
    pub review_demo_expires_at: Option<i64>,
    /// Gentle welcome Pro trial duration in days granted once to brand-new accounts (0 disables).
    pub welcome_trial_days: u32,
    pub features: MetaFeatureFlags,
    pub min_client_versions: MetaMinClientVersions,
    /// OSS 内网下载配置 — 全部设置后启用内网代理下载
    pub oss_endpoint_internal: Option<String>,
    pub oss_bucket: Option<String>,
    /// 分发桶（如 `xiangqix-dist`）：`xqnn/` 前缀的引擎权重从该桶经内网读取。
    pub oss_dist_bucket: Option<String>,
    pub oss_access_key_id: Option<String>,
    pub oss_access_key_secret: Option<String>,
    /// OpenAI-compatible 拍照识谱模型配置（默认对接阿里云百炼 DashScope qwen-vl-max）
    pub vision_api_base: String,
    pub vision_api_key: Option<String>,
    pub vision_model: String,
    pub vision_timeout_sec: u64,
    pub vision_model_dir: Option<String>,
    pub vision_local_loc_model: Option<String>,
    pub vision_local_grid_model: Option<String>,
    pub vision_local_concurrency: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:8080".to_string(),
            database_url: "postgres://xqs:xqs@localhost:5432/xqs".to_string(),
            redis_url: "memory://".to_string(),
            auto_migrate: false,
            log_json: false,
            cors_origins: default_cors_origins(),
            cors_allow_any: false,
            jwt_private_key_hex: None,
            jwt_issuer: "xiangqix-server".to_string(),
            access_ttl_sec: 3600,
            refresh_ttl_days: 90,
            allow_dev_auth: false,
            wx_appid: None,
            wx_secret: None,
            wx_qr_page: "pages/qr-confirm/index".to_string(),
            wx_env_version: "release".to_string(),
            weapp_subscribe: WeappSubscribeConfig::default(),
            apple_team_id: None,
            apple_key_id: None,
            apple_private_key_p8: None,
            apple_client_ids: vec!["com.xiangqix.app".to_string()],
            smtp_host: None,
            smtp_port: 465,
            smtp_user: None,
            smtp_pass: None,
            smtp_from: None,
            dolopay_base_url: None,
            dolopay_app_id: None,
            dolopay_app_secret: None,
            dolopay_notify_url: None,
            dolopay_return_url: None,
            admin_token: None,
            admin_access_mode: "public".to_string(),
            admin_session_ttl_sec: 7200,
            admin_dist: None,
            trust_proxy: false,
            expose_openapi: true,
            email_otp_global_hourly_cap: 300,
            review_demo_email: None,
            review_demo_otp: None,
            review_demo_expires_at: None,
            welcome_trial_days: 7,
            features: MetaFeatureFlags {
                sync_enabled: true,
                ..MetaFeatureFlags::default()
            },
            min_client_versions: MetaMinClientVersions {
                desktop: "1.0.0".to_string(),
                weapp: "1.0.0".to_string(),
                h5: "1.0.0".to_string(),
            },
            oss_endpoint_internal: None,
            oss_bucket: None,
            oss_dist_bucket: None,
            oss_access_key_id: None,
            oss_access_key_secret: None,
            vision_api_base: crate::providers::vision::DEFAULT_VISION_API_BASE.to_string(),
            vision_api_key: None,
            vision_model: crate::providers::vision::DEFAULT_VISION_MODEL.to_string(),
            vision_timeout_sec: crate::providers::vision::DEFAULT_VISION_TIMEOUT_SEC,
            vision_model_dir: None,
            vision_local_loc_model: None,
            vision_local_grid_model: None,
            vision_local_concurrency:
                crate::providers::vision_local::DEFAULT_LOCAL_VISION_CONCURRENCY,
        }
    }
}

impl Config {
    pub fn from_env() -> Self {
        let mut cfg = Self {
            redis_url: "redis://localhost:6379".to_string(),
            ..Self::default()
        };

        if let Some(v) = env_non_empty("XQS_BIND") {
            cfg.bind_addr = v;
        }
        if let Some(v) = env_non_empty("DATABASE_URL") {
            cfg.database_url = v;
        }
        if let Some(v) = env_non_empty("REDIS_URL") {
            cfg.redis_url = v;
        }
        cfg.auto_migrate = env_bool("XQS_AUTO_MIGRATE", cfg.auto_migrate);
        cfg.log_json = matches!(
            std::env::var("XQS_LOG_FORMAT").as_deref(),
            Ok("json") | Ok("JSON")
        );
        cfg.cors_origins = merge_cors_origins(env_non_empty("XQS_CORS_ORIGINS").as_deref());
        cfg.cors_allow_any = env_bool("XQS_CORS_ALLOW_ANY", false);

        cfg.jwt_private_key_hex = env_non_empty("XQS_JWT_PRIVATE_KEY_HEX");
        if let Some(v) = env_non_empty("XQS_JWT_ISSUER") {
            cfg.jwt_issuer = v;
        }
        if let Some(v) = env_u64("XQS_ACCESS_TTL_SEC") {
            cfg.access_ttl_sec = v.max(60);
        }
        if let Some(v) = env_i64("XQS_REFRESH_TTL_DAYS") {
            cfg.refresh_ttl_days = v.max(1);
        }
        cfg.allow_dev_auth = env_bool("XQS_ALLOW_DEV_AUTH", false);
        cfg.trust_proxy = env_bool("XQS_TRUST_PROXY", false);
        cfg.expose_openapi = env_bool("XQS_EXPOSE_OPENAPI", cfg.allow_dev_auth);
        if let Some(v) = env_u64("XQS_EMAIL_OTP_HOURLY_CAP") {
            cfg.email_otp_global_hourly_cap = v.max(1);
        }
        cfg.review_demo_email =
            env_non_empty("XQS_REVIEW_DEMO_EMAIL").map(|s| s.to_ascii_lowercase());
        cfg.review_demo_otp = env_non_empty("XQS_REVIEW_DEMO_OTP");
        cfg.review_demo_expires_at = env_i64("XQS_REVIEW_DEMO_EXPIRES_AT");
        if let Some(v) = env_u64("XQS_WELCOME_TRIAL_DAYS") {
            cfg.welcome_trial_days = u32::try_from(v.min(90)).unwrap_or(7);
        }

        cfg.wx_appid = env_non_empty("WX_APPID");
        cfg.wx_secret = env_non_empty("WX_SECRET");
        if let Some(v) = env_non_empty("WX_QR_PAGE") {
            cfg.wx_qr_page = v;
        }
        if let Some(v) = env_non_empty("WX_ENV_VERSION") {
            if matches!(v.as_str(), "release" | "trial" | "develop") {
                cfg.wx_env_version = v;
            }
        }
        cfg.weapp_subscribe.account.template_id = env_non_empty("WX_SUB_ACCOUNT_TEMPLATE_ID");
        cfg.weapp_subscribe.daily_train.template_id =
            env_non_empty("WX_SUB_DAILY_TRAIN_TEMPLATE_ID");
        cfg.weapp_subscribe.challenge.template_id = env_non_empty("WX_SUB_CHALLENGE_TEMPLATE_ID");
        if let Some(v) = env_non_empty("WX_SUB_ACCOUNT_TITLE_KEY") {
            cfg.weapp_subscribe.account.title_key = v;
        }
        if let Some(v) = env_non_empty("WX_SUB_ACCOUNT_DETAIL_KEY") {
            cfg.weapp_subscribe.account.detail_key = v;
        }
        cfg.weapp_subscribe.account.time_key = env_non_empty("WX_SUB_ACCOUNT_TIME_KEY");
        if let Some(v) = env_non_empty("WX_SUB_DAILY_TRAIN_TITLE_KEY") {
            cfg.weapp_subscribe.daily_train.title_key = v;
        }
        if let Some(v) = env_non_empty("WX_SUB_DAILY_TRAIN_DETAIL_KEY") {
            cfg.weapp_subscribe.daily_train.detail_key = v;
        }
        cfg.weapp_subscribe.daily_train.time_key = env_non_empty("WX_SUB_DAILY_TRAIN_TIME_KEY");
        if let Some(v) = env_non_empty("WX_SUB_CHALLENGE_TITLE_KEY") {
            cfg.weapp_subscribe.challenge.title_key = v;
        }
        if let Some(v) = env_non_empty("WX_SUB_CHALLENGE_DETAIL_KEY") {
            cfg.weapp_subscribe.challenge.detail_key = v;
        }
        cfg.weapp_subscribe.challenge.time_key = env_non_empty("WX_SUB_CHALLENGE_TIME_KEY");

        cfg.apple_team_id = env_non_empty("XQS_APPLE_TEAM_ID");
        cfg.apple_key_id = env_non_empty("XQS_APPLE_KEY_ID");
        cfg.apple_private_key_p8 = env_non_empty("XQS_APPLE_PRIVATE_KEY_P8").or_else(|| {
            env_non_empty("XQS_APPLE_PRIVATE_KEY_PATH").and_then(|p| match std::fs::read_to_string(&p) {
                Ok(content) if !content.trim().is_empty() => Some(content),
                Ok(_) => None,
                Err(err) => {
                    tracing::warn!(path = %p, error = %err, "failed to read XQS_APPLE_PRIVATE_KEY_PATH");
                    None
                }
            })
        });
        if let Some(raw_clients) = env_non_empty("XQS_APPLE_CLIENT_IDS") {
            let parsed: Vec<String> = raw_clients
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            if !parsed.is_empty() {
                cfg.apple_client_ids = parsed;
            }
        }

        cfg.smtp_host = env_non_empty("XQS_SMTP_HOST");
        if let Some(p) = env_u64("XQS_SMTP_PORT") {
            if let Ok(port) = u16::try_from(p) {
                cfg.smtp_port = port;
            }
        }
        cfg.smtp_user = env_non_empty("XQS_SMTP_USER");
        cfg.smtp_pass = env_non_empty("XQS_SMTP_PASS");
        cfg.smtp_from = env_non_empty("XQS_SMTP_FROM");

        cfg.dolopay_base_url = env_non_empty("XQS_DOLOPAY_BASE_URL");
        cfg.dolopay_app_id = env_non_empty("XQS_DOLOPAY_APP_ID");
        cfg.dolopay_app_secret = env_non_empty("XQS_DOLOPAY_APP_SECRET");
        cfg.dolopay_notify_url = env_non_empty("XQS_DOLOPAY_NOTIFY_URL");
        cfg.dolopay_return_url = env_non_empty("XQS_DOLOPAY_RETURN_URL");

        cfg.admin_token = env_non_empty("XQS_ADMIN_TOKEN");
        if let Some(mode) = env_non_empty("XQS_ADMIN_ACCESS_MODE") {
            let lower = mode.to_ascii_lowercase();
            if matches!(lower.as_str(), "public" | "loopback" | "disabled") {
                cfg.admin_access_mode = lower;
            }
        }
        if let Some(ttl) = env_u64("XQS_ADMIN_SESSION_TTL_SEC") {
            cfg.admin_session_ttl_sec = ttl.clamp(300, 86_400);
        }

        if let Some(path) = env_non_empty("XQS_ADMIN_DIST") {
            cfg.admin_dist = Some(PathBuf::from(path));
        } else {
            let default_dist = PathBuf::from("/usr/local/share/xiangqix-admin");
            if default_dist.is_dir() {
                cfg.admin_dist = Some(default_dist);
            }
        }

        let wx_configured = cfg.wx_appid.is_some() && cfg.wx_secret.is_some();
        let apple_configured = cfg.apple_team_id.is_some()
            && cfg.apple_key_id.is_some()
            && cfg.apple_private_key_p8.is_some()
            && !cfg.apple_client_ids.is_empty();
        let smtp_configured = cfg.smtp_host.is_some()
            && cfg.smtp_user.is_some()
            && cfg.smtp_pass.is_some()
            && cfg.smtp_from.is_some();

        let dolopay_configured = cfg.dolopay_base_url.is_some()
            && cfg.dolopay_app_id.is_some()
            && cfg.dolopay_app_secret.is_some();

        if let Some(v) = env_non_empty("XQS_VISION_API_BASE") {
            cfg.vision_api_base = v;
        }
        cfg.vision_api_key = env_non_empty("XQS_VISION_API_KEY");
        if let Some(v) = env_non_empty("XQS_VISION_MODEL") {
            cfg.vision_model = v;
        }
        if let Some(v) = env_u64("XQS_VISION_TIMEOUT_SEC") {
            cfg.vision_timeout_sec = v.clamp(5, 45);
        }
        cfg.vision_model_dir = env_non_empty("XQS_VISION_MODEL_DIR");
        cfg.vision_local_loc_model = env_non_empty("XQS_VISION_LOCAL_LOC_MODEL");
        cfg.vision_local_grid_model = env_non_empty("XQS_VISION_LOCAL_GRID_MODEL");
        if let Some(c) = env_u64("XQS_VISION_LOCAL_CONCURRENCY") {
            cfg.vision_local_concurrency = usize::try_from(c.clamp(1, 8)).unwrap_or(2);
        }
        let vision_configured = cfg.vision_api_key.is_some()
            || cfg.vision_model_dir.is_some()
            || (cfg.vision_local_loc_model.is_some() && cfg.vision_local_grid_model.is_some());

        cfg.features = MetaFeatureFlags {
            sync_enabled: env_bool("XQS_FLAG_SYNC_ENABLED", true),
            weapp_login_enabled: env_bool(
                "XQS_FLAG_WEAPP_LOGIN_ENABLED",
                wx_configured || cfg.allow_dev_auth,
            ),
            qr_weapp_login_enabled: env_bool(
                "XQS_FLAG_QR_WEAPP_LOGIN_ENABLED",
                wx_configured || cfg.allow_dev_auth,
            ),
            email_login_enabled: env_bool(
                "XQS_FLAG_EMAIL_LOGIN_ENABLED",
                smtp_configured || cfg.allow_dev_auth,
            ),
            email_bind_enabled: env_bool(
                "XQS_FLAG_EMAIL_BIND_ENABLED",
                smtp_configured || cfg.allow_dev_auth,
            ),
            apple_login_enabled: env_bool(
                "XQS_FLAG_APPLE_LOGIN_ENABLED",
                apple_configured || cfg.allow_dev_auth,
            ),
            sms_login_enabled: env_bool("XQS_FLAG_SMS_LOGIN_ENABLED", false),
            redeem_ui_enabled: env_bool("XQS_FLAG_REDEEM_UI_ENABLED", false),
            cloud_books_enabled: env_bool("XQS_FLAG_CLOUD_BOOKS_ENABLED", false),
            vision_enabled: env_bool("XQS_FLAG_VISION_ENABLED", vision_configured),
            login_nudges_enabled: env_bool("XQS_FLAG_LOGIN_NUDGES_ENABLED", false),
            billing_enabled: env_bool("XQS_FLAG_BILLING_ENABLED", dolopay_configured),
        };

        if let Some(v) = env_non_empty("XQS_MIN_DESKTOP_VERSION") {
            cfg.min_client_versions.desktop = v;
        }
        if let Some(v) = env_non_empty("XQS_MIN_WEAPP_VERSION") {
            cfg.min_client_versions.weapp = v;
        }
        if let Some(v) = env_non_empty("XQS_MIN_H5_VERSION") {
            cfg.min_client_versions.h5 = v;
        }

        cfg.oss_endpoint_internal = env_non_empty("XQS_OSS_INTERNAL_ENDPOINT");
        cfg.oss_bucket = env_non_empty("XQS_OSS_BUCKET");
        cfg.oss_dist_bucket = env_non_empty("XQS_OSS_DIST_BUCKET");
        cfg.oss_access_key_id = env_non_empty("XQS_OSS_ACCESS_KEY_ID");
        cfg.oss_access_key_secret = env_non_empty("XQS_OSS_ACCESS_KEY_SECRET");

        cfg
    }

    /// Returns the active fixed OTP for `normalized_email` when the store-review demo account
    /// is configured, matches `normalized_email`, and has not expired at `now_ts` (Unix seconds).
    pub fn active_review_demo_otp(&self, normalized_email: &str, now_ts: i64) -> Option<&str> {
        let demo_email = self.review_demo_email.as_deref()?.trim();
        let demo_otp = self.review_demo_otp.as_deref()?.trim();
        if demo_email.is_empty() || demo_otp.len() < 6 {
            return None;
        }
        if let Some(exp) = self.review_demo_expires_at {
            if now_ts >= exp {
                return None;
            }
        }
        if normalized_email.eq_ignore_ascii_case(demo_email) {
            Some(demo_otp)
        } else {
            None
        }
    }

    pub fn login_methods(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.features.weapp_login_enabled {
            out.push("weapp".to_string());
        }
        if self.features.qr_weapp_login_enabled {
            out.push("qr_weapp".to_string());
        }
        if self.features.email_login_enabled {
            out.push("email".to_string());
        }
        if self.features.apple_login_enabled {
            out.push("apple".to_string());
        }
        if self.features.sms_login_enabled {
            out.push("sms".to_string());
        }
        out
    }
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn env_bool(key: &str, default: bool) -> bool {
    match std::env::var(key) {
        Ok(v) => matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
        Err(_) => default,
    }
}

fn env_u64(key: &str) -> Option<u64> {
    std::env::var(key).ok()?.trim().parse::<u64>().ok()
}

fn env_i64(key: &str) -> Option<i64> {
    std::env::var(key).ok()?.trim().parse::<i64>().ok()
}

#[cfg(test)]
mod tests {
    use super::{merge_cors_origins, Config, DEFAULT_CORS_ORIGINS};

    #[test]
    fn merge_cors_origins_preserves_defaults_and_dedups_extras() {
        let defaults_only = merge_cors_origins(None);
        assert_eq!(defaults_only.len(), DEFAULT_CORS_ORIGINS.len());
        for expected in DEFAULT_CORS_ORIGINS {
            assert!(defaults_only.iter().any(|o| o == expected));
        }

        let empty_str = merge_cors_origins(Some("  ,  "));
        assert_eq!(empty_str, defaults_only);

        let merged = merge_cors_origins(Some(
            "https://xiangqix.com, https://staging.xiangqix.com, http://localhost:10086, https://app.example.com",
        ));
        assert_eq!(merged.len(), DEFAULT_CORS_ORIGINS.len() + 2);
        assert!(merged.iter().any(|o| o == "https://staging.xiangqix.com"));
        assert!(merged.iter().any(|o| o == "https://app.example.com"));
    }

    #[test]
    fn active_review_demo_otp_validates_email_length_and_optional_expiry() {
        let mut cfg = Config::default();
        assert_eq!(
            cfg.active_review_demo_otp("review@xiangqix.com", 1000),
            None
        );

        cfg.review_demo_email = Some("Review@XiangqiX.com".to_string());
        cfg.review_demo_otp = Some("12345".to_string());
        assert_eq!(
            cfg.active_review_demo_otp("review@xiangqix.com", 1000),
            None
        );

        cfg.review_demo_otp = Some("849201".to_string());
        assert_eq!(
            cfg.active_review_demo_otp("review@xiangqix.com", 1000),
            Some("849201")
        );
        assert_eq!(cfg.active_review_demo_otp("other@xiangqix.com", 1000), None);

        cfg.review_demo_expires_at = Some(2000);
        assert_eq!(
            cfg.active_review_demo_otp("review@xiangqix.com", 1999),
            Some("849201")
        );
        assert_eq!(
            cfg.active_review_demo_otp("review@xiangqix.com", 2000),
            None
        );
        assert_eq!(
            cfg.active_review_demo_otp("review@xiangqix.com", 2500),
            None
        );
    }
}
