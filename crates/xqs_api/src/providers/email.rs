//! SMTP email OTP delivery (Aliyun DirectMail compatible) with dev-mode log fallback.

use chrono::{DateTime, Duration, Utc};
use lettre::message::{header::ContentType, Mailbox};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::error::ApiError;

#[derive(Clone)]
pub struct EmailSender {
    host: Option<String>,
    port: u16,
    user: Option<String>,
    pass: Option<String>,
    from: Option<String>,
    allow_dev_auth: bool,
}

impl EmailSender {
    pub fn new(
        host: Option<String>,
        port: u16,
        user: Option<String>,
        pass: Option<String>,
        from: Option<String>,
        allow_dev_auth: bool,
    ) -> Self {
        Self {
            host,
            port,
            user,
            pass,
            from,
            allow_dev_auth,
        }
    }

    pub fn is_configured(&self) -> bool {
        self.host.is_some() && self.user.is_some() && self.pass.is_some() && self.from.is_some()
    }

    async fn send_plain_text(
        &self,
        to_email: &str,
        subject: &str,
        body: String,
    ) -> Result<(), ApiError> {
        let (Some(host), Some(user), Some(pass), Some(from)) = (
            self.host.as_deref(),
            self.user.as_deref(),
            self.pass.as_deref(),
            self.from.as_deref(),
        ) else {
            return Err(ApiError::service_unavailable(
                "email_not_configured",
                "SMTP settings are not configured",
            ));
        };

        let from_mailbox: Mailbox = from.parse().map_err(|e| {
            ApiError::internal(format!("invalid XQS_SMTP_FROM address '{from}': {e}"))
        })?;
        let to_mailbox: Mailbox = to_email.parse().map_err(|_| {
            ApiError::bad_request("invalid_email", "email address format is invalid")
        })?;

        let message = Message::builder()
            .from(from_mailbox)
            .to(to_mailbox)
            .subject(subject)
            .header(ContentType::TEXT_PLAIN)
            .body(body)
            .map_err(|e| ApiError::internal(format!("build email failed: {e}")))?;

        let creds = Credentials::new(user.to_string(), pass.to_string());
        let builder = if self.port == 587 {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
        } else {
            AsyncSmtpTransport::<Tokio1Executor>::relay(host)
        }
        .map_err(|e| {
            ApiError::service_unavailable("smtp_config_error", format!("SMTP relay: {e}"))
        })?;

        let mailer = builder
            .port(self.port)
            .credentials(creds)
            .timeout(Some(std::time::Duration::from_secs(10)))
            .build();

        mailer.send(message).await.map_err(|e| {
            ApiError::service_unavailable("smtp_send_failed", format!("send email failed: {e}"))
        })?;

        Ok(())
    }

    pub async fn send_otp(&self, to_email: &str, code: &str) -> Result<(), ApiError> {
        if !self.is_configured() && self.allow_dev_auth {
            tracing::info!(email = %to_email, code = %code, "DEV MODE email OTP");
            return Ok(());
        }
        let body = format!(
            "您的象棋X 邮箱验证码为：{code}\n\n验证码 10 分钟内有效，请勿泄露给他人。如非本人操作请忽略本邮件。\n\nXiangqiX Email Verification Code: {code} (valid for 10 minutes).\n"
        );
        self.send_plain_text(to_email, "【象棋X】邮箱验证码", body)
            .await
    }

    /// Best-effort welcome email sent on new email registration or first-time email binding.
    /// Guides users to download the desktop app from https://www.xiangqix.com for full-screen
    /// engine analysis and cross-device sync.
    pub async fn send_welcome_desktop_guide(
        &self,
        to_email: &str,
        trial_ends_at: Option<DateTime<Utc>>,
        trial_days: u32,
    ) -> Result<(), ApiError> {
        if !self.is_configured() {
            if self.allow_dev_auth {
                tracing::info!(
                    email = %to_email,
                    trial_days = trial_days,
                    "DEV MODE welcome desktop guide email"
                );
            }
            return Ok(());
        }

        let trial_paragraph = match trial_ends_at {
            Some(ends_at) if trial_days > 0 => {
                let utc8_date = (ends_at + Duration::hours(8)).format("%Y-%m-%d");
                format!(
                    "已为您静默开启 {trial_days} 天 Pro 体验（至 {utc8_date}），到期后自动恢复免费账号，绝不自动扣费。\n\n"
                )
            }
            _ => String::new(),
        };

        let body = format!(
            "您好，欢迎加入象棋X！\n\n{trial_paragraph}同一账号支持手机与电脑无缝云同步（棋谱、错题档案、段位与会员权益互通）。如需大屏深度复盘与更强本地引擎算力，推荐在电脑端访问官网下载象棋X桌面版：\nhttps://www.xiangqix.com\n\n本地棋盘、引擎分析与棋谱库永久免费使用，祝您弈棋愉快。\n"
        );

        self.send_plain_text(
            to_email,
            "【象棋X】欢迎加入 · 电脑桌面版与跨端同步指南",
            body,
        )
        .await
    }
}
