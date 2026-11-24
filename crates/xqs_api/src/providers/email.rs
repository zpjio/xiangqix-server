//! SMTP email OTP delivery (Aliyun DirectMail compatible) with dev-mode log fallback.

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

    pub async fn send_otp(&self, to_email: &str, code: &str) -> Result<(), ApiError> {
        let (Some(host), Some(user), Some(pass), Some(from)) = (
            self.host.as_deref(),
            self.user.as_deref(),
            self.pass.as_deref(),
            self.from.as_deref(),
        ) else {
            if self.allow_dev_auth {
                tracing::info!(email = %to_email, code = %code, "DEV MODE email OTP");
                return Ok(());
            }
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

        let body = format!(
            "您的象棋X 邮箱验证码为：{code}\n\n验证码 10 分钟内有效，请勿泄露给他人。如非本人操作请忽略本邮件。\n\nXiangqiX Email Verification Code: {code} (valid for 10 minutes).\n"
        );

        let message = Message::builder()
            .from(from_mailbox)
            .to(to_mailbox)
            .subject("【象棋X】邮箱验证码")
            .header(ContentType::TEXT_PLAIN)
            .body(body)
            .map_err(|e| ApiError::internal(format!("build OTP email failed: {e}")))?;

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
            ApiError::service_unavailable("smtp_send_failed", format!("send OTP email failed: {e}"))
        })?;

        Ok(())
    }
}
