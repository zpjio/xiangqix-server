//! Shared application state.

use std::sync::Arc;

use sqlx::PgPool;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::config::Config;
use crate::ephemeral::EphemeralStore;
use crate::jwt::JwtKeys;
use crate::providers::dolopay::DoloPayClient;
use crate::providers::email::EmailSender;
use crate::providers::oss::OssClient;
use crate::providers::wechat::WechatClient;

#[derive(Clone)]
pub struct AppState {
    pub config: Config,
    pub db: PgPool,
    pub ephemeral: Arc<dyn EphemeralStore>,
    pub jwt: Arc<JwtKeys>,
    pub wechat: Arc<WechatClient>,
    pub email: Arc<EmailSender>,
    pub dolopay: Arc<DoloPayClient>,
    pub oss: Option<Arc<OssClient>>,
    pub qr_notify: broadcast::Sender<Uuid>,
    pub openapi_json: serde_json::Value,
}
