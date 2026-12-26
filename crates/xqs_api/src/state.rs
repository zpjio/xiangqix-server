//! Shared application state.

use std::sync::Arc;

use sqlx::PgPool;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::config::Config;
use crate::ephemeral::EphemeralStore;
use crate::jwt::JwtKeys;
use crate::providers::apple::AppleAuthClient;
use crate::providers::dolopay::DoloPayClient;
use crate::providers::email::EmailSender;
use crate::providers::oss::OssClient;
use crate::providers::vision::VisionClient;
use crate::providers::vision_local::LocalVisionEngine;
use crate::providers::wechat::WechatClient;
use crate::routes::download_channel::DownloadChannel;

#[derive(Clone)]
pub struct AppState {
    pub config: Config,
    pub db: PgPool,
    pub ephemeral: Arc<dyn EphemeralStore>,
    pub jwt: Arc<JwtKeys>,
    pub wechat: Arc<WechatClient>,
    pub apple: Arc<AppleAuthClient>,
    pub email: Arc<EmailSender>,
    pub dolopay: Arc<DoloPayClient>,
    pub vision: Arc<VisionClient>,
    pub local_vision: Arc<LocalVisionEngine>,
    pub oss: Option<Arc<OssClient>>,
    /// 分发桶客户端（`xqnn/` 前缀权重等），未配置时回落到主桶。
    pub oss_dist: Option<Arc<OssClient>>,
    pub qr_notify: broadcast::Sender<Uuid>,
    pub openapi_json: serde_json::Value,
    /// 下载通道配置缓存：`(channel, last_refresh)`；None 表示尚未加载。
    pub download_channel: Arc<tokio::sync::RwLock<Option<(DownloadChannel, std::time::Instant)>>>,
}
