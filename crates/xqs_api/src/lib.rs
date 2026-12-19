//! `xqs_api` router, middleware stack, security primitives, and database migrations.

pub mod config;
pub mod ephemeral;
pub mod error;
pub mod extractors;
pub mod jwt;
pub mod openapi;
pub mod providers;
pub mod routes;
pub mod services;
pub mod state;

use std::sync::Arc;
use std::time::Duration;

use axum::extract::DefaultBodyLimit;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::routing::{delete, get, post};
use axum::Router;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use tokio::sync::broadcast;
use tower_http::compression::CompressionLayer;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

pub use config::Config;
use ephemeral::build_ephemeral_store;
use jwt::JwtKeys;
use providers::dolopay::DoloPayClient;
use providers::email::EmailSender;
use providers::oss::OssClient;
use providers::wechat::WechatClient;
pub use state::AppState;

/// Creates a lazy PostgreSQL connection pool (does not establish a TCP connection until queried).
pub fn lazy_pg_pool(database_url: &str) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(5))
        .connect_lazy(database_url)
}

/// Runs embedded SQL migrations from `migrations/`.
pub async fn run_migrations(pool: &PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    sqlx::migrate!("../../migrations").run(pool).await
}

/// Constructs the full `AppState` and Axum `Router` from `Config`.
pub fn build_app(config: Config) -> Result<Router, String> {
    let db =
        lazy_pg_pool(&config.database_url).map_err(|e| format!("invalid DATABASE_URL: {e}"))?;
    let ephemeral = build_ephemeral_store(&config.redis_url)?;

    let jwt = match config.jwt_private_key_hex.as_deref() {
        Some(hex_seed) => {
            JwtKeys::from_hex_seed(hex_seed, config.jwt_issuer.clone(), config.access_ttl_sec)?
        }
        None => JwtKeys::generate_ephemeral(config.jwt_issuer.clone(), config.access_ttl_sec),
    };

    let wechat = WechatClient::new(
        config.wx_appid.clone(),
        config.wx_secret.clone(),
        config.wx_qr_page.clone(),
        config.wx_env_version.clone(),
        config.allow_dev_auth,
    );
    let email = EmailSender::new(
        config.smtp_host.clone(),
        config.smtp_port,
        config.smtp_user.clone(),
        config.smtp_pass.clone(),
        config.smtp_from.clone(),
        config.allow_dev_auth,
    );
    let dolopay = DoloPayClient::new(
        config.dolopay_base_url.clone(),
        config.dolopay_app_id.clone(),
        config.dolopay_app_secret.clone(),
        config.dolopay_notify_url.clone(),
        config.dolopay_return_url.clone(),
    );
    let (qr_notify, _) = broadcast::channel(256);

    let oss = match (
        config.oss_endpoint_internal.as_deref(),
        config.oss_bucket.as_deref(),
        config.oss_access_key_id.as_deref(),
        config.oss_access_key_secret.as_deref(),
    ) {
        (Some(ep), Some(b), Some(ak), Some(sk)) => Some(Arc::new(OssClient::new(ep, b, ak, sk)?)),
        _ => None,
    };
    let oss_dist = if oss.is_some() {
        match (
            config.oss_endpoint_internal.as_deref(),
            config.oss_dist_bucket.as_deref(),
            config.oss_access_key_id.as_deref(),
            config.oss_access_key_secret.as_deref(),
        ) {
            (Some(ep), Some(b), Some(ak), Some(sk)) => {
                Some(Arc::new(OssClient::new(ep, b, ak, sk)?))
            }
            _ => None,
        }
    } else {
        None
    };
    if oss.is_some() {
        tracing::info!(
            dist_bucket = config.oss_dist_bucket.as_deref().unwrap_or(""),
            "OSS 内网下载已启用"
        );
    } else {
        tracing::info!("OSS 内网下载未配置 (需同时设置 XQS_OSS_INTERNAL_ENDPOINT, XQS_OSS_BUCKET, XQS_OSS_ACCESS_KEY_ID, XQS_OSS_ACCESS_KEY_SECRET)");
    }

    let state = AppState {
        config,
        db,
        ephemeral,
        jwt: Arc::new(jwt),
        wechat: Arc::new(wechat),
        email: Arc::new(email),
        dolopay: Arc::new(dolopay),
        oss,
        oss_dist,
        qr_notify,
        openapi_json: openapi::openapi_value(),
        download_channel: Arc::new(tokio::sync::RwLock::new(None)),
    };
    Ok(build_router(state))
}

/// Builds the Axum router with all routes and HTTP middleware layers.
pub fn build_router(state: AppState) -> Router {
    let cors = build_cors(&state.config);

    // 主业务路由（带 30s 超时）
    let app_inner = Router::new()
        .route("/healthz", get(routes::meta::healthz))
        .route("/readyz", get(routes::meta::readyz))
        .route("/openapi.json", get(routes::meta::openapi_json))
        .route("/v1/meta", get(routes::meta::v1_meta))
        .route("/v1/auth/weapp/login", post(routes::auth::weapp_login))
        .route(
            "/v1/auth/device-evict-login",
            post(routes::auth::device_evict_login),
        )
        .route("/v1/auth/qr/tickets", post(routes::auth::create_qr_ticket))
        .route(
            "/v1/auth/qr/tickets/{id}",
            get(routes::auth::poll_qr_ticket),
        )
        .route(
            "/v1/auth/qr/tickets/{id}/preview",
            get(routes::auth::preview_qr_ticket),
        )
        .route(
            "/v1/auth/qr/tickets/{id}/confirm",
            post(routes::auth::confirm_qr_ticket),
        )
        .route("/v1/auth/email/send", post(routes::auth::email_send))
        .route("/v1/auth/email/verify", post(routes::auth::email_verify))
        .route("/v1/me/email/bind", post(routes::auth::bind_email))
        .route("/v1/auth/sms/send", post(routes::auth::sms_send))
        .route("/v1/auth/sms/verify", post(routes::auth::sms_verify))
        .route("/v1/auth/refresh", post(routes::auth::refresh))
        .route("/v1/auth/logout", post(routes::auth::logout))
        .route(
            "/v1/me",
            get(routes::account::get_me)
                .patch(routes::account::patch_me)
                .delete(routes::account::delete_me),
        )
        .route("/v1/me/devices", get(routes::account::get_devices))
        .route(
            "/v1/me/devices/{session_id}",
            delete(routes::account::delete_device),
        )
        .route(
            "/v1/me/entitlements",
            get(routes::account::get_entitlements),
        )
        .route("/v1/redeem", post(routes::account::redeem_code))
        .route("/v1/billing/skus", get(routes::billing::list_skus))
        .route(
            "/v1/billing/qrcode/{channel}",
            get(routes::billing::proxy_qrcode),
        )
        .route(
            "/v1/billing/orders",
            get(routes::billing::list_my_orders).post(routes::billing::create_order),
        )
        .route(
            "/v1/billing/orders/{order_id}",
            get(routes::billing::get_order),
        )
        .route(
            "/v1/billing/orders/{order_id}/mark-paid",
            post(routes::billing::mark_paid),
        )
        .route(
            "/v1/webhooks/dolopay",
            post(routes::billing::dolopay_webhook),
        )
        .route("/v1/messages", get(routes::messages::list_messages))
        .route(
            "/v1/messages/unread-count",
            get(routes::messages::unread_count),
        )
        .route("/v1/messages/read", post(routes::messages::mark_read))
        .route(
            "/v1/messages/{source}/{id}",
            delete(routes::messages::delete_message),
        )
        .route("/v1/sync/push", post(routes::sync::push_mutations))
        .route("/v1/sync/pull", get(routes::sync::pull_records))
        .route(
            "/v1/sync/records/{entity_type}/{entity_id}",
            get(routes::sync::get_record),
        )
        .route(
            "/v1/content/packs",
            get(routes::content::list_content_packs),
        )
        .route(
            "/v1/content/packs/{pack_key}/games",
            get(routes::content::get_content_pack_games),
        )
        .route(
            "/v1/content/daily-puzzle",
            get(routes::content::get_daily_puzzle),
        )
        .route(
            "/v1/content/daily-puzzles",
            get(routes::content::list_daily_puzzles),
        )
        .route("/admin", get(routes::admin_static::admin_ui_index))
        .route("/admin/", get(routes::admin_static::admin_ui_index))
        .route("/admin/{*path}", get(routes::admin_static::admin_ui_static))
        .route("/v1/admin/login", post(routes::admin::admin_login))
        .route("/v1/admin/logout", post(routes::admin::admin_logout))
        .route("/v1/admin/overview", get(routes::admin::get_overview))
        .route("/v1/admin/users", get(routes::admin::list_users))
        .route(
            "/v1/admin/users/{user_id}",
            get(routes::admin::get_user_detail).patch(routes::admin::patch_user),
        )
        .route(
            "/v1/admin/users/{user_id}/entitlements",
            post(routes::admin::grant_user_entitlement),
        )
        .route(
            "/v1/admin/users/{user_id}/entitlements/{entitlement_id}",
            delete(routes::admin::revoke_user_entitlement),
        )
        .route(
            "/v1/admin/users/{user_id}/sessions/{session_id}",
            delete(routes::admin::revoke_user_session),
        )
        .route(
            "/v1/admin/redeem-codes",
            get(routes::admin::list_redeem_codes),
        )
        .route(
            "/v1/admin/redeem-codes/generate",
            post(routes::admin::generate_redeem_codes),
        )
        .route(
            "/v1/admin/sync-records",
            get(routes::admin::list_sync_records),
        )
        .route(
            "/v1/admin/sync-records/{user_id}/{entity_type}/{entity_id}",
            get(routes::admin::get_sync_record_detail).delete(routes::admin::delete_sync_record),
        )
        .route("/v1/admin/audit-logs", get(routes::admin::list_audit_logs))
        .route(
            "/v1/admin/downloads",
            get(routes::admin::admin_download_stats),
        )
        .route(
            "/v1/admin/download-channel",
            get(routes::download_channel::get_download_channel)
                .put(routes::download_channel::update_download_channel),
        )
        .route(
            "/v1/admin/billing/orders",
            get(routes::admin::admin_list_billing_orders),
        )
        .route(
            "/v1/admin/billing/skus",
            get(routes::admin::admin_list_billing_skus)
                .post(routes::admin::admin_create_billing_sku),
        )
        .route(
            "/v1/admin/billing/skus/{code}",
            axum::routing::patch(routes::admin::admin_patch_billing_sku),
        )
        .route(
            "/v1/admin/messages",
            get(routes::admin::admin_list_messages),
        )
        .route(
            "/v1/admin/messages/broadcast",
            post(routes::admin::admin_broadcast_message),
        )
        .route(
            "/v1/admin/messages/direct",
            post(routes::admin::admin_direct_message),
        )
        .route(
            "/v1/admin/messages/campaigns/{campaign_id}",
            axum::routing::patch(routes::admin::admin_patch_campaign),
        )
        .route(
            "/v1/admin/content/packs",
            get(routes::admin::admin_list_content_packs)
                .post(routes::admin::admin_create_content_pack),
        )
        .route(
            "/v1/admin/content/packs/{pack_id}",
            axum::routing::patch(routes::admin::admin_patch_content_pack)
                .delete(routes::admin::admin_delete_content_pack),
        )
        .route(
            "/v1/admin/content/packs/{pack_id}/games",
            get(routes::admin::admin_list_content_pack_games)
                .post(routes::admin::admin_import_content_pack_games),
        )
        .route(
            "/v1/admin/content/packs/{pack_id}/games/{game_id}",
            delete(routes::admin::admin_delete_content_pack_game),
        )
        .route(
            "/v1/admin/content/daily-puzzles",
            get(routes::admin::admin_list_daily_puzzles)
                .post(routes::admin::admin_upsert_daily_puzzle),
        )
        .route(
            "/v1/admin/content/daily-puzzles/{puzzle_id}",
            delete(routes::admin::admin_delete_daily_puzzle),
        )
        .route(
            "/v1/admin/content/puzzle-pool",
            get(routes::admin::admin_list_puzzle_pool),
        )
        .route(
            "/v1/admin/content/puzzle-pool/import",
            post(routes::admin::admin_import_puzzle_pool),
        )
        .route(
            "/v1/admin/content/puzzle-pool/{puzzle_id}",
            axum::routing::patch(routes::admin::admin_patch_puzzle_pool)
                .delete(routes::admin::admin_delete_puzzle_pool),
        );

    // 主路由：带 30s 超时 + 通用 middleware
    let app = app_inner
        .with_state(state.clone())
        .layer(DefaultBodyLimit::max(8 * 1024 * 1024))
        .layer(CompressionLayer::new())
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(cors.clone())
        .layer(TraceLayer::new_for_http())
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid));

    // 下载路由：大文件流式转发可能持续数分钟，不挂 30s 超时；
    // 安装包（dmg/exe/zip）不可压缩，也不挂 Compression（gzip 会去掉
    // Content-Length 并破坏 Range 断点续传语义）。
    let download = Router::new()
        .route("/v1/download/{*key}", get(routes::download::download_file))
        .with_state(state)
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid));

    app.merge(download)
}

fn build_cors(config: &Config) -> CorsLayer {
    let base = CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([AUTHORIZATION, CONTENT_TYPE])
        .max_age(Duration::from_secs(600));

    if config.cors_allow_any {
        base.allow_origin(Any)
    } else if !config.cors_origins.is_empty() {
        let origins: Vec<HeaderValue> = config
            .cors_origins
            .iter()
            .filter_map(|o| HeaderValue::from_str(o).ok())
            .collect();
        base.allow_origin(AllowOrigin::list(origins))
    } else {
        base
    }
}
