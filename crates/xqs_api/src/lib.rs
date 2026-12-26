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
pub mod training_puzzles;
pub mod xiangqi_validate;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::header::{
    HeaderName, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, REFERRER_POLICY,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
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
use providers::apple::AppleAuthClient;
use providers::dolopay::DoloPayClient;
use providers::email::EmailSender;
use providers::oss::OssClient;
use providers::vision::VisionClient;
use providers::vision_local::LocalVisionEngine;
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
    let apple_secret_seed = config
        .jwt_private_key_hex
        .as_deref()
        .map(str::as_bytes)
        .unwrap_or(b"xiangqix-ephemeral-dev-seed");
    let apple = AppleAuthClient::new(
        config.apple_team_id.clone(),
        config.apple_key_id.clone(),
        config.apple_private_key_p8.clone(),
        config.apple_client_ids.clone(),
        apple_secret_seed,
        config.allow_dev_auth,
    )?;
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
    let vision = VisionClient::new(
        config.vision_api_base.clone(),
        config.vision_api_key.clone(),
        config.vision_model.clone(),
        config.vision_timeout_sec,
    );
    let local_vision = LocalVisionEngine::from_paths(
        config.vision_model_dir.as_deref(),
        config.vision_local_loc_model.as_deref(),
        config.vision_local_grid_model.as_deref(),
        config.vision_local_concurrency,
    );
    if (vision.is_configured() || local_vision.is_ready()) && config.features.vision_enabled {
        tracing::info!(
            local_onnx = local_vision.is_ready(),
            cloud_vlm = vision.is_configured(),
            model = %vision.model(),
            "AI 拍照识谱已启用"
        );
    }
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
        apple: Arc::new(apple),
        email: Arc::new(email),
        dolopay: Arc::new(dolopay),
        vision: Arc::new(vision),
        local_vision: Arc::new(local_vision),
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
            "/v1/auth/weapp/silent-login",
            post(routes::auth::weapp_silent_login),
        )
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
        .route("/v1/auth/apple/login", post(routes::auth::apple_login))
        .route("/v1/me/apple/bind", post(routes::auth::bind_apple))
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
        .route("/v1/me/referral", get(routes::account::get_referral))
        .route("/v1/me/referral/bind", post(routes::account::bind_referral))
        .route("/v1/me/credits", get(routes::account::get_credits))
        .route("/v1/redeem", post(routes::account::redeem_code))
        .route("/v1/billing/skus", get(routes::billing::list_skus))
        .route("/v1/billing/catalog", get(routes::billing::list_skus))
        .route(
            "/v1/billing/coupons/preview",
            post(routes::billing::preview_coupon),
        )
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
            post(routes::billing::dolopay_webhook).layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route("/v1/messages", get(routes::messages::list_messages))
        .route(
            "/v1/messages/unread-count",
            get(routes::messages::unread_count),
        )
        .route("/v1/messages/read", post(routes::messages::mark_read))
        .route(
            "/v1/messages/subscribe",
            post(routes::messages::report_weapp_subscribe),
        )
        .route(
            "/v1/messages/handoff",
            post(routes::messages::create_desktop_handoff),
        )
        .route(
            "/v1/share/snapshots",
            post(routes::messages::create_share_snapshot),
        )
        .route(
            "/v1/share/snapshots/{code}",
            get(routes::messages::get_share_snapshot),
        )
        .route(
            "/s/{code}",
            get(routes::messages::render_share_landing_page),
        )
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
        .route(
            "/v1/content/training-puzzles",
            get(training_puzzles::list_training_puzzles),
        )
        .route(
            "/v1/vision/board-to-fen",
            post(routes::vision::board_to_fen).layer(DefaultBodyLimit::max(6 * 1024 * 1024)),
        )
        .route(
            "/api/v1/vision/board-to-fen",
            post(routes::vision::board_to_fen).layer(DefaultBodyLimit::max(6 * 1024 * 1024)),
        )
        .route("/v1/ai/coach/quota", get(routes::coach::get_coach_quota))
        .route(
            "/api/v1/ai/coach/quota",
            get(routes::coach::get_coach_quota),
        )
        .route(
            "/v1/ai/coach/explain",
            post(routes::coach::explain_position).layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route(
            "/api/v1/ai/coach/explain",
            post(routes::coach::explain_position).layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route(
            "/v1/ai/coach/summary",
            post(routes::coach::summarize_game).layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route(
            "/api/v1/ai/coach/summary",
            post(routes::coach::summarize_game).layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route(
            "/v1/vision/feedback",
            post(routes::vision_feedback::submit_vision_feedback)
                .layer(DefaultBodyLimit::max(3 * 1024 * 1024)),
        )
        .route(
            "/api/v1/vision/feedback",
            post(routes::vision_feedback::submit_vision_feedback)
                .layer(DefaultBodyLimit::max(3 * 1024 * 1024)),
        )
        .route(
            "/v1/admin/vision/feedback",
            get(routes::vision_feedback::admin_list_vision_feedback),
        )
        .route(
            "/v1/admin/vision/feedback/export",
            get(routes::vision_feedback::admin_export_vision_feedback),
        )
        .route(
            "/v1/admin/vision/feedback/notify",
            post(routes::vision_feedback::admin_notify_vision_feedback),
        )
        .route(
            "/v1/admin/vision/feedback/batch-update",
            post(routes::vision_feedback::admin_batch_update_vision_feedback),
        )
        .route(
            "/v1/admin/vision/feedback/{id}",
            axum::routing::patch(routes::vision_feedback::admin_update_vision_feedback),
        )
        .route(
            "/v1/admin/vision/feedback/{id}/image",
            get(routes::vision_feedback::admin_get_vision_feedback_image),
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
            "/v1/admin/redeem-codes/batch-action",
            post(routes::admin::batch_action_redeem_codes),
        )
        .route(
            "/v1/admin/redeem-codes/{code_id}",
            delete(routes::admin::delete_redeem_code),
        )
        .route(
            "/v1/admin/redeem-codes/{code_id}/revoke",
            post(routes::admin::revoke_redeem_code),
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
            get(routes::download_stats::admin_download_stats),
        )
        .route(
            "/v1/admin/download-channel",
            get(routes::download_channel::get_download_channel)
                .put(routes::download_channel::update_download_channel),
        )
        .route("/v1/admin/ai/config", get(routes::ai_admin::get_ai_config))
        .route(
            "/v1/admin/ai/providers/{id}",
            axum::routing::put(routes::ai_admin::upsert_ai_provider)
                .delete(routes::ai_admin::delete_ai_provider),
        )
        .route(
            "/v1/admin/ai/providers/{id}/test",
            post(routes::ai_admin::test_ai_provider),
        )
        .route(
            "/v1/admin/ai/routes/{task_key}",
            axum::routing::put(routes::ai_admin::update_ai_route),
        )
        .route("/v1/admin/ai/usage", get(routes::ai_admin::get_ai_usage))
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
        .route("/v1/admin/plans", get(routes::admin::admin_list_plans))
        .route(
            "/v1/admin/plans/{code}",
            axum::routing::put(routes::admin::admin_update_plan),
        )
        .route(
            "/v1/admin/billing/coupons",
            get(routes::admin::admin_list_billing_coupons)
                .post(routes::admin::admin_create_billing_coupon),
        )
        .route(
            "/v1/admin/billing/coupons/{id}",
            axum::routing::patch(routes::admin::admin_patch_billing_coupon),
        )
        .route(
            "/v1/admin/affiliates",
            get(routes::admin::admin_list_affiliates).post(routes::admin::admin_upsert_affiliate),
        )
        .route(
            "/v1/admin/affiliates/commissions",
            get(routes::admin::admin_list_affiliate_commissions),
        )
        .route(
            "/v1/admin/affiliates/commissions/{id}",
            axum::routing::patch(routes::admin::admin_patch_affiliate_commission),
        )
        .route(
            "/v1/admin/users/{id}/credits",
            post(routes::admin::admin_adjust_user_credits),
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
            "/v1/admin/messages/run-expiry-reminders",
            post(routes::admin::admin_run_expiry_reminders),
        )
        .route(
            "/v1/admin/messages/run-daily-train-reminders",
            post(routes::admin::admin_run_daily_train_reminders),
        )
        .route(
            "/v1/admin/messages/weapp-subscriptions/stats",
            get(routes::admin::admin_weapp_subscription_stats),
        )
        .route(
            "/v1/admin/messages/campaigns/{campaign_id}",
            axum::routing::patch(routes::admin::admin_patch_campaign)
                .delete(routes::admin::admin_delete_campaign),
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
        )
        .route(
            "/v1/admin/content/training-puzzles",
            get(training_puzzles::admin_list_training_puzzles)
                .post(training_puzzles::admin_upsert_training_puzzle),
        )
        .route(
            "/v1/admin/content/training-puzzles/preview",
            post(training_puzzles::admin_preview_training_puzzles),
        )
        .route(
            "/v1/admin/content/training-puzzles/ui",
            get(training_puzzles::admin_training_puzzles_console),
        )
        .route(
            "/v1/admin/content/training-puzzles/import",
            post(training_puzzles::admin_import_training_puzzles),
        )
        .route(
            "/v1/admin/content/training-puzzles/{item_key}",
            delete(training_puzzles::admin_delete_training_puzzle),
        );

    // 主路由：带 30s 超时 + 管理端 IP/会话防伪造护栏 + 通用安全头
    let app = app_inner
        .layer(middleware::from_fn_with_state(
            state.clone(),
            admin_security_middleware,
        ))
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
        .layer(middleware::from_fn(security_headers_middleware))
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
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid));

    app.merge(download)
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let is_sensitive = path.starts_with("/v1/auth/")
        || path == "/v1/me"
        || path.starts_with("/v1/me/")
        || path.starts_with("/v1/billing/")
        || path == "/v1/redeem"
        || path == "/v1/admin"
        || path.starts_with("/v1/admin/")
        || path == "/admin"
        || path.starts_with("/admin/");
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers
        .entry(X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    headers
        .entry(REFERRER_POLICY)
        .or_insert_with(|| HeaderValue::from_static("strict-origin-when-cross-origin"));
    headers
        .entry(X_FRAME_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("DENY"));
    if is_sensitive {
        headers
            .entry(CACHE_CONTROL)
            .or_insert_with(|| HeaderValue::from_static("no-store"));
    }
    resp
}

/// 管理端路由防 IP 伪造与会话护栏：
/// 1. 统一按 `trust_proxy` + TCP `ConnectInfo` 提取可信客户端 IP，覆写 `x-real-ip` 并剥离
///    `x-forwarded-for`，杜绝客户端伪造代理头绕过 `loopback`、暴力锁定或污染审计日志；
/// 2. `adm_*` 会话绑定登录 IP，非法/过期会话探测同样计入 IP 锁定计数。
async fn admin_security_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let is_admin_path = path == "/admin"
        || path.starts_with("/admin/")
        || path == "/v1/admin"
        || path.starts_with("/v1/admin/");
    if !is_admin_path {
        return next.run(req).await;
    }

    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0);

    // 生产环境始终带有 TCP peer（`into_make_service_with_connect_info`）；
    // 仅在无 peer 的 oneshot 单元测试中兼容直接注入的 x-real-ip 头。
    let effective_trust_proxy = state.config.trust_proxy || peer.is_none();
    let real_ip = routes::auth::extract_client_ip(req.headers(), effective_trust_proxy, peer);

    // 强制覆写代理头，确保下游 admin.rs 始终看到经过信任链校验的真实 IP。
    let x_real_ip = HeaderName::from_static("x-real-ip");
    let x_fwd_for = HeaderName::from_static("x-forwarded-for");
    req.headers_mut().remove(&x_fwd_for);
    if let Ok(val) = HeaderValue::from_str(&real_ip) {
        req.headers_mut().insert(x_real_ip, val);
    } else {
        req.headers_mut().remove(&x_real_ip);
    }

    if state.config.admin_access_mode == "loopback" {
        let is_loopback = real_ip.parse::<IpAddr>().is_ok_and(|a| a.is_loopback());
        if !is_loopback {
            return error::ApiError::not_found("not_found", "resource not found").into_response();
        }
    }

    // 对非登录管理接口校验 `adm_*` 会话 IP 绑定并对无效会话探测计入防爆破锁定。
    if path.starts_with("/v1/admin/") && path != "/v1/admin/login" {
        let token_candidate = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| {
                s.strip_prefix("Bearer ")
                    .or_else(|| s.strip_prefix("bearer "))
            })
            .map(str::trim)
            .or_else(|| {
                req.headers()
                    .get("x-admin-token")
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
            })
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        if let Some(tok) = token_candidate.as_deref().filter(|t| t.starts_with("adm_")) {
            let fail_key = format!("admin:fail:{real_ip}");
            let fails = state
                .ephemeral
                .get(&fail_key)
                .await
                .ok()
                .flatten()
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            if fails >= 5 {
                return error::ApiError::too_many_requests(
                    "admin_ip_locked",
                    "管理端登录失败次数过多，当前 IP 已自动锁定 30 分钟",
                )
                .into_response();
            }

            let sess_key = format!("admin:sess:{}", jwt::sha256_hex(tok));
            match state.ephemeral.get(&sess_key).await.ok().flatten() {
                Some(bound_ip) if bound_ip != real_ip => {
                    return error::ApiError::unauthorized(
                        "admin_session_ip_mismatch",
                        "管理端会话 IP 变更，请重新登录",
                    )
                    .into_response();
                }
                None => {
                    let count = state
                        .ephemeral
                        .incr_with_ttl(&fail_key, 1800)
                        .await
                        .unwrap_or(1);
                    if count >= 5 {
                        return error::ApiError::too_many_requests(
                            "admin_ip_locked",
                            "管理端连续验证失败 5 次，当前 IP 已锁定 30 分钟",
                        )
                        .into_response();
                    }
                    return error::ApiError::unauthorized(
                        "admin_session_expired",
                        "管理端会话已过期，请重新登录",
                    )
                    .into_response();
                }
                _ => {}
            }
        }
    }

    next.run(req).await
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
