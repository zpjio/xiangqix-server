use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{
    header::{
        ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
        ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_REQUEST_METHOD, AUTHORIZATION, CONTENT_TYPE,
        ORIGIN,
    },
    Method, Request, StatusCode,
};
use serde_json::{json, Value};
use sqlx::Row;
use tokio::sync::broadcast;
use tower::ServiceExt;
use uuid::Uuid;
use xq_sync_proto::{
    AuthResponse, DevicesResponse, EmailVerifyRequest, EntitlementsResponse, HealthResponse,
    MetaResponse, MutationStatus, OtpSendResponse, Platform, ProblemDetails, PullResponse,
    PushResponse, QrTicketCreateResponse, QrTicketPollResponse, QrTicketPreviewResponse,
    QrTicketStatus, SyncRecord, TokenPair, UserProfile,
};
use xqs_api::ephemeral::{EphemeralStore, MemoryStore};
use xqs_api::jwt::{sha256_hex, JwtKeys};
use xqs_api::providers::apple::AppleAuthClient;
use xqs_api::providers::dolopay::DoloPayClient;
use xqs_api::providers::email::EmailSender;
use xqs_api::providers::wechat::WechatClient;
use xqs_api::routes::account::DeleteAccountResponse;
use xqs_api::{build_app, build_router, lazy_pg_pool, openapi, run_migrations, AppState, Config};

struct AdminDistFixture {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
}

fn admin_dist_fixture() -> AdminDistFixture {
    let dir = tempfile::tempdir().expect("temp admin dist");
    let assets = dir.path().join("assets");
    std::fs::create_dir_all(&assets).unwrap();
    std::fs::write(
        dir.path().join("index.html"),
        "<!doctype html><title>admin</title>",
    )
    .unwrap();
    std::fs::write(assets.join("app.js"), "export {}").unwrap();
    AdminDistFixture {
        path: dir.path().to_path_buf(),
        _dir: dir,
    }
}

fn test_config(database_url: &str, allow_dev_auth: bool) -> Config {
    let mut cfg = Config {
        database_url: database_url.to_string(),
        redis_url: "memory://".to_string(),
        allow_dev_auth,
        jwt_private_key_hex: Some(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        ),
        ..Config::default()
    };
    if allow_dev_auth {
        cfg.features.weapp_login_enabled = true;
        cfg.features.qr_weapp_login_enabled = true;
        cfg.features.email_login_enabled = true;
        cfg.features.email_bind_enabled = true;
        cfg.features.apple_login_enabled = true;
    }
    cfg
}

fn test_config_with_admin_dist(
    database_url: &str,
    allow_dev_auth: bool,
    admin_dist: std::path::PathBuf,
) -> Config {
    let mut cfg = test_config(database_url, allow_dev_auth);
    cfg.admin_dist = Some(admin_dist);
    cfg
}

async fn send_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Option<String>, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = match body {
        Some(val) => builder
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(val.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };

    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let ct = res
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let bytes = to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
    (status, ct, bytes.to_vec())
}

#[tokio::test]
async fn healthz_returns_200() {
    let app = build_app(test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false)).unwrap();
    let (status, _, body) = send_json(&app, Method::GET, "/healthz", None, None).await;

    assert_eq!(status, StatusCode::OK);
    let parsed: HealthResponse = serde_json::from_slice(&body).unwrap();
    assert!(parsed.ok);
    assert_eq!(parsed.service, "xiangqix-server");
}

#[tokio::test]
async fn download_returns_503_when_oss_not_configured() {
    let app = build_app(test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false)).unwrap();
    let (status, ct, body) = send_json(
        &app,
        Method::GET,
        "/v1/download/dl/1.0.0/XiangqiX-1.0.0-universal.dmg",
        None,
        None,
    )
    .await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(ct.as_deref(), Some("application/problem+json"));
    let problem: ProblemDetails = serde_json::from_slice(&body).unwrap();
    assert_eq!(problem.code, "oss_not_configured");
}

#[tokio::test]
async fn download_head_preflight_matches_get_routing() {
    // 官网下载前会先发 HEAD 预检：OSS 未配置时同样 503，证明 HEAD 走到同一 handler。
    // HEAD 响应按 HTTP 语义不携带 body，只断言状态码。
    let app = build_app(test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false)).unwrap();
    let (status, ct, body) = send_json(
        &app,
        Method::HEAD,
        "/v1/download/dl/1.0.0/XiangqiX-1.0.0-universal.dmg",
        None,
        None,
    )
    .await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(ct.as_deref(), Some("application/problem+json"));
    assert!(body.is_empty());
}

#[tokio::test]
async fn download_rejects_path_traversal_key() {
    let app = build_app(test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false)).unwrap();
    let (status, _, body) = send_json(
        &app,
        Method::GET,
        "/v1/download/dl/../../etc/passwd",
        None,
        None,
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let problem: ProblemDetails = serde_json::from_slice(&body).unwrap();
    assert_eq!(problem.code, "invalid_key");
}

#[tokio::test]
async fn admin_downloads_requires_admin_auth() {
    // admin_access_mode=disabled 时端点按设计返回 404；这里启用 public 模式验证
    // 无凭证访问被 verify_admin_request 拦截为 401（不会触碰数据库）。
    let mut cfg = test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false);
    cfg.admin_token = Some("download_stats_admin_secret_key_0123456789".to_string());
    cfg.admin_access_mode = "public".to_string();
    let app = build_app(cfg).unwrap();
    let (status, _, _) = send_json(&app, Method::GET, "/v1/admin/downloads", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn readyz_returns_503_when_db_unreachable() {
    let app = build_app(test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false)).unwrap();
    let (status, ct, _) = send_json(&app, Method::GET, "/readyz", None, None).await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(ct.as_deref(), Some("application/problem+json"));
}

#[tokio::test]
async fn v1_meta_exposes_protocol_and_flags() {
    let app = build_app(test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", true)).unwrap();
    let (status, _, body) = send_json(&app, Method::GET, "/v1/meta", None, None).await;

    assert_eq!(status, StatusCode::OK);
    let meta: MetaResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(meta.service, "xiangqix-server");
    assert_eq!(meta.api_version, "v1");
    assert_eq!(meta.protocol_version, 1);
    assert!(meta.features.sync_enabled);
    assert!(meta.features.weapp_login_enabled);
    assert!(meta.features.qr_weapp_login_enabled);
    assert!(meta.features.email_login_enabled);
    assert!(meta.features.email_bind_enabled);
    assert!(meta.features.apple_login_enabled);
    assert!(!meta.features.sms_login_enabled);
    assert!(meta.login_methods.iter().any(|m| m == "email"));
    assert!(meta.login_methods.iter().any(|m| m == "apple"));
}

#[tokio::test]
async fn openapi_documents_email_otp_purpose() {
    let app = build_app(test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false)).unwrap();
    let (status, _, body) = send_json(&app, Method::GET, "/openapi.json", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let doc: Value = serde_json::from_slice(&body).unwrap();
    let schemas = doc
        .pointer("/components/schemas")
        .and_then(Value::as_object)
        .expect("components.schemas");
    assert!(schemas.contains_key("EmailOtpPurpose"));
    assert!(schemas.contains_key("EmailSendRequest"));
    let send = schemas.get("EmailSendRequest").unwrap();
    let props = send.get("properties").and_then(Value::as_object).unwrap();
    assert!(props.contains_key("purpose"));
    let features = schemas
        .get("MetaFeatureFlags")
        .and_then(|v| v.get("properties"))
        .and_then(Value::as_object)
        .unwrap();
    assert!(features.contains_key("emailBindEnabled"));
}

#[tokio::test]
async fn openapi_json_contains_all_contract_paths() {
    let app = build_app(test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false)).unwrap();
    let (status, _, body) = send_json(&app, Method::GET, "/openapi.json", None, None).await;

    assert_eq!(status, StatusCode::OK);
    let doc: Value = serde_json::from_slice(&body).unwrap();
    let paths = doc.get("paths").and_then(Value::as_object).unwrap();
    for expected in [
        "/healthz",
        "/readyz",
        "/v1/meta",
        "/v1/auth/weapp/login",
        "/v1/auth/device-evict-login",
        "/v1/auth/qr/tickets",
        "/v1/auth/qr/tickets/{id}",
        "/v1/auth/qr/tickets/{id}/preview",
        "/v1/auth/qr/tickets/{id}/confirm",
        "/v1/auth/email/send",
        "/v1/auth/email/verify",
        "/v1/auth/apple/login",
        "/v1/auth/refresh",
        "/v1/auth/logout",
        "/v1/me",
        "/v1/me/email/bind",
        "/v1/me/apple/bind",
        "/v1/me/devices",
        "/v1/me/devices/{session_id}",
        "/v1/me/entitlements",
        "/v1/redeem",
        "/v1/sync/push",
        "/v1/sync/pull",
        "/v1/sync/records/{entity_type}/{entity_id}",
    ] {
        assert!(paths.contains_key(expected), "missing path {expected}");
    }
    assert!(
        paths["/v1/me"].get("delete").is_some(),
        "missing DELETE /v1/me"
    );
    let schemas = doc
        .pointer("/components/schemas")
        .and_then(Value::as_object)
        .expect("components.schemas");
    let del_props = schemas
        .get("DeleteAccountResponse")
        .and_then(|v| v.get("properties"))
        .and_then(Value::as_object)
        .expect("DeleteAccountResponse properties");
    assert!(del_props.contains_key("deleted"));
    assert!(del_props.contains_key("deletedAt"));
}

#[tokio::test]
async fn protected_routes_require_valid_bearer_token() {
    let app = build_app(test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false)).unwrap();

    let (status, ct, body) = send_json(&app, Method::GET, "/v1/me", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(ct.as_deref(), Some("application/problem+json"));
    let prob: ProblemDetails = serde_json::from_slice(&body).unwrap();
    assert_eq!(prob.code, "missing_token");

    let (status2, ct2, body2) = send_json(
        &app,
        Method::POST,
        "/v1/sync/push",
        Some("not-a-jwt"),
        Some(json!({"deviceId": "d1", "mutations": []})),
    )
    .await;
    assert_eq!(status2, StatusCode::UNAUTHORIZED);
    assert_eq!(ct2.as_deref(), Some("application/problem+json"));
    let prob2: ProblemDetails = serde_json::from_slice(&body2).unwrap();
    assert_eq!(prob2.code, "invalid_token");
}

#[tokio::test]
async fn sms_returns_503_when_disabled_and_redeem_requires_auth() {
    let app = build_app(test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false)).unwrap();

    let (st_sms, _, body_sms) = send_json(
        &app,
        Method::POST,
        "/v1/auth/sms/send",
        None,
        Some(json!({"phone": "13800138000", "captchaTicket": "t"})),
    )
    .await;
    assert_eq!(st_sms, StatusCode::SERVICE_UNAVAILABLE);
    let p_sms: ProblemDetails = serde_json::from_slice(&body_sms).unwrap();
    assert_eq!(p_sms.code, "sms_disabled");

    let (st_redeem, _, body_redeem) = send_json(
        &app,
        Method::POST,
        "/v1/redeem",
        None,
        Some(json!({"code": "TEST"})),
    )
    .await;
    assert_eq!(st_redeem, StatusCode::UNAUTHORIZED);
    let p_redeem: ProblemDetails = serde_json::from_slice(&body_redeem).unwrap();
    assert_eq!(p_redeem.code, "missing_token");
}

#[tokio::test]
async fn apple_login_guards_disabled_dev_token_and_auth() {
    // 1. Disabled feature flag -> 503 apple_login_disabled
    let app_disabled =
        build_app(test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false)).unwrap();
    let (st_dis, _, body_dis) = send_json(
        &app_disabled,
        Method::POST,
        "/v1/auth/apple/login",
        None,
        Some(json!({
            "identityToken": "dev_apple:test1",
            "deviceId": "ios-test-1",
            "deviceName": "iPhone · 象棋X App",
            "platform": "ios",
            "appVersion": "1.0.1"
        })),
    )
    .await;
    assert_eq!(st_dis, StatusCode::SERVICE_UNAVAILABLE);
    let prob_dis: ProblemDetails = serde_json::from_slice(&body_dis).unwrap();
    assert_eq!(prob_dis.code, "apple_login_disabled");

    // 2. Enabled flag but allow_dev_auth=false -> dev_apple: token rejected with 401
    let mut cfg_prod = test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false);
    cfg_prod.features.apple_login_enabled = true;
    let app_prod = build_app(cfg_prod).unwrap();
    let (st_prod, _, body_prod) = send_json(
        &app_prod,
        Method::POST,
        "/v1/auth/apple/login",
        None,
        Some(json!({
            "identityToken": "dev_apple:test1",
            "deviceId": "ios-test-1",
            "deviceName": "iPhone · 象棋X App",
            "platform": "ios",
            "appVersion": "1.0.1"
        })),
    )
    .await;
    assert_eq!(st_prod, StatusCode::UNAUTHORIZED);
    let prob_prod: ProblemDetails = serde_json::from_slice(&body_prod).unwrap();
    assert_eq!(prob_prod.code, "invalid_apple_token");

    // 3. POST /v1/me/apple/bind requires Bearer auth
    let (st_bind, _, body_bind) = send_json(
        &app_prod,
        Method::POST,
        "/v1/me/apple/bind",
        None,
        Some(json!({
            "identityToken": "dev_apple:bind1"
        })),
    )
    .await;
    assert_eq!(st_bind, StatusCode::UNAUTHORIZED);
    let prob_bind: ProblemDetails = serde_json::from_slice(&body_bind).unwrap();
    assert_eq!(prob_bind.code, "missing_token");
}

#[tokio::test]
async fn email_otp_flags_gate_send_and_login_methods() {
    // Production-like: bind on, login off.
    let mut cfg = test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false);
    cfg.features.email_bind_enabled = true;
    cfg.features.email_login_enabled = false;
    cfg.allow_dev_auth = true; // so SMTP-less send can succeed when flag allows
    let app = build_app(cfg).unwrap();

    let (st_meta, _, body_meta) = send_json(&app, Method::GET, "/v1/meta", None, None).await;
    assert_eq!(st_meta, StatusCode::OK);
    let meta: MetaResponse = serde_json::from_slice(&body_meta).unwrap();
    assert!(meta.features.email_bind_enabled);
    assert!(!meta.features.email_login_enabled);
    assert!(!meta.login_methods.iter().any(|m| m == "email"));

    let (st_login_send, _, body_login_send) = send_json(
        &app,
        Method::POST,
        "/v1/auth/email/send",
        None,
        Some(json!({"email": "player@example.com", "purpose": "login"})),
    )
    .await;
    assert_eq!(st_login_send, StatusCode::SERVICE_UNAVAILABLE);
    let p_login: ProblemDetails = serde_json::from_slice(&body_login_send).unwrap();
    assert_eq!(p_login.code, "email_login_disabled");

    let (st_bind_off, _, body_bind_off) = {
        let mut cfg2 = test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false);
        cfg2.features.email_bind_enabled = false;
        cfg2.features.email_login_enabled = false;
        let app2 = build_app(cfg2).unwrap();
        send_json(
            &app2,
            Method::POST,
            "/v1/auth/email/send",
            None,
            Some(json!({"email": "player@example.com", "purpose": "bind"})),
        )
        .await
    };
    assert_eq!(st_bind_off, StatusCode::SERVICE_UNAVAILABLE);
    let p_bind: ProblemDetails = serde_json::from_slice(&body_bind_off).unwrap();
    assert_eq!(p_bind.code, "email_bind_disabled");
}

#[tokio::test]
#[ignore = "requires running Postgres instance (XQS_TEST_DATABASE_URL)"]
async fn migrations_seed_plans() {
    let url = std::env::var("XQS_TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://xqs:xqs@localhost:5432/xqs".to_string());
    let pool = lazy_pg_pool(&url).unwrap();
    run_migrations(&pool).await.unwrap();

    let rows = sqlx::query("SELECT code, features FROM plans ORDER BY code ASC")
        .fetch_all(&pool)
        .await
        .unwrap();

    assert_eq!(rows.len(), 2);
    let free_code: String = rows[0].get("code");
    let free_features: Value = rows[0].get("features");
    assert_eq!(free_code, "free");
    assert_eq!(free_features["max_synced_games"], 200);
    assert_eq!(free_features["max_devices"], 3);

    let member_code: String = rows[1].get("code");
    let member_features: Value = rows[1].get("features");
    assert_eq!(member_code, "member");
    assert_eq!(member_features["max_synced_games"], 20000);
    assert_eq!(member_features["max_devices"], 10);
    assert_eq!(member_features["sync_review"], true);
}

#[tokio::test]
#[ignore = "requires running Postgres instance (XQS_TEST_DATABASE_URL)"]
async fn e2e_weapp_qr_refresh_reuse_and_device_limit() {
    let url = std::env::var("XQS_TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://xqs:xqs@localhost:5432/xqs".to_string());
    let pool = lazy_pg_pool(&url).unwrap();
    run_migrations(&pool).await.unwrap();

    let app = build_app(test_config(&url, true)).unwrap();
    let tag = Uuid::new_v4().simple().to_string();

    // 1. Mini Program login creates user + device 1.
    let (st, _, body) = send_json(
        &app,
        Method::POST,
        "/v1/auth/weapp/login",
        None,
        Some(json!({
            "code": format!("dev:wx_{tag}"),
            "deviceId": format!("weapp-{tag}"),
            "deviceName": "微信小程序",
            "appVersion": "1.0.0",
            "nickname": "测棋手"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let weapp_auth: AuthResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(weapp_auth.user.nickname, "测棋手");

    // 2. Profile read & update.
    let (st_me, _, body_me) = send_json(
        &app,
        Method::PATCH,
        "/v1/me",
        Some(&weapp_auth.tokens.access_token),
        Some(json!({"nickname": "改名棋友"})),
    )
    .await;
    assert_eq!(st_me, StatusCode::OK);
    let updated_profile: UserProfile = serde_json::from_slice(&body_me).unwrap();
    assert_eq!(updated_profile.nickname, "改名棋友");

    // 3. Desktop QR login flow -> device 2 bound to exact same user_id.
    let (st_qr, _, body_qr) = send_json(
        &app,
        Method::POST,
        "/v1/auth/qr/tickets",
        None,
        Some(json!({
            "deviceId": format!("mac-{tag}"),
            "deviceName": "MacBook Pro",
            "platform": "desktop-mac",
            "appVersion": "1.0.0"
        })),
    )
    .await;
    assert_eq!(st_qr, StatusCode::OK);
    let qr_ticket: QrTicketCreateResponse = serde_json::from_slice(&body_qr).unwrap();

    let (st_prev, _, body_prev) = send_json(
        &app,
        Method::GET,
        &format!("/v1/auth/qr/tickets/{}/preview", qr_ticket.ticket_id),
        None,
        None,
    )
    .await;
    assert_eq!(st_prev, StatusCode::OK);
    let preview: QrTicketPreviewResponse = serde_json::from_slice(&body_prev).unwrap();
    assert_eq!(preview.status, QrTicketStatus::Scanned);
    assert_eq!(preview.device_name, "MacBook Pro");

    let (st_conf, _, body_conf) = send_json(
        &app,
        Method::POST,
        &format!("/v1/auth/qr/tickets/{}/confirm", qr_ticket.ticket_id),
        Some(&weapp_auth.tokens.access_token),
        Some(json!({"approve": true})),
    )
    .await;
    assert_eq!(st_conf, StatusCode::OK);
    let conf_resp: QrTicketPollResponse = serde_json::from_slice(&body_conf).unwrap();
    assert_eq!(conf_resp.status, QrTicketStatus::Approved);
    assert!(conf_resp.auth.is_none());

    let (st_poll, _, body_poll) = send_json(
        &app,
        Method::GET,
        &format!(
            "/v1/auth/qr/tickets/{}?pollSecret={}",
            qr_ticket.ticket_id, qr_ticket.poll_secret
        ),
        None,
        None,
    )
    .await;
    assert_eq!(st_poll, StatusCode::OK);
    let poll_resp: QrTicketPollResponse = serde_json::from_slice(&body_poll).unwrap();
    assert_eq!(poll_resp.status, QrTicketStatus::Approved);
    let mac_auth = poll_resp.auth.expect("desktop tokens delivered");
    assert_eq!(mac_auth.user.user_id, weapp_auth.user.user_id);

    // 4. Refresh token rotation & reuse detection revokes entire session family.
    let (st_ref, _, body_ref) = send_json(
        &app,
        Method::POST,
        "/v1/auth/refresh",
        None,
        Some(json!({
            "refreshToken": mac_auth.tokens.refresh_token,
            "deviceId": format!("mac-{tag}")
        })),
    )
    .await;
    assert_eq!(st_ref, StatusCode::OK);
    let rotated_pair: TokenPair = serde_json::from_slice(&body_ref).unwrap();

    // Replay the already-rotated refresh token -> 401 token_reused.
    let (st_reuse, _, body_reuse) = send_json(
        &app,
        Method::POST,
        "/v1/auth/refresh",
        None,
        Some(json!({
            "refreshToken": mac_auth.tokens.refresh_token,
            "deviceId": format!("mac-{tag}")
        })),
    )
    .await;
    assert_eq!(st_reuse, StatusCode::UNAUTHORIZED);
    let p_reuse: ProblemDetails = serde_json::from_slice(&body_reuse).unwrap();
    assert_eq!(p_reuse.code, "token_reused");

    // Newly rotated access token in the compromised family is also immediately revoked.
    let (st_revoked, _, _) = send_json(
        &app,
        Method::GET,
        "/v1/me",
        Some(&rotated_pair.access_token),
        None,
    )
    .await;
    assert_eq!(st_revoked, StatusCode::UNAUTHORIZED);

    // 5. Device quota enforcement (free = 3 devices): add devices 2 and 3, then 4th hits 409 device_limit.
    for idx in 2..=3 {
        let (s, _, _) = send_json(
            &app,
            Method::POST,
            "/v1/auth/weapp/login",
            None,
            Some(json!({
                "code": format!("dev:wx_{tag}"),
                "deviceId": format!("dev{idx}-{tag}"),
                "deviceName": format!("Dev {idx}"),
                "appVersion": "1.0.0"
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }

    let (st_4, _, body_4) = send_json(
        &app,
        Method::POST,
        "/v1/auth/weapp/login",
        None,
        Some(json!({
            "code": format!("dev:wx_{tag}"),
            "deviceId": format!("dev4-{tag}"),
            "deviceName": "Dev 4",
            "appVersion": "1.0.0"
        })),
    )
    .await;
    assert_eq!(st_4, StatusCode::CONFLICT);
    let p_4: ProblemDetails = serde_json::from_slice(&body_4).unwrap();
    assert_eq!(p_4.code, "device_limit");

    // Delete one device session -> 4th device login succeeds.
    let (st_devs, _, body_devs) = send_json(
        &app,
        Method::GET,
        "/v1/me/devices",
        Some(&weapp_auth.tokens.access_token),
        None,
    )
    .await;
    assert_eq!(st_devs, StatusCode::OK);
    let devs: DevicesResponse = serde_json::from_slice(&body_devs).unwrap();
    let victim = devs.devices.iter().find(|d| !d.is_current).unwrap();
    let (st_del, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/v1/me/devices/{}", victim.session_id.unwrap()),
        Some(&weapp_auth.tokens.access_token),
        None,
    )
    .await;
    assert_eq!(st_del, StatusCode::NO_CONTENT);

    let (st_4_ok, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/auth/weapp/login",
        None,
        Some(json!({
            "code": format!("dev:wx_{tag}"),
            "deviceId": format!("dev4-{tag}"),
            "deviceName": "Dev 4",
            "appVersion": "1.0.0"
        })),
    )
    .await;
    assert_eq!(st_4_ok, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires running Postgres instance (XQS_TEST_DATABASE_URL)"]
async fn e2e_delta_sync_push_pull_conflict_and_summary() {
    let url = std::env::var("XQS_TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://xqs:xqs@localhost:5432/xqs".to_string());
    let pool = lazy_pg_pool(&url).unwrap();
    run_migrations(&pool).await.unwrap();

    let app = build_app(test_config(&url, true)).unwrap();
    let tag = Uuid::new_v4().simple().to_string();

    let (_, _, b_a) = send_json(
        &app,
        Method::POST,
        "/v1/auth/weapp/login",
        None,
        Some(json!({
            "code": format!("dev:sync_{tag}"),
            "deviceId": format!("pc-{tag}"),
            "deviceName": "PC",
            "appVersion": "1.0.0"
        })),
    )
    .await;
    let auth_a: AuthResponse = serde_json::from_slice(&b_a).unwrap();

    let mid1 = Uuid::new_v4();
    let (st_p1, _, body_p1) = send_json(
        &app,
        Method::POST,
        "/v1/sync/push",
        Some(&auth_a.tokens.access_token),
        Some(json!({
            "deviceId": format!("pc-{tag}"),
            "mutations": [{
                "mutationId": mid1,
                "entityType": "game",
                "entityId": "game-sync-1",
                "baseVersion": 0,
                "op": "upsert",
                "clientUpdatedAt": 1700000001000_i64,
                "payload": {
                    "pgn": "[Game \"Chinese Chess\"]\n[Format \"ICCS\"]\n1. h2e2 h9g7 *",
                    "fingerprint": "abcdef0123456789abcdef0123456789",
                    "title": "中炮对屏风马",
                    "source": "library",
                    "pinned": true,
                    "folderIds": [],
                    "tags": ["中炮"],
                    "createdAt": 1700000000000_i64,
                    "review": { "accuracyRed": 95.0 }
                }
            }]
        })),
    )
    .await;
    assert_eq!(st_p1, StatusCode::OK);
    let push1: PushResponse = serde_json::from_slice(&body_p1).unwrap();
    assert_eq!(push1.results[0].status, MutationStatus::Applied);
    assert_eq!(push1.results[0].dropped_fields, vec!["review".to_string()]);
    assert_eq!(push1.server_seq, 1);

    // Pull in summary mode omits `pgn` & `review`, while full record fetch returns `pgn`.
    let (st_sum, _, body_sum) = send_json(
        &app,
        Method::GET,
        "/v1/sync/pull?cursor=0&limit=50&mode=summary",
        Some(&auth_a.tokens.access_token),
        None,
    )
    .await;
    assert_eq!(st_sum, StatusCode::OK);
    let pull_sum: PullResponse = serde_json::from_slice(&body_sum).unwrap();
    assert_eq!(pull_sum.records.len(), 1);
    let sum_payload = pull_sum.records[0].payload.as_ref().unwrap();
    assert!(sum_payload.get("pgn").is_none());
    assert_eq!(sum_payload["hasReview"], json!(false));

    let (st_rec, _, body_rec) = send_json(
        &app,
        Method::GET,
        "/v1/sync/records/game/game-sync-1",
        Some(&auth_a.tokens.access_token),
        None,
    )
    .await;
    assert_eq!(st_rec, StatusCode::OK);
    let full_rec: SyncRecord = serde_json::from_slice(&body_rec).unwrap();
    assert!(full_rec.payload.unwrap().get("pgn").is_some());

    // Divergent stale update produces conflict copy.
    let (st_conf, _, body_conf) = send_json(
        &app,
        Method::POST,
        "/v1/sync/push",
        Some(&auth_a.tokens.access_token),
        Some(json!({
            "deviceId": format!("weapp-{tag}"),
            "mutations": [{
                "mutationId": Uuid::new_v4(),
                "entityType": "game",
                "entityId": "game-sync-1",
                "baseVersion": 0,
                "op": "upsert",
                "clientUpdatedAt": 1700000002000_i64,
                "payload": {
                    "pgn": "[Game \"Chinese Chess\"]\n[Format \"ICCS\"]\n1. c3c4 *",
                    "fingerprint": "99998888777766665555444433332222",
                    "title": "仙人指路",
                    "source": "play",
                    "createdAt": 1700000000000_i64
                }
            }]
        })),
    )
    .await;
    assert_eq!(st_conf, StatusCode::OK);
    let push_conf: PushResponse = serde_json::from_slice(&body_conf).unwrap();
    assert_eq!(push_conf.results[0].status, MutationStatus::ConflictCopied);
    assert!(push_conf.results[0].conflict_record.is_some());

    // Entitlements reflect active synced games = 2.
    let (st_ent, _, body_ent) = send_json(
        &app,
        Method::GET,
        "/v1/me/entitlements",
        Some(&auth_a.tokens.access_token),
        None,
    )
    .await;
    assert_eq!(st_ent, StatusCode::OK);
    let ent: EntitlementsResponse = serde_json::from_slice(&body_ent).unwrap();
    assert_eq!(ent.plan_code, "free");
    assert_eq!(ent.usage.synced_games, 2);

    // Admin Console end-to-end: login, generate redeem code, user redeems -> upgrades to member, admin soft-deletes sync record.
    let mut admin_cfg = test_config(&url, true);
    admin_cfg.admin_token =
        Some("admin_secret_key_for_smoke_test_256bit_0123456789abcdef".to_string());
    let admin_app = build_app(admin_cfg).unwrap();

    let (st_adm_login, _, body_adm_login) = send_json(
        &admin_app,
        Method::POST,
        "/v1/admin/login",
        None,
        Some(json!({ "token": "admin_secret_key_for_smoke_test_256bit_0123456789abcdef" })),
    )
    .await;
    assert_eq!(st_adm_login, StatusCode::OK);
    let adm_login_val: Value = serde_json::from_slice(&body_adm_login).unwrap();
    let adm_sess = adm_login_val["sessionToken"].as_str().unwrap();

    let (st_ov, _, body_ov) = send_json(
        &admin_app,
        Method::GET,
        "/v1/admin/overview",
        Some(adm_sess),
        None,
    )
    .await;
    assert_eq!(st_ov, StatusCode::OK);
    let ov_val: Value = serde_json::from_slice(&body_ov).unwrap();
    assert!(ov_val["totalUsers"].as_i64().unwrap() >= 1);

    // Generating a free-plan redeem code must be rejected with 400
    let (st_bad_plan, _, _) = send_json(
        &admin_app,
        Method::POST,
        "/v1/admin/redeem-codes/generate",
        Some(adm_sess),
        Some(json!({
            "batch": format!("smoke-bad-{tag}"),
            "planCode": "free",
            "durationDays": 30,
            "count": 1,
            "maxUses": 1
        })),
    )
    .await;
    assert_eq!(st_bad_plan, StatusCode::BAD_REQUEST);

    let smoke_batch = format!("smoke-{tag}");
    let (st_gen, _, body_gen) = send_json(
        &admin_app,
        Method::POST,
        "/v1/admin/redeem-codes/generate",
        Some(adm_sess),
        Some(json!({
            "batch": &smoke_batch,
            "planCode": "member",
            "durationDays": 30,
            "count": 3,
            "maxUses": 1
        })),
    )
    .await;
    assert_eq!(st_gen, StatusCode::OK);
    let gen_val: Value = serde_json::from_slice(&body_gen).unwrap();
    let first_code = gen_val["codes"][0].as_str().unwrap().to_string();
    let second_code = gen_val["codes"][1].as_str().unwrap().to_string();

    // User redeems the generated code via POST /v1/redeem
    let (st_red, _, body_red) = send_json(
        &admin_app,
        Method::POST,
        "/v1/redeem",
        Some(&auth_a.tokens.access_token),
        Some(json!({ "code": first_code })),
    )
    .await;
    assert_eq!(st_red, StatusCode::OK);
    let red_val: Value = serde_json::from_slice(&body_red).unwrap();
    assert_eq!(red_val["redeemed"], json!(true));
    assert_eq!(red_val["planCode"], json!("member"));

    // User entitlements now reflect member plan (maxSyncedGames = 20000)
    let (st_ent2, _, body_ent2) = send_json(
        &admin_app,
        Method::GET,
        "/v1/me/entitlements",
        Some(&auth_a.tokens.access_token),
        None,
    )
    .await;
    assert_eq!(st_ent2, StatusCode::OK);
    let ent2: EntitlementsResponse = serde_json::from_slice(&body_ent2).unwrap();
    assert_eq!(ent2.plan_code, "member");
    assert_eq!(ent2.features.max_synced_games, 20000);

    // List redeem codes and verify revoke + delete lifecycle
    let (st_list_codes, _, body_list_codes) = send_json(
        &admin_app,
        Method::GET,
        &format!("/v1/admin/redeem-codes?batch={smoke_batch}"),
        Some(adm_sess),
        None,
    )
    .await;
    assert_eq!(st_list_codes, StatusCode::OK);
    let list_codes_val: Value = serde_json::from_slice(&body_list_codes).unwrap();
    let code_rows = list_codes_val["codes"].as_array().unwrap();
    assert_eq!(code_rows.len(), 3);
    let used_code_id = code_rows
        .iter()
        .find(|c| c["usedCount"].as_i64() == Some(1))
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let unused_ids: Vec<String> = code_rows
        .iter()
        .filter(|c| c["usedCount"].as_i64() == Some(0))
        .map(|c| c["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(unused_ids.len(), 2);

    // Deleting an already-redeemed code must return 409 Conflict
    let (st_del_used, _, _) = send_json(
        &admin_app,
        Method::DELETE,
        &format!("/v1/admin/redeem-codes/{used_code_id}"),
        Some(adm_sess),
        None,
    )
    .await;
    assert_eq!(st_del_used, StatusCode::CONFLICT);

    // Revoking an unused code succeeds and blocks subsequent /v1/redeem
    let (st_rev, _, _) = send_json(
        &admin_app,
        Method::POST,
        &format!("/v1/admin/redeem-codes/{}/revoke", unused_ids[0]),
        Some(adm_sess),
        None,
    )
    .await;
    assert_eq!(st_rev, StatusCode::OK);

    // Deleting an unredeemed code returns 204 No Content
    let (st_del_unused, _, _) = send_json(
        &admin_app,
        Method::DELETE,
        &format!("/v1/admin/redeem-codes/{}", unused_ids[1]),
        Some(adm_sess),
        None,
    )
    .await;
    assert_eq!(st_del_unused, StatusCode::NO_CONTENT);

    // Attempting to redeem a revoked or deleted code must fail with 400
    let (st_red2, _, _) = send_json(
        &admin_app,
        Method::POST,
        "/v1/redeem",
        Some(&auth_a.tokens.access_token),
        Some(json!({ "code": second_code })),
    )
    .await;
    assert_eq!(st_red2, StatusCode::BAD_REQUEST);

    // Cross-tier upgrade carryover: user currently has ~30d `member`; redeeming a 365d
    // `member_yearly` code should convert remaining `member` days at 50% (+15d => ~380d).
    let (st_gen_yr, _, body_gen_yr) = send_json(
        &admin_app,
        Method::POST,
        "/v1/admin/redeem-codes/generate",
        Some(adm_sess),
        Some(json!({
            "batch": format!("smoke-yr-{tag}"),
            "planCode": "member_yearly",
            "durationDays": 365,
            "count": 1,
            "maxUses": 1
        })),
    )
    .await;
    assert_eq!(st_gen_yr, StatusCode::OK);
    let yr_val: Value = serde_json::from_slice(&body_gen_yr).unwrap();
    let yr_code = yr_val["codes"][0].as_str().unwrap().to_string();

    let before_upgrade_ms = chrono::Utc::now().timestamp_millis();
    let (st_red_yr, _, body_red_yr) = send_json(
        &admin_app,
        Method::POST,
        "/v1/redeem",
        Some(&auth_a.tokens.access_token),
        Some(json!({ "code": yr_code })),
    )
    .await;
    assert_eq!(st_red_yr, StatusCode::OK);
    let red_yr_val: Value = serde_json::from_slice(&body_red_yr).unwrap();
    assert_eq!(red_yr_val["planCode"], json!("member_yearly"));
    let yr_exp_ms = red_yr_val["expiresAt"].as_i64().unwrap();
    let total_days = (yr_exp_ms - before_upgrade_ms) / 86_400_000;
    assert!(
        (378..=382).contains(&total_days),
        "expected ~380 days (365 + 50% of 30d), got {total_days}"
    );

    // Admin soft-deletes game-sync-1 and inspects audit logs
    let del_uri = format!(
        "/v1/admin/sync-records/{}/game/game-sync-1?hard=false",
        auth_a.user.user_id
    );
    let (st_sdel, _, _) =
        send_json(&admin_app, Method::DELETE, &del_uri, Some(adm_sess), None).await;
    assert_eq!(st_sdel, StatusCode::NO_CONTENT);

    let (st_aud, _, body_aud) = send_json(
        &admin_app,
        Method::GET,
        "/v1/admin/audit-logs?limit=10",
        Some(adm_sess),
        None,
    )
    .await;
    assert_eq!(st_aud, StatusCode::OK);
    let aud_val: Value = serde_json::from_slice(&body_aud).unwrap();
    assert!(!aud_val["logs"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn admin_ui_returns_service_unavailable_without_dist() {
    let mut cfg = test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false);
    cfg.admin_token = Some("admin_dist_missing_secret_key_0123456789abcdef".to_string());
    let app = build_app(cfg).unwrap();
    let (st, _, _) = send_json(&app, Method::GET, "/admin", None, None).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn admin_security_disabled_loopback_and_brute_force_lockout() {
    // 1. When admin_token is None, /admin and /v1/admin/login return 404 Not Found.
    let app_disabled =
        build_app(test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false)).unwrap();
    let (st_404, _, _) = send_json(&app_disabled, Method::GET, "/admin", None, None).await;
    assert_eq!(st_404, StatusCode::NOT_FOUND);

    // 2. In loopback mode, proxied external IP gets 404 while loopback gets 200 HTML.
    let dist = admin_dist_fixture();
    let mut cfg_loop = test_config_with_admin_dist(
        "postgres://xqs:xqs@127.0.0.1:59999/xqs",
        false,
        dist.path.clone(),
    );
    cfg_loop.admin_token = Some("loopback_admin_secret_key_0123456789abcdef".to_string());
    cfg_loop.admin_access_mode = "loopback".to_string();
    let app_loop = build_app(cfg_loop).unwrap();

    let req_ext = Request::builder()
        .method(Method::GET)
        .uri("/admin")
        .header("x-real-ip", "203.0.113.55")
        .body(Body::empty())
        .unwrap();
    let res_ext = app_loop.clone().oneshot(req_ext).await.unwrap();
    assert_eq!(res_ext.status(), StatusCode::NOT_FOUND);

    let req_local = Request::builder()
        .method(Method::GET)
        .uri("/admin")
        .header("x-real-ip", "127.0.0.1")
        .body(Body::empty())
        .unwrap();
    let res_local = app_loop.clone().oneshot(req_local).await.unwrap();
    assert_eq!(res_local.status(), StatusCode::OK);
    assert_eq!(
        res_local
            .headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    let body_local = to_bytes(res_local.into_body(), usize::MAX).await.unwrap();
    assert!(body_local.windows(5).any(|w| w == b"admin"));

    let req_asset = Request::builder()
        .method(Method::GET)
        .uri("/admin/assets/app.js")
        .header("x-real-ip", "127.0.0.1")
        .body(Body::empty())
        .unwrap();
    let res_asset = app_loop.clone().oneshot(req_asset).await.unwrap();
    assert_eq!(res_asset.status(), StatusCode::OK);
    assert_eq!(
        res_asset
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("public, max-age=31536000, immutable")
    );

    // 3. Brute-force lockout: 5 failed login attempts lock the IP with 429 Too Many Requests.
    let mut cfg_pub = test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false);
    cfg_pub.admin_token = Some("correct_admin_token_256bit_0123456789abcdef".to_string());
    let app_pub = build_app(cfg_pub).unwrap();

    for attempt in 1..=5 {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/admin/login")
            .header(CONTENT_TYPE, "application/json")
            .header("x-real-ip", "198.51.100.77")
            .body(Body::from(json!({ "token": "wrong_secret" }).to_string()))
            .unwrap();
        let res = app_pub.clone().oneshot(req).await.unwrap();
        if attempt < 5 {
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        } else {
            assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        }
    }

    // Even the correct token from the locked IP is rejected with 429 during the lockout window.
    let req_locked = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/login")
        .header(CONTENT_TYPE, "application/json")
        .header("x-real-ip", "198.51.100.77")
        .body(Body::from(
            json!({ "token": "correct_admin_token_256bit_0123456789abcdef" }).to_string(),
        ))
        .unwrap();
    let res_locked = app_pub.clone().oneshot(req_locked).await.unwrap();
    assert_eq!(res_locked.status(), StatusCode::TOO_MANY_REQUESTS);

    // A clean IP logs in with the correct token and gets an adm_ session token.
    let req_ok = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/login")
        .header(CONTENT_TYPE, "application/json")
        .header("x-real-ip", "198.51.100.88")
        .body(Body::from(
            json!({ "token": "correct_admin_token_256bit_0123456789abcdef" }).to_string(),
        ))
        .unwrap();
    let res_ok = app_pub.oneshot(req_ok).await.unwrap();
    assert_eq!(res_ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn content_daily_puzzle_rejects_invalid_date_param() {
    let app = build_app(test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false)).unwrap();
    let (status, _, body) = send_json(
        &app,
        Method::GET,
        "/v1/content/daily-puzzle?date=not-a-date",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let prob: ProblemDetails = serde_json::from_slice(&body).unwrap();
    assert_eq!(prob.code, "invalid_date");
}

#[tokio::test]
#[ignore = "requires running Postgres instance (XQS_TEST_DATABASE_URL)"]
async fn e2e_content_packs_and_daily_puzzle_lifecycle() {
    let url = std::env::var("XQS_TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://xqs:xqs@localhost:5432/xqs".to_string());
    let pool = lazy_pg_pool(&url).unwrap();
    run_migrations(&pool).await.unwrap();

    let mut cfg = test_config(&url, true);
    cfg.admin_token = Some("admin_secret_key_for_content_test_256bit_0123456789".to_string());
    let app = build_app(cfg).unwrap();
    let tag = &Uuid::new_v4().simple().to_string()[..8];
    let slug = format!("smoke-pack-{tag}");

    // 1. Create a free user + a member user via weapp login + admin grant.
    let (st_free, _, free_body) = send_json(
        &app,
        Method::POST,
        "/v1/auth/weapp/login",
        None,
        Some(json!({
            "code": format!("dev:wx_content_free_{tag}"),
            "deviceId": format!("weapp-cfree-{tag}"),
            "deviceName": "微信小程序",
            "appVersion": "1.0.0"
        })),
    )
    .await;
    assert_eq!(st_free, StatusCode::OK);
    let free_auth: AuthResponse = serde_json::from_slice(&free_body).unwrap();

    let (st_mem, _, mem_body) = send_json(
        &app,
        Method::POST,
        "/v1/auth/weapp/login",
        None,
        Some(json!({
            "code": format!("dev:wx_content_mem_{tag}"),
            "deviceId": format!("weapp-cmem-{tag}"),
            "deviceName": "微信小程序",
            "appVersion": "1.0.0"
        })),
    )
    .await;
    assert_eq!(st_mem, StatusCode::OK);
    let mem_auth: AuthResponse = serde_json::from_slice(&mem_body).unwrap();

    // 2. Admin login + grant membership to mem_auth.
    let (st_adm, _, adm_body) = send_json(
        &app,
        Method::POST,
        "/v1/admin/login",
        None,
        Some(json!({ "token": "admin_secret_key_for_content_test_256bit_0123456789" })),
    )
    .await;
    assert_eq!(st_adm, StatusCode::OK);
    let adm_sess = serde_json::from_slice::<Value>(&adm_body).unwrap()["sessionToken"]
        .as_str()
        .unwrap()
        .to_string();

    let (st_grant, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/v1/admin/users/{}/entitlements", mem_auth.user.user_id),
        Some(&adm_sess),
        Some(json!({ "planCode": "member", "durationDays": 30 })),
    )
    .await;
    assert_eq!(st_grant, StatusCode::OK);

    // 3. Admin creates draft pack, batch imports 2 PGNs (with 1 duplicate -> 2 imported, 1 skipped).
    let (st_cr, _, body_cr) = send_json(
        &app,
        Method::POST,
        "/v1/admin/content/packs",
        Some(&adm_sess),
        Some(json!({
            "slug": slug,
            "title": "烟雾测试古谱包",
            "category": "classic",
            "tier": "free",
            "tags": ["测试", "古谱"]
        })),
    )
    .await;
    assert_eq!(st_cr, StatusCode::CREATED);
    let pack_id = serde_json::from_slice::<Value>(&body_cr).unwrap()["pack"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let pgn_batch = r#"
[Event "橘中秘顺炮"]
[Red "橘中秘"]
[Black "古谱"]
[Result "1-0"]

1. h2e2 h9g7 2. h0g2 1-0

[Event "橘中秘顺炮重复"]
[Red "橘中秘"]
[Black "古谱"]
[Result "1-0"]

1. H2-E2 H9-G7 2. H0-G2 1-0

[Event "梅花谱屏风马"]
[Red "梅花谱"]
[Black "王再越"]
[Result "0-1"]

1. h2e2 h9g7 2. h0g2 g6g5 0-1
"#;
    let (st_imp, _, body_imp) = send_json(
        &app,
        Method::POST,
        &format!("/v1/admin/content/packs/{pack_id}/games"),
        Some(&adm_sess),
        Some(json!({ "pgnText": pgn_batch, "defaultOpeningTag": "中炮测试" })),
    )
    .await;
    assert_eq!(st_imp, StatusCode::OK);
    let imp_val: Value = serde_json::from_slice(&body_imp).unwrap();
    assert_eq!(imp_val["importedCount"], json!(2));
    assert_eq!(imp_val["skippedDuplicateCount"], json!(1));
    assert_eq!(imp_val["totalGamesCount"], json!(2));

    // Draft pack is not yet visible to clients.
    let (st_hidden, _, _) = send_json(
        &app,
        Method::GET,
        &format!("/v1/content/packs/{slug}/games"),
        None,
        None,
    )
    .await;
    assert_eq!(st_hidden, StatusCode::NOT_FOUND);

    // 4. Admin publishes free pack -> unauthenticated client pulls games cleanly.
    let (st_pub, _, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/v1/admin/content/packs/{pack_id}"),
        Some(&adm_sess),
        Some(json!({ "status": "published" })),
    )
    .await;
    assert_eq!(st_pub, StatusCode::OK);

    let (st_list, _, body_list) =
        send_json(&app, Method::GET, "/v1/content/packs", None, None).await;
    assert_eq!(st_list, StatusCode::OK);
    let packs_arr = serde_json::from_slice::<Value>(&body_list).unwrap()["packs"]
        .as_array()
        .unwrap()
        .clone();
    assert!(packs_arr
        .iter()
        .any(|p| p["slug"] == json!(slug) && p["entitled"] == json!(true)));

    let (st_games, _, body_games) = send_json(
        &app,
        Method::GET,
        &format!("/v1/content/packs/{slug}/games"),
        None,
        None,
    )
    .await;
    assert_eq!(st_games, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body_games).unwrap()["games"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // 5. Switch tier to 'member' -> free user blocked (403 membership_required), member succeeds (200).
    let (st_tier, _, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/v1/admin/content/packs/{pack_id}"),
        Some(&adm_sess),
        Some(json!({ "tier": "member" })),
    )
    .await;
    assert_eq!(st_tier, StatusCode::OK);

    let (st_free_block, _, body_free_block) = send_json(
        &app,
        Method::GET,
        &format!("/v1/content/packs/{slug}/games"),
        Some(&free_auth.tokens.access_token),
        None,
    )
    .await;
    assert_eq!(st_free_block, StatusCode::FORBIDDEN);
    assert_eq!(
        serde_json::from_slice::<ProblemDetails>(&body_free_block)
            .unwrap()
            .code,
        "membership_required"
    );

    let (st_mem_ok, _, _) = send_json(
        &app,
        Method::GET,
        &format!("/v1/content/packs/{slug}/games"),
        Some(&mem_auth.tokens.access_token),
        None,
    )
    .await;
    assert_eq!(st_mem_ok, StatusCode::OK);

    // 6. Admin publishes daily puzzle for 2099-01-01 & client retrieves it.
    let (st_dp, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/admin/content/daily-puzzles",
        Some(&adm_sess),
        Some(json!({
            "puzzleDate": "2099-01-01",
            "title": "测试铁门栓",
            "difficulty": "进阶",
            "stars": 2,
            "fen": "4k4/3ap4/4a4/9/9/9/2R6/4C4/9/4K4 w - - 0 1",
            "solutionIccs": ["c3c9"],
            "hint": "车沉底绝杀"
        })),
    )
    .await;
    assert_eq!(st_dp, StatusCode::OK);

    let (st_dp_get, _, body_dp_get) = send_json(
        &app,
        Method::GET,
        "/v1/content/daily-puzzle?date=2099-01-01",
        None,
        None,
    )
    .await;
    assert_eq!(st_dp_get, StatusCode::OK);
    let dp_val = serde_json::from_slice::<Value>(&body_dp_get).unwrap();
    assert_eq!(dp_val["puzzle"]["title"], json!("测试铁门栓"));

    // 7. Admin batch imports 2 puzzles into puzzle_pool (supporting hintIdea/source aliases),
    //    verifies duplicate skipping, deterministic rotation across 2 consecutive days,
    //    manual override precedence, and PATCH/DELETE lifecycle.
    let pool_fen_1 = "3ak4/4a4/9/9/9/9/9/4C4/3R5/4K4 w - - 0 1";
    let pool_fen_2 = "4k4/4a4/3a5/9/9/9/9/4C4/5R3/4K4 w - - 0 1";
    let (st_imp, _, body_imp) = send_json(
        &app,
        Method::POST,
        "/v1/admin/content/puzzle-pool/import",
        Some(&adm_sess),
        Some(json!({
            "puzzles": [
                {
                    "title": "__smoke_pool_1",
                    "category": "tactics",
                    "difficulty": "基础",
                    "stars": 1,
                    "fen": pool_fen_1,
                    "solutionIccs": ["d1d9"],
                    "hintIdea": "沉车叫将",
                    "source": "自动化测试池"
                },
                {
                    "title": "__smoke_pool_2",
                    "category": "tactics",
                    "difficulty": "进阶",
                    "stars": 2,
                    "fen": pool_fen_2,
                    "solutionIccs": ["f1f9"],
                    "hint": "右侧沉车",
                    "sourceLabel": "自动化测试池"
                }
            ]
        })),
    )
    .await;
    assert_eq!(st_imp, StatusCode::OK);
    let imp_val = serde_json::from_slice::<Value>(&body_imp).unwrap();
    assert_eq!(imp_val["importedCount"], json!(2));
    assert_eq!(imp_val["skippedDuplicateCount"], json!(0));
    assert_eq!(imp_val["invalidCount"], json!(0));

    // Re-importing the exact same puzzles (ignoring dash/case) skips duplicates cleanly.
    let (st_dup, _, body_dup) = send_json(
        &app,
        Method::POST,
        "/v1/admin/content/puzzle-pool/import",
        Some(&adm_sess),
        Some(json!({
            "puzzles": [
                {
                    "title": "__smoke_pool_1_dup",
                    "fen": pool_fen_1,
                    "solutionIccs": ["D1-D9"]
                }
            ]
        })),
    )
    .await;
    assert_eq!(st_dup, StatusCode::OK);
    let dup_val = serde_json::from_slice::<Value>(&body_dup).unwrap();
    assert_eq!(dup_val["importedCount"], json!(0));
    assert_eq!(dup_val["skippedDuplicates"], json!(1));

    // Consecutive dates without manual override deterministically select distinct pool puzzles.
    let (st_rot1_a, _, body_rot1_a) = send_json(
        &app,
        Method::GET,
        "/v1/content/daily-puzzle?date=2098-06-01",
        None,
        None,
    )
    .await;
    assert_eq!(st_rot1_a, StatusCode::OK);
    let rot1_a = serde_json::from_slice::<Value>(&body_rot1_a).unwrap();

    let (st_rot1_b, _, body_rot1_b) = send_json(
        &app,
        Method::GET,
        "/v1/content/daily-puzzle?date=2098-06-01",
        None,
        None,
    )
    .await;
    assert_eq!(st_rot1_b, StatusCode::OK);
    let rot1_b = serde_json::from_slice::<Value>(&body_rot1_b).unwrap();
    assert_eq!(rot1_a["puzzle"]["id"], rot1_b["puzzle"]["id"]);

    let (st_rot2, _, body_rot2) = send_json(
        &app,
        Method::GET,
        "/v1/content/daily-puzzle?date=2098-06-02",
        None,
        None,
    )
    .await;
    assert_eq!(st_rot2, StatusCode::OK);
    let rot2 = serde_json::from_slice::<Value>(&body_rot2).unwrap();
    assert_ne!(rot1_a["puzzle"]["id"], rot2["puzzle"]["id"]);

    // Manual daily_puzzles date override keeps highest precedence even with pool populated.
    let (st_ovr, _, body_ovr) = send_json(
        &app,
        Method::GET,
        "/v1/content/daily-puzzle?date=2099-01-01",
        None,
        None,
    )
    .await;
    assert_eq!(st_ovr, StatusCode::OK);
    let ovr_val = serde_json::from_slice::<Value>(&body_ovr).unwrap();
    assert_eq!(ovr_val["puzzle"]["title"], json!("测试铁门栓"));

    // List pool, PATCH one item's enabled status, and DELETE the two smoke items via admin API.
    let (st_plist, _, body_plist) = send_json(
        &app,
        Method::GET,
        "/v1/admin/content/puzzle-pool?limit=50",
        Some(&adm_sess),
        None,
    )
    .await;
    assert_eq!(st_plist, StatusCode::OK);
    let plist_val = serde_json::from_slice::<Value>(&body_plist).unwrap();
    let smoke_ids: Vec<String> = plist_val["puzzles"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| {
            p["title"]
                .as_str()
                .map(|t| t.starts_with("__smoke_pool_"))
                .unwrap_or(false)
        })
        .filter_map(|p| p["id"].as_str().map(str::to_string))
        .collect();
    assert_eq!(smoke_ids.len(), 2);

    let (st_patch_p, _, body_patch_p) = send_json(
        &app,
        Method::PATCH,
        &format!("/v1/admin/content/puzzle-pool/{}", smoke_ids[0]),
        Some(&adm_sess),
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(st_patch_p, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body_patch_p).unwrap()["puzzle"]["enabled"],
        json!(false)
    );

    for sid in &smoke_ids {
        let (st_del_p, _, _) = send_json(
            &app,
            Method::DELETE,
            &format!("/v1/admin/content/puzzle-pool/{sid}"),
            Some(&adm_sess),
            None,
        )
        .await;
        assert_eq!(st_del_p, StatusCode::NO_CONTENT);
    }

    // Clean up test rows so shared DB stays tidy.
    let _ = sqlx::query("DELETE FROM puzzle_pool WHERE title LIKE '__smoke_pool_%'")
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM content_packs WHERE slug = $1")
        .bind(&slug)
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM daily_puzzles WHERE puzzle_date = '2099-01-01'")
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM users WHERE id IN ($1, $2)")
        .bind(free_auth.user.user_id)
        .bind(mem_auth.user.user_id)
        .execute(&pool)
        .await;
}

#[tokio::test]
async fn cors_allows_capacitor_harmony_h5_and_local_dev_origins() {
    let app = build_app(test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false)).unwrap();

    for origin in [
        "capacitor://localhost",
        "https://localhost",
        "https://appassets.xiangqix.local",
        "https://xiangqix.com",
        "https://www.xiangqix.com",
        "https://m.xiangqix.com",
        "http://localhost:10086",
    ] {
        // Preflight OPTIONS for DELETE /v1/me with Authorization + Content-Type
        let preflight = Request::builder()
            .method(Method::OPTIONS)
            .uri("/v1/me")
            .header(ORIGIN, origin)
            .header(ACCESS_CONTROL_REQUEST_METHOD, "DELETE")
            .header(
                ACCESS_CONTROL_REQUEST_HEADERS,
                "authorization, content-type",
            )
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(preflight).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::OK,
            "preflight failed for {origin}"
        );
        assert_eq!(
            res.headers()
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some(origin),
            "unexpected Allow-Origin for {origin}"
        );
        let allow_methods = res
            .headers()
            .get(ACCESS_CONTROL_ALLOW_METHODS)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        for m in ["GET", "POST", "PATCH", "DELETE", "OPTIONS"] {
            assert!(
                allow_methods.contains(m),
                "Allow-Methods '{allow_methods}' missing {m} for {origin}"
            );
        }
        let allow_headers = res
            .headers()
            .get(ACCESS_CONTROL_ALLOW_HEADERS)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        assert!(
            allow_headers.contains("authorization") && allow_headers.contains("content-type"),
            "Allow-Headers '{allow_headers}' missing authorization/content-type for {origin}"
        );

        // Actual GET /v1/meta request
        let actual = Request::builder()
            .method(Method::GET)
            .uri("/v1/meta")
            .header(ORIGIN, origin)
            .body(Body::empty())
            .unwrap();
        let actual_res = app.clone().oneshot(actual).await.unwrap();
        assert_eq!(actual_res.status(), StatusCode::OK);
        assert_eq!(
            actual_res
                .headers()
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some(origin)
        );
    }

    // Disallowed origin must not receive Access-Control-Allow-Origin
    let evil = Request::builder()
        .method(Method::OPTIONS)
        .uri("/v1/me")
        .header(ORIGIN, "https://evil.example.com")
        .header(ACCESS_CONTROL_REQUEST_METHOD, "DELETE")
        .body(Body::empty())
        .unwrap();
    let evil_res = app.clone().oneshot(evil).await.unwrap();
    assert!(evil_res
        .headers()
        .get(ACCESS_CONTROL_ALLOW_ORIGIN)
        .is_none());

    // cors_allow_any = true takes precedence over default cors_origins list
    let mut any_cfg = test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false);
    any_cfg.cors_allow_any = true;
    let any_app = build_app(any_cfg).unwrap();
    let any_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/meta")
        .header(ORIGIN, "https://any.example.com")
        .body(Body::empty())
        .unwrap();
    let any_res = any_app.oneshot(any_req).await.unwrap();
    assert_eq!(
        any_res
            .headers()
            .get(ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );
}

#[tokio::test]
async fn email_verify_deserializes_all_platforms_and_email_send_allows_unbound_login() {
    for (plat_str, expected) in [
        ("ios", Platform::Ios),
        ("android", Platform::Android),
        ("h5", Platform::H5),
        ("desktop-mac", Platform::DesktopMac),
        ("desktop-win", Platform::DesktopWin),
        ("desktop-linux", Platform::DesktopLinux),
    ] {
        let payload = json!({
            "email": "user@example.com",
            "code": "123456",
            "deviceId": "ios_device_001",
            "deviceName": "iPhone · 象棋X App",
            "platform": plat_str,
            "appVersion": "1.0.0",
            "agreedLegalVersion": "2026-11"
        });
        let parsed: EmailVerifyRequest = serde_json::from_value(payload).unwrap();
        assert_eq!(parsed.platform, expected);
        assert_eq!(parsed.agreed_legal_version.as_deref(), Some("2026-11"));
    }

    let app = build_app(test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", true)).unwrap();
    let (st_send, _, body_send) = send_json(
        &app,
        Method::POST,
        "/v1/auth/email/send",
        None,
        Some(json!({
            "email": "fresh-unbound@example.com",
            "purpose": "login"
        })),
    )
    .await;
    assert_eq!(st_send, StatusCode::OK);
    let sent: OtpSendResponse = serde_json::from_slice(&body_send).unwrap();
    assert!(sent.sent);
    assert_eq!(sent.cooldown_sec, 60);
    assert_eq!(sent.expires_in_sec, 600);
}

#[tokio::test]
async fn delete_me_requires_bearer_token_without_body() {
    let app = build_app(test_config("postgres://xqs:xqs@127.0.0.1:59999/xqs", false)).unwrap();

    let (st_missing, _, body_missing) = send_json(&app, Method::DELETE, "/v1/me", None, None).await;
    assert_eq!(st_missing, StatusCode::UNAUTHORIZED);
    let p_missing: ProblemDetails = serde_json::from_slice(&body_missing).unwrap();
    assert_eq!(p_missing.code, "missing_token");

    let (st_invalid, _, body_invalid) =
        send_json(&app, Method::DELETE, "/v1/me", Some("not-a-jwt"), None).await;
    assert_eq!(st_invalid, StatusCode::UNAUTHORIZED);
    let p_invalid: ProblemDetails = serde_json::from_slice(&body_invalid).unwrap();
    assert_eq!(p_invalid.code, "invalid_token");
}

#[tokio::test]
#[ignore = "requires running Postgres instance (XQS_TEST_DATABASE_URL)"]
async fn e2e_email_login_device_evict_and_delete_me() {
    let url = std::env::var("XQS_TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://xqs:xqs@localhost:5432/xqs".to_string());
    let pool = lazy_pg_pool(&url).unwrap();
    run_migrations(&pool).await.unwrap();

    let cfg = test_config(&url, true);
    let memory = Arc::new(MemoryStore::new());
    let ephemeral: Arc<dyn EphemeralStore> = memory.clone();
    let jwt = Arc::new(
        JwtKeys::from_hex_seed(
            cfg.jwt_private_key_hex.as_deref().unwrap(),
            cfg.jwt_issuer.clone(),
            cfg.access_ttl_sec,
        )
        .unwrap(),
    );
    let wechat = Arc::new(WechatClient::new(
        None,
        None,
        cfg.wx_qr_page.clone(),
        cfg.wx_env_version.clone(),
        true,
    ));
    let apple = Arc::new(
        AppleAuthClient::new(
            None,
            None,
            None,
            cfg.apple_client_ids.clone(),
            b"test-apple-secret-seed",
            true,
        )
        .unwrap(),
    );
    let email_sender = Arc::new(EmailSender::new(None, 465, None, None, None, true));
    let dolopay = Arc::new(DoloPayClient::new(None, None, None, None, None));
    let (qr_notify, _) = broadcast::channel(32);

    let app = build_router(AppState {
        config: cfg,
        db: pool.clone(),
        ephemeral: ephemeral.clone(),
        jwt,
        wechat,
        apple,
        email: email_sender,
        dolopay,
        vision: Arc::new(xqs_api::providers::vision::VisionClient::disabled()),
        local_vision: Arc::new(xqs_api::providers::vision_local::LocalVisionEngine::disabled()),
        oss: None,
        oss_dist: None,
        qr_notify,
        openapi_json: openapi::openapi_value(),
        download_channel: std::sync::Arc::new(tokio::sync::RwLock::new(None)),
    });

    let tag = &Uuid::new_v4().simple().to_string()[..10];
    let bound_email = format!("bound_{tag}@example.com");
    let fresh_email = format!("fresh_{tag}@example.com");

    // 1. Weapp login -> bind email -> email/verify falls back to the exact same user_id.
    let (st_wx, _, body_wx) = send_json(
        &app,
        Method::POST,
        "/v1/auth/weapp/login",
        None,
        Some(json!({
            "code": format!("dev:wx_del_{tag}"),
            "deviceId": format!("weapp-{tag}"),
            "deviceName": "微信小程序",
            "appVersion": "1.0.0"
        })),
    )
    .await;
    assert_eq!(st_wx, StatusCode::OK);
    let wx_auth: AuthResponse = serde_json::from_slice(&body_wx).unwrap();

    let (st_bind_send, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/auth/email/send",
        None,
        Some(json!({ "email": bound_email, "purpose": "bind" })),
    )
    .await;
    assert_eq!(st_bind_send, StatusCode::OK);

    // Seed known OTP 123456 for bind verification.
    let bind_key = format!("otp:email:bind:{}", sha256_hex(&bound_email));
    ephemeral
        .set_ex(
            &bind_key,
            &json!({ "code_hash": sha256_hex("123456"), "attempts": 0, "purpose": "bind" })
                .to_string(),
            600,
        )
        .await
        .unwrap();

    let (st_bind, _, body_bind) = send_json(
        &app,
        Method::POST,
        "/v1/me/email/bind",
        Some(&wx_auth.tokens.access_token),
        Some(json!({ "email": bound_email, "code": "123456" })),
    )
    .await;
    assert_eq!(st_bind, StatusCode::OK);
    let bound_profile: UserProfile = serde_json::from_slice(&body_bind).unwrap();
    assert!(bound_profile.providers.iter().any(|p| p == "email"));
    // Bound mailbox is disclosed in masked form (mask_email keeps first 2 chars).
    assert_eq!(
        bound_profile.masked_email.as_deref(),
        Some("bo***@example.com")
    );

    // Email login with bound email resolves to wx_auth.user.user_id.
    let login_key = format!("otp:email:login:{}", sha256_hex(&bound_email));
    ephemeral
        .set_ex(
            &login_key,
            &json!({ "code_hash": sha256_hex("123456"), "attempts": 0, "purpose": "login" })
                .to_string(),
            600,
        )
        .await
        .unwrap();
    let (st_ev, _, body_ev) = send_json(
        &app,
        Method::POST,
        "/v1/auth/email/verify",
        None,
        Some(json!({
            "email": bound_email,
            "code": "123456",
            "deviceId": format!("ios_{tag}"),
            "deviceName": "iPhone · 象棋X App",
            "platform": "ios",
            "appVersion": "1.0.0",
            "agreedLegalVersion": "2026-11"
        })),
    )
    .await;
    assert_eq!(st_ev, StatusCode::OK);
    let ev_auth: AuthResponse = serde_json::from_slice(&body_ev).unwrap();
    assert_eq!(ev_auth.user.user_id, wx_auth.user.user_id);

    // 2. Unbound email login creates a brand new user_id, and hitting 3-device limit triggers eviction flow.
    let fresh_login_key = format!("otp:email:login:{}", sha256_hex(&fresh_email));
    for (idx, plat) in ["android", "h5", "desktop-mac"].iter().enumerate() {
        ephemeral
            .set_ex(
                &fresh_login_key,
                &json!({ "code_hash": sha256_hex("123456"), "attempts": 0, "purpose": "login" })
                    .to_string(),
                600,
            )
            .await
            .unwrap();
        let (s, _, b) = send_json(
            &app,
            Method::POST,
            "/v1/auth/email/verify",
            None,
            Some(json!({
                "email": fresh_email,
                "code": "123456",
                "deviceId": format!("fdev{idx}_{tag}"),
                "deviceName": format!("Fresh Dev {idx}"),
                "platform": plat,
                "appVersion": "1.0.0",
                "agreedLegalVersion": "2026-11"
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let a: AuthResponse = serde_json::from_slice(&b).unwrap();
        assert_ne!(a.user.user_id, wx_auth.user.user_id);
    }

    // 4th device hits 409 device_limit with evictionToken; device-evict-login succeeds.
    ephemeral
        .set_ex(
            &fresh_login_key,
            &json!({ "code_hash": sha256_hex("123456"), "attempts": 0, "purpose": "login" })
                .to_string(),
            600,
        )
        .await
        .unwrap();
    let (st_lim, _, body_lim) = send_json(
        &app,
        Method::POST,
        "/v1/auth/email/verify",
        None,
        Some(json!({
            "email": fresh_email,
            "code": "123456",
            "deviceId": format!("fdev4_{tag}"),
            "deviceName": "Fresh Dev 4",
            "platform": "desktop-linux",
            "appVersion": "1.0.0"
        })),
    )
    .await;
    assert_eq!(st_lim, StatusCode::CONFLICT);
    let lim_val: Value = serde_json::from_slice(&body_lim).unwrap();
    assert_eq!(lim_val["code"], json!("device_limit"));
    let eviction_token = lim_val["evictionToken"].as_str().unwrap().to_string();

    let (st_evict, _, body_evict) = send_json(
        &app,
        Method::POST,
        "/v1/auth/device-evict-login",
        None,
        Some(json!({
            "evictionToken": eviction_token,
            "evictAll": true
        })),
    )
    .await;
    assert_eq!(st_evict, StatusCode::OK);
    let evicted_auth: AuthResponse = serde_json::from_slice(&body_evict).unwrap();
    let fresh_user_id = evicted_auth.user.user_id;

    // 3. DELETE /v1/me on fresh_user_id (no orders) -> 200 OK, old tokens rejected, email released.
    let (st_del1, _, body_del1) = send_json(
        &app,
        Method::DELETE,
        "/v1/me",
        Some(&evicted_auth.tokens.access_token),
        None,
    )
    .await;
    assert_eq!(st_del1, StatusCode::OK);
    let del1: DeleteAccountResponse = serde_json::from_slice(&body_del1).unwrap();
    assert!(del1.deleted);
    assert!(del1.deleted_at > 0);

    let (st_after_me, _, body_after_me) = send_json(
        &app,
        Method::GET,
        "/v1/me",
        Some(&evicted_auth.tokens.access_token),
        None,
    )
    .await;
    assert_eq!(st_after_me, StatusCode::UNAUTHORIZED);
    assert_eq!(
        serde_json::from_slice::<ProblemDetails>(&body_after_me)
            .unwrap()
            .code,
        "session_revoked"
    );

    let (st_after_ref, _, body_after_ref) = send_json(
        &app,
        Method::POST,
        "/v1/auth/refresh",
        None,
        Some(json!({
            "refreshToken": evicted_auth.tokens.refresh_token,
            "deviceId": format!("fdev4_{tag}")
        })),
    )
    .await;
    assert_eq!(st_after_ref, StatusCode::UNAUTHORIZED);
    assert_eq!(
        serde_json::from_slice::<ProblemDetails>(&body_after_ref)
            .unwrap()
            .code,
        "invalid_refresh_token"
    );

    // Re-registering with the same email succeeds and assigns a new user_id.
    ephemeral
        .set_ex(
            &fresh_login_key,
            &json!({ "code_hash": sha256_hex("123456"), "attempts": 0, "purpose": "login" })
                .to_string(),
            600,
        )
        .await
        .unwrap();
    let (st_rereg, _, body_rereg) = send_json(
        &app,
        Method::POST,
        "/v1/auth/email/verify",
        None,
        Some(json!({
            "email": fresh_email,
            "code": "123456",
            "deviceId": format!("fdev_new_{tag}"),
            "deviceName": "Re-registered",
            "platform": "ios",
            "appVersion": "1.0.0"
        })),
    )
    .await;
    assert_eq!(st_rereg, StatusCode::OK);
    let rereg_auth: AuthResponse = serde_json::from_slice(&body_rereg).unwrap();
    assert_ne!(rereg_auth.user.user_id, fresh_user_id);

    // 4. DELETE /v1/me on wx_auth.user.user_id WITH billing_orders + webhook + entitlement + sync + inbox.
    let wx_uid = wx_auth.user.user_id;
    let ent_id: Uuid = sqlx::query_scalar(
        "INSERT INTO entitlements (user_id, plan_code, source, source_ref) VALUES ($1, 'member', 'purchase', 'test_order') RETURNING id",
    )
    .bind(wx_uid)
    .fetch_one(&pool)
    .await
    .unwrap();
    let order_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO billing_orders (
          out_trade_no, user_id, sku_code, sku_name, plan_code, duration_days,
          amount_cents, channel, provider, remark_code, cashier_url, status, entitlement_id, expires_at
        )
        VALUES ($1, $2, 'pro_monthly', 'Pro 月卡', 'member', 31, 600, 'alipay', 'dolopay', 'REMARK123', 'https://pay.xiangqix.com/c/1', 'paid', $3, now() + interval '15 minutes')
        RETURNING id
        "#,
    )
    .bind(format!("XQX_TEST_{tag}"))
    .bind(wx_uid)
    .bind(ent_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO billing_webhook_events (idempotency_key, provider, order_id, payload) VALUES ($1, 'dolopay', $2, '{}'::jsonb)",
    )
    .bind(format!("wh_test_{tag}"))
    .bind(order_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO user_messages (user_id, category, title, body) VALUES ($1, 'system', 'hello', 'world')",
    )
    .bind(wx_uid)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sync_records (user_id, entity_type, entity_id, server_version, client_updated_at, device_id, payload) VALUES ($1, 'pref', 'pref:theme', 1, 1700000000000, 'd1', '{}'::jsonb)",
    )
    .bind(wx_uid)
    .execute(&pool)
    .await
    .unwrap();

    let (st_del2, _, body_del2) = send_json(
        &app,
        Method::DELETE,
        "/v1/me",
        Some(&wx_auth.tokens.access_token),
        None,
    )
    .await;
    assert_eq!(st_del2, StatusCode::OK);
    let del2: DeleteAccountResponse = serde_json::from_slice(&body_del2).unwrap();
    assert!(del2.deleted);

    let user_row = sqlx::query("SELECT nickname, status FROM users WHERE id = $1")
        .bind(wx_uid)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(user_row.get::<String, _>("nickname"), "已注销用户");
    assert_eq!(user_row.get::<String, _>("status"), "deleted");

    let order_row = sqlx::query(
        "SELECT entitlement_id, cashier_url, remark_code FROM billing_orders WHERE id = $1",
    )
    .bind(order_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(order_row.get::<Option<Uuid>, _>("entitlement_id").is_none());
    assert!(order_row.get::<Option<String>, _>("cashier_url").is_none());
    assert!(order_row.get::<Option<String>, _>("remark_code").is_none());

    let id_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM identities WHERE user_id = $1")
        .bind(wx_uid)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(id_count, 0);

    // Clean up test rows.
    let _ = sqlx::query("DELETE FROM billing_webhook_events WHERE order_id = $1")
        .bind(order_id)
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM billing_orders WHERE id = $1")
        .bind(order_id)
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM users WHERE id IN ($1, $2)")
        .bind(wx_uid)
        .bind(rereg_auth.user.user_id)
        .execute(&pool)
        .await;
}

#[tokio::test]
#[ignore = "requires running Postgres instance (XQS_TEST_DATABASE_URL)"]
async fn e2e_apple_login_bind_anti_split_replay_and_delete_revoke_roundtrip() {
    let db_url = std::env::var("XQS_TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://xqs:xqs@localhost:5432/xqs".to_string());
    let pool = lazy_pg_pool(&db_url).unwrap();
    run_migrations(&pool).await.unwrap();

    let cfg = test_config(&db_url, true);
    let ephemeral: Arc<dyn EphemeralStore> = Arc::new(MemoryStore::new());
    let jwt = Arc::new(
        JwtKeys::from_hex_seed(
            cfg.jwt_private_key_hex.as_deref().unwrap(),
            cfg.jwt_issuer.clone(),
            cfg.access_ttl_sec,
        )
        .unwrap(),
    );
    let wechat = Arc::new(WechatClient::new(
        None,
        None,
        cfg.wx_qr_page.clone(),
        cfg.wx_env_version.clone(),
        true,
    ));
    let apple = Arc::new(
        AppleAuthClient::new(
            None,
            None,
            None,
            cfg.apple_client_ids.clone(),
            b"test-apple-secret-seed",
            true,
        )
        .unwrap(),
    );
    let email_sender = Arc::new(EmailSender::new(None, 465, None, None, None, true));
    let dolopay = Arc::new(DoloPayClient::new(None, None, None, None, None));
    let (qr_notify, _) = broadcast::channel(32);

    let app = build_router(AppState {
        config: cfg,
        db: pool.clone(),
        ephemeral: ephemeral.clone(),
        jwt,
        wechat,
        apple,
        email: email_sender,
        dolopay,
        vision: Arc::new(xqs_api::providers::vision::VisionClient::disabled()),
        local_vision: Arc::new(xqs_api::providers::vision_local::LocalVisionEngine::disabled()),
        oss: None,
        oss_dist: None,
        qr_notify,
        openapi_json: openapi::openapi_value(),
        download_channel: std::sync::Arc::new(tokio::sync::RwLock::new(None)),
    });

    let tag = &Uuid::new_v4().simple().to_string()[..10];

    // 1. New Apple user with private relay email -> creates apple identity ONLY (not email).
    let priv_token = format!("dev_apple:priv_{tag}|hide_{tag}@privaterelay.appleid.com|private");
    let (st1, _, body1) = send_json(
        &app,
        Method::POST,
        "/v1/auth/apple/login",
        None,
        Some(json!({
            "identityToken": priv_token,
            "authorizationCode": format!("dev_apple_code:rt_{tag}"),
            "deviceId": format!("ios_p_{tag}"),
            "deviceName": "iPhone · 象棋X App",
            "platform": "ios",
            "appVersion": "1.0.1"
        })),
    )
    .await;
    assert_eq!(
        st1,
        StatusCode::OK,
        "body={}",
        String::from_utf8_lossy(&body1)
    );
    let priv_auth: AuthResponse = serde_json::from_slice(&body1).unwrap();
    assert_eq!(priv_auth.user.providers, vec!["apple".to_string()]);
    assert!(priv_auth.user.masked_email.is_none());

    let stored_secret: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT secret_ciphertext FROM identities WHERE user_id = $1 AND provider = 'apple'",
    )
    .bind(priv_auth.user.user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(stored_secret.as_deref().is_some_and(|b| !b.is_empty()));

    // 2. Replaying the exact same identityToken is rejected.
    let (st_replay, _, body_replay) = send_json(
        &app,
        Method::POST,
        "/v1/auth/apple/login",
        None,
        Some(json!({
            "identityToken": priv_token,
            "deviceId": format!("ios_p_{tag}"),
            "deviceName": "iPhone · 象棋X App",
            "platform": "ios",
            "appVersion": "1.0.1"
        })),
    )
    .await;
    assert_eq!(st_replay, StatusCode::UNAUTHORIZED);
    assert_eq!(
        serde_json::from_slice::<ProblemDetails>(&body_replay)
            .unwrap()
            .code,
        "apple_token_reused"
    );

    // 3. Existing email account + Apple login with verified real email -> auto-links to same user_id.
    let existing_email = format!("apple_merge_{tag}@example.com");
    let otp_key = format!("otp:email:login:{}", sha256_hex(&existing_email));
    ephemeral
        .set_ex(
            &otp_key,
            &json!({ "code_hash": sha256_hex("654321"), "attempts": 0, "purpose": "login" })
                .to_string(),
            600,
        )
        .await
        .unwrap();
    let (st_em, _, body_em) = send_json(
        &app,
        Method::POST,
        "/v1/auth/email/verify",
        None,
        Some(json!({
            "email": existing_email,
            "code": "654321",
            "deviceId": format!("desk_{tag}"),
            "deviceName": "Mac",
            "platform": "desktop-mac",
            "appVersion": "1.0.1"
        })),
    )
    .await;
    assert_eq!(st_em, StatusCode::OK);
    let email_auth: AuthResponse = serde_json::from_slice(&body_em).unwrap();

    let merge_token = format!("dev_apple:merge_{tag}|{existing_email}|real");
    let (st_merge, _, body_merge) = send_json(
        &app,
        Method::POST,
        "/v1/auth/apple/login",
        None,
        Some(json!({
            "identityToken": merge_token,
            "authorizationCode": format!("dev_apple_code:merge_{tag}"),
            "deviceId": format!("ios_m_{tag}"),
            "deviceName": "iPhone · 象棋X App",
            "platform": "ios",
            "appVersion": "1.0.1"
        })),
    )
    .await;
    assert_eq!(st_merge, StatusCode::OK);
    let merged_auth: AuthResponse = serde_json::from_slice(&body_merge).unwrap();
    assert_eq!(merged_auth.user.user_id, email_auth.user.user_id);
    assert!(merged_auth.user.providers.contains(&"apple".to_string()));
    assert!(merged_auth.user.providers.contains(&"email".to_string()));

    // 4. Binding an already-bound Apple ID to another user returns 409 apple_already_bound.
    let (st_conflict, _, body_conflict) = send_json(
        &app,
        Method::POST,
        "/v1/me/apple/bind",
        Some(&priv_auth.tokens.access_token),
        Some(json!({
            "identityToken": format!("dev_apple:merge_{tag}")
        })),
    )
    .await;
    assert_eq!(st_conflict, StatusCode::CONFLICT);
    assert_eq!(
        serde_json::from_slice::<ProblemDetails>(&body_conflict)
            .unwrap()
            .code,
        "apple_already_bound"
    );

    // 5. DELETE /v1/me on priv_auth revokes stored Apple token and deletes user.
    let (st_del, _, body_del) = send_json(
        &app,
        Method::DELETE,
        "/v1/me",
        Some(&priv_auth.tokens.access_token),
        None,
    )
    .await;
    assert_eq!(st_del, StatusCode::OK);
    let del_resp: DeleteAccountResponse = serde_json::from_slice(&body_del).unwrap();
    assert!(del_resp.deleted);

    let audit_detail: serde_json::Value = sqlx::query_scalar(
        "SELECT detail FROM audit_log WHERE user_id = $1 AND action = 'account_deleted' ORDER BY id DESC LIMIT 1",
    )
    .bind(priv_auth.user.user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit_detail["appleRevoked"], json!(true));

    // Clean up remaining test user.
    let _ = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(email_auth.user.user_id)
        .execute(&pool)
        .await;
}
