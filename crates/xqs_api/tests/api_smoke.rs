use axum::body::{to_bytes, Body};
use axum::http::{
    header::{AUTHORIZATION, CONTENT_TYPE},
    Method, Request, StatusCode,
};
use serde_json::{json, Value};
use sqlx::Row;
use tower::ServiceExt;
use uuid::Uuid;
use xq_sync_proto::{
    AuthResponse, DevicesResponse, EntitlementsResponse, HealthResponse, MetaResponse,
    MutationStatus, ProblemDetails, PullResponse, PushResponse, QrTicketCreateResponse,
    QrTicketPollResponse, QrTicketPreviewResponse, QrTicketStatus, SyncRecord, TokenPair,
    UserProfile,
};
use xqs_api::{build_app, lazy_pg_pool, run_migrations, Config};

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
    assert!(!meta.features.sms_login_enabled);
    assert!(meta.login_methods.iter().any(|m| m == "email"));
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
        "/v1/auth/qr/tickets",
        "/v1/auth/qr/tickets/{id}",
        "/v1/auth/qr/tickets/{id}/preview",
        "/v1/auth/qr/tickets/{id}/confirm",
        "/v1/auth/email/send",
        "/v1/auth/email/verify",
        "/v1/auth/refresh",
        "/v1/auth/logout",
        "/v1/me",
        "/v1/me/email/bind",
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

    let (st_gen, _, body_gen) = send_json(
        &admin_app,
        Method::POST,
        "/v1/admin/redeem-codes/generate",
        Some(adm_sess),
        Some(json!({
            "batch": format!("smoke-{tag}"),
            "planCode": "member",
            "durationDays": 30,
            "count": 2,
            "maxUses": 1
        })),
    )
    .await;
    assert_eq!(st_gen, StatusCode::OK);
    let gen_val: Value = serde_json::from_slice(&body_gen).unwrap();
    let first_code = gen_val["codes"][0].as_str().unwrap().to_string();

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
