//! Authentication routes: WeChat Mini Program, QR Mini Program login, Email OTP, token refresh, and logout.

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use utoipa::IntoParams;
use uuid::Uuid;
use xq_sync_proto::{
    AppleBindRequest, AppleLoginRequest, AuthResponse, EmailBindRequest, EmailOtpPurpose,
    EmailSendRequest, EmailVerifyRequest, LogoutRequest, OtpSendResponse, ProblemDetails,
    QrTicketConfirmRequest, QrTicketCreateRequest, QrTicketCreateResponse, QrTicketPollResponse,
    QrTicketPreviewResponse, RefreshRequest, SmsSendRequest, SmsVerifyRequest, TokenPair,
    UserProfile, WeappLoginRequest,
};

use crate::error::ApiError;
use crate::extractors::{AuthUser, OptionalAuthUser};
use crate::jwt::sha256_hex;
use crate::services::auth as auth_svc;
use crate::state::AppState;

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct QrPollQueryParams {
    pub poll_secret: String,
}

#[utoipa::path(
    post,
    path = "/v1/auth/weapp/login",
    tag = "Auth",
    request_body = WeappLoginRequest,
    responses(
        (status = 200, description = "WeChat Mini Program session issued", body = AuthResponse),
        (status = 400, description = "Invalid request", body = ProblemDetails),
        (status = 401, description = "WeChat rejected code", body = ProblemDetails),
        (status = 409, description = "Active device limit reached", body = ProblemDetails),
        (status = 503, description = "Provider unavailable or disabled", body = ProblemDetails)
    )
)]
pub async fn weapp_login(
    State(state): State<AppState>,
    Json(req): Json<WeappLoginRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    let auth = auth_svc::weapp_login(&state, req).await?;
    Ok(Json(auth))
}

#[utoipa::path(
    post,
    path = "/v1/auth/weapp/silent-login",
    tag = "Auth",
    request_body = WeappLoginRequest,
    responses(
        (status = 200, description = "Existing WeChat Mini Program account silently restored", body = AuthResponse),
        (status = 404, description = "No existing account for this WeChat user", body = ProblemDetails),
        (status = 401, description = "WeChat rejected code", body = ProblemDetails),
        (status = 409, description = "Active device limit reached", body = ProblemDetails),
        (status = 503, description = "Provider unavailable or disabled", body = ProblemDetails)
    )
)]
pub async fn weapp_silent_login(
    State(state): State<AppState>,
    Json(req): Json<WeappLoginRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    let auth = auth_svc::weapp_silent_login(&state, req).await?;
    Ok(Json(auth))
}

#[utoipa::path(
    post,
    path = "/v1/auth/device-evict-login",
    tag = "Auth",
    request_body = auth_svc::DeviceEvictLoginRequest,
    responses(
        (status = 200, description = "Evicted selected old sessions and completed login", body = AuthResponse),
        (status = 400, description = "Invalid eviction request", body = ProblemDetails),
        (status = 401, description = "Invalid or expired evictionToken", body = ProblemDetails),
        (status = 409, description = "Remaining active devices still exceed limit", body = ProblemDetails)
    )
)]
pub async fn device_evict_login(
    State(state): State<AppState>,
    Json(req): Json<auth_svc::DeviceEvictLoginRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    let auth = auth_svc::device_evict_login(&state, req).await?;
    Ok(Json(auth))
}

#[utoipa::path(
    post,
    path = "/v1/auth/qr/tickets",
    tag = "Auth",
    request_body = QrTicketCreateRequest,
    responses(
        (status = 200, description = "Mini Program QR login ticket minted", body = QrTicketCreateResponse),
        (status = 400, description = "Invalid device request", body = ProblemDetails),
        (status = 503, description = "QR login disabled or WeChat unavailable", body = ProblemDetails)
    )
)]
pub async fn create_qr_ticket(
    State(state): State<AppState>,
    Json(req): Json<QrTicketCreateRequest>,
) -> Result<Json<QrTicketCreateResponse>, ApiError> {
    let resp = auth_svc::create_qr_ticket(&state, req).await?;
    Ok(Json(resp))
}

#[utoipa::path(
    get,
    path = "/v1/auth/qr/tickets/{id}",
    tag = "Auth",
    params(
        ("id" = Uuid, Path, description = "QR ticket UUID"),
        QrPollQueryParams
    ),
    responses(
        (status = 200, description = "QR ticket state or approved auth tokens", body = QrTicketPollResponse),
        (status = 401, description = "Invalid pollSecret", body = ProblemDetails),
        (status = 404, description = "Ticket not found or expired", body = ProblemDetails)
    )
)]
pub async fn poll_qr_ticket(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(query): Query<QrPollQueryParams>,
) -> Result<Json<QrTicketPollResponse>, ApiError> {
    let resp = auth_svc::poll_qr_ticket(&state, id, &query.poll_secret).await?;
    Ok(Json(resp))
}

#[utoipa::path(
    get,
    path = "/v1/auth/qr/tickets/{id}/preview",
    tag = "Auth",
    params(
        ("id" = Uuid, Path, description = "QR ticket UUID")
    ),
    responses(
        (status = 200, description = "Target device summary for Mini Program confirmation screen", body = QrTicketPreviewResponse),
        (status = 404, description = "Ticket not found or expired", body = ProblemDetails)
    )
)]
pub async fn preview_qr_ticket(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<QrTicketPreviewResponse>, ApiError> {
    let resp = auth_svc::preview_qr_ticket(&state, id).await?;
    Ok(Json(resp))
}

#[utoipa::path(
    post,
    path = "/v1/auth/qr/tickets/{id}/confirm",
    tag = "Auth",
    params(
        ("id" = Uuid, Path, description = "QR ticket UUID")
    ),
    request_body = QrTicketConfirmRequest,
    responses(
        (status = 200, description = "Ticket confirmation recorded", body = QrTicketPollResponse),
        (status = 401, description = "Authentication required", body = ProblemDetails),
        (status = 404, description = "Ticket not found or expired", body = ProblemDetails),
        (status = 409, description = "Ticket already consumed or device limit exceeded", body = ProblemDetails)
    )
)]
pub async fn confirm_qr_ticket(
    State(state): State<AppState>,
    OptionalAuthUser(auth_user): OptionalAuthUser,
    Path(id): Path<Uuid>,
    Json(req): Json<QrTicketConfirmRequest>,
) -> Result<Json<QrTicketPollResponse>, ApiError> {
    let resp = auth_svc::confirm_qr_ticket(&state, id, auth_user.map(|u| u.user_id), req).await?;
    Ok(Json(resp))
}

#[utoipa::path(
    post,
    path = "/v1/auth/email/send",
    tag = "Auth",
    request_body = EmailSendRequest,
    responses(
        (status = 200, description = "Email OTP dispatched", body = OtpSendResponse),
        (status = 400, description = "Invalid email format", body = ProblemDetails),
        (status = 429, description = "Cooldown, per-email, per-IP, or global hourly rate limit exceeded", body = ProblemDetails),
        (status = 503, description = "Email login/bind disabled or SMTP error", body = ProblemDetails)
    )
)]
pub async fn email_send(
    State(state): State<AppState>,
    headers: HeaderMap,
    ClientPeer(peer): ClientPeer,
    Json(req): Json<EmailSendRequest>,
) -> Result<Json<OtpSendResponse>, ApiError> {
    let purpose = req.purpose.unwrap_or(EmailOtpPurpose::Login);
    let normalized_email = req.email.trim().to_ascii_lowercase();
    // Store-review demo account: skip SMTP dispatch for Login purpose so review testing never bounces.
    if purpose == EmailOtpPurpose::Login
        && state.config.features.email_login_enabled
        && state
            .config
            .active_review_demo_otp(&normalized_email, Utc::now().timestamp())
            .is_some()
    {
        return Ok(Json(OtpSendResponse {
            sent: true,
            cooldown_sec: 60,
            expires_in_sec: 600,
        }));
    }

    let client_ip = extract_client_ip(&headers, state.config.trust_proxy, peer);
    let resp = auth_svc::email_send(&state, &req.email, req.purpose, &client_ip).await?;
    Ok(Json(resp))
}

#[utoipa::path(
    post,
    path = "/v1/auth/email/verify",
    tag = "Auth",
    request_body = EmailVerifyRequest,
    responses(
        (status = 200, description = "Email OTP verified", body = AuthResponse),
        (status = 400, description = "Invalid input", body = ProblemDetails),
        (status = 401, description = "Invalid or expired OTP", body = ProblemDetails),
        (status = 409, description = "Device limit exceeded", body = ProblemDetails),
        (status = 429, description = "Too many failed verification attempts from this IP", body = ProblemDetails),
        (status = 503, description = "Email login disabled", body = ProblemDetails)
    )
)]
pub async fn email_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    ClientPeer(peer): ClientPeer,
    Json(req): Json<EmailVerifyRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    let client_ip = extract_client_ip(&headers, state.config.trust_proxy, peer);
    let normalized_email = req.email.trim().to_ascii_lowercase();
    // Store-review demo account: seed a short-lived login OTP record only when the fixed code matches.
    // Strictly scoped to Login (never Bind), while preserving auth_svc's IP brute-force protection.
    if state.config.features.email_login_enabled {
        if let Some(demo_otp) = state
            .config
            .active_review_demo_otp(&normalized_email, Utc::now().timestamp())
        {
            if constant_time_eq_str(&sha256_hex(req.code.trim()), &sha256_hex(demo_otp)) {
                let otp_key = format!("otp:email:login:{}", sha256_hex(&normalized_email));
                let payload = json!({
                    "code_hash": sha256_hex(demo_otp),
                    "attempts": 0u32,
                    "purpose": "login",
                })
                .to_string();
                state
                    .ephemeral
                    .set_ex(&otp_key, &payload, 60)
                    .await
                    .map_err(ApiError::internal)?;
            }
        }
    }

    let resp = auth_svc::email_verify(&state, req, &client_ip).await?;
    Ok(Json(resp))
}

#[utoipa::path(
    post,
    path = "/v1/me/email/bind",
    tag = "Account",
    request_body = EmailBindRequest,
    responses(
        (status = 200, description = "Email bound or rebound to current account (replaces the previous email identity)", body = UserProfile),
        (status = 401, description = "Unauthorized or invalid/expired OTP", body = ProblemDetails),
        (status = 409, description = "Email already bound to another account", body = ProblemDetails),
        (status = 429, description = "OTP verify rate limited", body = ProblemDetails),
        (status = 503, description = "Email OTP disabled", body = ProblemDetails)
    )
)]
pub async fn bind_email(
    State(state): State<AppState>,
    auth: AuthUser,
    headers: HeaderMap,
    ClientPeer(peer): ClientPeer,
    Json(req): Json<EmailBindRequest>,
) -> Result<Json<UserProfile>, ApiError> {
    let client_ip = extract_client_ip(&headers, state.config.trust_proxy, peer);
    let profile =
        auth_svc::bind_email(&state, auth.user_id, &req.email, &req.code, &client_ip).await?;
    Ok(Json(profile))
}

#[utoipa::path(
    post,
    path = "/v1/auth/apple/login",
    tag = "Auth",
    request_body = AppleLoginRequest,
    responses(
        (status = 200, description = "Sign in with Apple session issued", body = AuthResponse),
        (status = 400, description = "Invalid request", body = ProblemDetails),
        (status = 401, description = "Apple token invalid, expired, or replayed", body = ProblemDetails),
        (status = 409, description = "Active device limit reached", body = ProblemDetails),
        (status = 429, description = "Registration rate limited", body = ProblemDetails),
        (status = 503, description = "Apple login disabled or upstream unavailable", body = ProblemDetails)
    )
)]
pub async fn apple_login(
    State(state): State<AppState>,
    headers: HeaderMap,
    ClientPeer(peer): ClientPeer,
    Json(req): Json<AppleLoginRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    let client_ip = extract_client_ip(&headers, state.config.trust_proxy, peer);
    let auth = auth_svc::apple_login(&state, req, &client_ip).await?;
    Ok(Json(auth))
}

#[utoipa::path(
    post,
    path = "/v1/me/apple/bind",
    tag = "Account",
    request_body = AppleBindRequest,
    responses(
        (status = 200, description = "Apple ID bound to current authenticated account", body = UserProfile),
        (status = 401, description = "Unauthorized or invalid Apple token", body = ProblemDetails),
        (status = 409, description = "Apple ID already bound to another account", body = ProblemDetails),
        (status = 503, description = "Apple login disabled or upstream unavailable", body = ProblemDetails)
    )
)]
pub async fn bind_apple(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<AppleBindRequest>,
) -> Result<Json<UserProfile>, ApiError> {
    let profile = auth_svc::bind_apple(&state, auth.user_id, req).await?;
    Ok(Json(profile))
}

#[utoipa::path(
    post,
    path = "/v1/auth/sms/send",
    tag = "Auth",
    request_body = SmsSendRequest,
    responses(
        (status = 200, description = "SMS OTP dispatched", body = OtpSendResponse),
        (status = 501, description = "SMS provider not yet wired", body = ProblemDetails),
        (status = 503, description = "SMS login disabled", body = ProblemDetails)
    )
)]
pub async fn sms_send(State(state): State<AppState>) -> Result<Json<OtpSendResponse>, ApiError> {
    if !state.config.features.sms_login_enabled {
        return Err(ApiError::service_unavailable(
            "sms_disabled",
            "SMS OTP login is disabled",
        ));
    }
    Err(ApiError::not_implemented(
        "SMS OTP provider integration is scheduled for Phase 2",
    ))
}

#[utoipa::path(
    post,
    path = "/v1/auth/sms/verify",
    tag = "Auth",
    request_body = SmsVerifyRequest,
    responses(
        (status = 200, description = "SMS OTP verified", body = AuthResponse),
        (status = 501, description = "SMS provider not yet wired", body = ProblemDetails),
        (status = 503, description = "SMS login disabled", body = ProblemDetails)
    )
)]
pub async fn sms_verify(State(state): State<AppState>) -> Result<Json<AuthResponse>, ApiError> {
    if !state.config.features.sms_login_enabled {
        return Err(ApiError::service_unavailable(
            "sms_disabled",
            "SMS OTP login is disabled",
        ));
    }
    Err(ApiError::not_implemented(
        "SMS OTP provider integration is scheduled for Phase 2",
    ))
}

#[utoipa::path(
    post,
    path = "/v1/auth/refresh",
    tag = "Auth",
    request_body = RefreshRequest,
    responses(
        (status = 200, description = "Rotated token pair", body = TokenPair),
        (status = 401, description = "Invalid, expired, or reused refresh token", body = ProblemDetails)
    )
)]
pub async fn refresh(
    State(state): State<AppState>,
    Json(req): Json<RefreshRequest>,
) -> Result<Json<TokenPair>, ApiError> {
    let tokens = auth_svc::rotate_refresh_token(&state, req).await?;
    Ok(Json(tokens))
}

#[utoipa::path(
    post,
    path = "/v1/auth/logout",
    tag = "Auth",
    request_body = LogoutRequest,
    responses(
        (status = 204, description = "Session revoked"),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn logout(
    State(state): State<AppState>,
    auth: Result<AuthUser, ApiError>,
    Json(req): Json<LogoutRequest>,
) -> Result<StatusCode, ApiError> {
    match auth {
        Ok(user) => {
            auth_svc::logout(&state, user.user_id, user.session_id, req).await?;
            Ok(StatusCode::NO_CONTENT)
        }
        Err(auth_err) => {
            // Bearer access_token 缺失或已过期时，允许凭有效的 refresh_token 兜底吊销会话，
            // 避免客户端因 15 分钟令牌过期导致退出登录后在服务端残留僵尸设备。
            if auth_svc::logout_with_refresh_token(&state, &req).await? {
                Ok(StatusCode::NO_CONTENT)
            } else {
                Err(auth_err)
            }
        }
    }
}

/// Optional TCP peer. Missing `ConnectInfo` (oneshot smoke tests) does not reject the request.
pub struct ClientPeer(pub Option<SocketAddr>);

impl<S> FromRequestParts<S> for ClientPeer
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|info| info.0);
        Ok(ClientPeer(peer))
    }
}

/// Client IP for OTP rate limits and download stats dedupe.
///
/// `trust_proxy` must be set only behind Caddy. The leftmost `X-Forwarded-For`
/// hop is client-controlled; Caddy's real client is the address it appends or sets,
/// so the rightmost hop that parses as an IP is the one we keep. When the proxy
/// is not trusted, forwarded headers are ignored and the TCP peer is used if the
/// server actually saw the socket.
pub(crate) fn extract_client_ip(
    headers: &HeaderMap,
    trust_proxy: bool,
    peer: Option<SocketAddr>,
) -> String {
    if !trust_proxy {
        return match peer {
            Some(addr) => addr.ip().to_string(),
            None => "unknown".to_string(),
        };
    }

    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(ip) = xff
            .split(',')
            .rev()
            .map(str::trim)
            .filter(|hop| !hop.is_empty())
            .find_map(|hop| hop.parse::<IpAddr>().ok())
        {
            return ip.to_string();
        }
    }

    if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        if let Ok(ip) = real_ip.trim().parse::<IpAddr>() {
            return ip.to_string();
        }
    }

    "unknown".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers_with(xff: Option<&str>, real_ip: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(value) = xff {
            headers.insert("x-forwarded-for", HeaderValue::from_str(value).unwrap());
        }
        if let Some(value) = real_ip {
            headers.insert("x-real-ip", HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn untrusted_proxy_ignores_spoofed_forwarded_for() {
        let headers = headers_with(Some("9.9.9.9, 1.2.3.4"), Some("8.8.8.8"));
        assert_eq!(extract_client_ip(&headers, false, None), "unknown");

        let peer: SocketAddr = "203.0.113.5:40000".parse().unwrap();
        assert_eq!(
            extract_client_ip(&headers, false, Some(peer)),
            "203.0.113.5"
        );
    }

    #[test]
    fn trusted_proxy_uses_rightmost_valid_forwarded_for() {
        let headers = headers_with(Some("1.2.3.4, 5.6.7.8"), Some("9.9.9.9"));
        let peer: SocketAddr = "198.51.100.10:5555".parse().unwrap();
        assert_eq!(extract_client_ip(&headers, true, Some(peer)), "5.6.7.8");
    }

    #[test]
    fn trusted_proxy_skips_garbage_hops_then_falls_back() {
        let skipped = headers_with(Some("not-an-ip, 1.2.3.4, still-bad"), None);
        assert_eq!(extract_client_ip(&skipped, true, None), "1.2.3.4");

        let trailing = headers_with(Some("9.9.9.9, garbage"), None);
        assert_eq!(extract_client_ip(&trailing, true, None), "9.9.9.9");

        let real_ip = headers_with(Some("nope, also-nope"), Some("203.0.113.10"));
        assert_eq!(extract_client_ip(&real_ip, true, None), "203.0.113.10");

        let neither = headers_with(Some("nope"), Some("not-an-ip"));
        assert_eq!(extract_client_ip(&neither, true, None), "unknown");
    }

    #[test]
    fn constant_time_eq_str_compares_exact_bytes() {
        assert!(constant_time_eq_str("849201", "849201"));
        assert!(!constant_time_eq_str("849201", "849202"));
        assert!(!constant_time_eq_str("849201", "84920"));
    }
}
