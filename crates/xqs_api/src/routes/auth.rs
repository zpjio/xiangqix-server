//! Authentication routes: WeChat Mini Program, QR Mini Program login, Email OTP, token refresh, and logout.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use utoipa::IntoParams;
use uuid::Uuid;
use xq_sync_proto::{
    AuthResponse, EmailSendRequest, EmailVerifyRequest, LogoutRequest, OtpSendResponse,
    ProblemDetails, QrTicketConfirmRequest, QrTicketCreateRequest, QrTicketCreateResponse,
    QrTicketPollResponse, QrTicketPreviewResponse, RefreshRequest, SmsSendRequest,
    SmsVerifyRequest, TokenPair, WeappLoginRequest,
};

use crate::error::ApiError;
use crate::extractors::{AuthUser, OptionalAuthUser};
use crate::services::auth as auth_svc;
use crate::state::AppState;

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
        (status = 429, description = "Cooldown or daily rate limit exceeded", body = ProblemDetails),
        (status = 503, description = "Email login disabled or SMTP error", body = ProblemDetails)
    )
)]
pub async fn email_send(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EmailSendRequest>,
) -> Result<Json<OtpSendResponse>, ApiError> {
    let client_ip = extract_client_ip(&headers);
    let resp = auth_svc::email_send(&state, &req.email, &client_ip).await?;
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
        (status = 409, description = "Device limit exceeded", body = ProblemDetails)
    )
)]
pub async fn email_verify(
    State(state): State<AppState>,
    Json(req): Json<EmailVerifyRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    let resp = auth_svc::email_verify(&state, req).await?;
    Ok(Json(resp))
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
    auth: AuthUser,
    Json(req): Json<LogoutRequest>,
) -> Result<StatusCode, ApiError> {
    auth_svc::logout(&state, auth.user_id, auth.session_id, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn extract_client_ip(headers: &HeaderMap) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff
            .split(',')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return first.to_string();
        }
    }
    if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let trimmed = xri.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "unknown".to_string()
}
