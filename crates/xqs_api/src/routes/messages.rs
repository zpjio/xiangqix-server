//! User inbox / site messages HTTP routes (`/v1/messages/*`).

use std::str::FromStr;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use uuid::Uuid;
use xq_sync_proto::{
    InboxListResponse, MarkMessagesReadRequest, MessageSource, ProblemDetails, UnreadCountResponse,
};

use crate::error::ApiError;
use crate::extractors::AuthUser;
use crate::services::messages as msg_svc;
use crate::state::AppState;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboxQuery {
    pub platform: Option<String>,
    pub limit: Option<i64>,
}

#[utoipa::path(
    get,
    path = "/v1/messages",
    tag = "Messages",
    responses(
        (status = 200, description = "Inbox messages list with unread count", body = InboxListResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn list_messages(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(query): Query<InboxQuery>,
) -> Result<Json<InboxListResponse>, ApiError> {
    let res = msg_svc::list_user_inbox(
        &state.db,
        auth.user_id,
        query.platform.as_deref(),
        query.limit.unwrap_or(40),
    )
    .await?;
    Ok(Json(res))
}

#[utoipa::path(
    get,
    path = "/v1/messages/unread-count",
    tag = "Messages",
    responses(
        (status = 200, description = "Unread inbox count", body = UnreadCountResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn unread_count(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(query): Query<InboxQuery>,
) -> Result<Json<UnreadCountResponse>, ApiError> {
    let unread_count =
        msg_svc::get_unread_count(&state.db, auth.user_id, query.platform.as_deref()).await?;
    Ok(Json(UnreadCountResponse { unread_count }))
}

#[utoipa::path(
    post,
    path = "/v1/messages/read",
    tag = "Messages",
    request_body = MarkMessagesReadRequest,
    responses(
        (status = 200, description = "Updated unread count", body = UnreadCountResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn mark_read(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(query): Query<InboxQuery>,
    Json(req): Json<MarkMessagesReadRequest>,
) -> Result<Json<UnreadCountResponse>, ApiError> {
    let unread_count =
        msg_svc::mark_messages_read(&state.db, auth.user_id, query.platform.as_deref(), req)
            .await?;
    Ok(Json(UnreadCountResponse { unread_count }))
}

#[utoipa::path(
    delete,
    path = "/v1/messages/{source}/{id}",
    tag = "Messages",
    params(
        ("source" = String, Path, description = "direct or campaign"),
        ("id" = Uuid, Path, description = "Message UUID")
    ),
    responses(
        (status = 204, description = "Message deleted from user inbox"),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn delete_message(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((source_str, id)): Path<(String, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let source = MessageSource::from_str(&source_str)
        .map_err(|_| ApiError::bad_request("invalid_source", "无效的消息来源"))?;
    msg_svc::delete_user_message(&state.db, auth.user_id, source, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    path = "/v1/messages/subscribe",
    tag = "Messages",
    request_body = msg_svc::ReportWeappSubscriptionsRequest,
    responses(
        (status = 200, description = "WeChat Mini Program subscriptions recorded", body = msg_svc::ReportWeappSubscriptionsResponse),
        (status = 400, description = "Invalid subscription payload", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn report_weapp_subscribe(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<msg_svc::ReportWeappSubscriptionsRequest>,
) -> Result<Json<msg_svc::ReportWeappSubscriptionsResponse>, ApiError> {
    let recorded = msg_svc::record_weapp_subscriptions(&state.db, auth.user_id, req).await?;
    Ok(Json(msg_svc::ReportWeappSubscriptionsResponse {
        ok: true,
        recorded,
    }))
}

#[utoipa::path(
    post,
    path = "/v1/messages/handoff",
    tag = "Messages",
    request_body = msg_svc::DesktopHandoffRequest,
    responses(
        (status = 200, description = "Desktop handoff message queued", body = msg_svc::DesktopHandoffResponse),
        (status = 400, description = "Invalid PGN payload", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn create_desktop_handoff(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<msg_svc::DesktopHandoffRequest>,
) -> Result<Json<msg_svc::DesktopHandoffResponse>, ApiError> {
    let message_id = msg_svc::create_desktop_handoff_message(&state.db, auth.user_id, req).await?;
    Ok(Json(msg_svc::DesktopHandoffResponse {
        ok: true,
        message_id,
    }))
}

#[utoipa::path(
    post,
    path = "/v1/share/snapshots",
    tag = "Messages",
    request_body = msg_svc::CreateShareSnapshotRequest,
    responses(
        (status = 200, description = "Share snapshot created (optionally with WeChat Mini Program sun code)", body = msg_svc::CreateShareSnapshotResponse),
        (status = 400, description = "Invalid share token", body = ProblemDetails)
    )
)]
pub async fn create_share_snapshot(
    State(state): State<AppState>,
    Json(req): Json<msg_svc::CreateShareSnapshotRequest>,
) -> Result<Json<msg_svc::CreateShareSnapshotResponse>, ApiError> {
    let res = msg_svc::create_share_snapshot(
        &state.db,
        state.wechat.as_ref(),
        state.ephemeral.as_ref(),
        req,
    )
    .await?;
    Ok(Json(res))
}

#[utoipa::path(
    get,
    path = "/v1/share/snapshots/{code}",
    tag = "Messages",
    params(
        ("code" = String, Path, description = "10-character share snapshot short code")
    ),
    responses(
        (status = 200, description = "Share snapshot token", body = msg_svc::ShareSnapshotResponse),
        (status = 404, description = "Snapshot not found or expired", body = ProblemDetails)
    )
)]
pub async fn get_share_snapshot(
    State(state): State<AppState>,
    Path(code): Path<String>,
) -> Result<Json<msg_svc::ShareSnapshotResponse>, ApiError> {
    let res = msg_svc::get_share_snapshot(&state.db, &code).await?;
    Ok(Json(res))
}
