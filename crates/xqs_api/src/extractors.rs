//! Axum request extractors for authenticated users.

use axum::extract::FromRequestParts;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use chrono::{DateTime, Utc};
use sqlx::Row;
use uuid::Uuid;

use crate::error::ApiError;
use crate::state::AppState;

/// Authenticated user & active session extracted from `Authorization: Bearer <access_jwt>`.
#[derive(Clone, Copy, Debug)]
pub struct AuthUser {
    pub user_id: Uuid,
    pub session_id: Uuid,
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let auth_header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                ApiError::unauthorized("missing_token", "missing Authorization Bearer token")
            })?;

        let token = auth_header
            .strip_prefix("Bearer ")
            .or_else(|| auth_header.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ApiError::unauthorized("missing_token", "invalid Authorization header scheme")
            })?;

        let now = Utc::now();
        let claims = state
            .jwt
            .verify_access_token(token, now.timestamp())
            .map_err(|msg| ApiError::unauthorized("invalid_token", msg))?;

        let row = sqlx::query(
            r#"
            SELECT s.revoked_at, s.expires_at, s.last_seen_at, u.status
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.id = $1 AND s.user_id = $2
            "#,
        )
        .bind(claims.sid)
        .bind(claims.sub)
        .fetch_optional(&state.db)
        .await?;

        let Some(row) = row else {
            return Err(ApiError::unauthorized(
                "session_revoked",
                "session does not exist",
            ));
        };

        let revoked_at: Option<DateTime<Utc>> = row.get("revoked_at");
        let expires_at: DateTime<Utc> = row.get("expires_at");
        let last_seen_at: DateTime<Utc> = row.get("last_seen_at");
        let status: String = row.get("status");

        if revoked_at.is_some() || expires_at <= now {
            return Err(ApiError::unauthorized(
                "session_revoked",
                "session has been revoked or expired",
            ));
        }
        if status != "active" {
            return Err(ApiError::forbidden(
                "account_disabled",
                format!("account is in '{status}' state"),
            ));
        }

        // Throttled async presence touch (at most once per 5 minutes per session)
        // so admin online / 24h active metrics stay accurate without DB write amplification.
        if now.signed_duration_since(last_seen_at) >= chrono::Duration::minutes(5) {
            let db = state.db.clone();
            let sid = claims.sid;
            tokio::spawn(async move {
                let _ = sqlx::query(
                    r#"
                    UPDATE sessions
                    SET last_seen_at = $2
                    WHERE id = $1
                      AND revoked_at IS NULL
                      AND last_seen_at < $2 - interval '5 minutes'
                    "#,
                )
                .bind(sid)
                .bind(now)
                .execute(&db)
                .await;
            });
        }

        Ok(Self {
            user_id: claims.sub,
            session_id: claims.sid,
        })
    }
}

/// Optional authenticated user (returns `Ok(None)` when `Authorization` header is absent,
/// but still rejects invalid/revoked Bearer tokens with `401`/`403`).
#[derive(Clone, Copy, Debug)]
pub struct OptionalAuthUser(pub Option<AuthUser>);

impl FromRequestParts<AppState> for OptionalAuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if !parts.headers.contains_key(AUTHORIZATION) {
            return Ok(Self(None));
        }
        let user = AuthUser::from_request_parts(parts, state).await?;
        Ok(Self(Some(user)))
    }
}
