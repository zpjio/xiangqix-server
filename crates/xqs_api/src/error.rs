//! RFC 9457 `application/problem+json` error responses.

use axum::http::header::CONTENT_TYPE;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use xq_sync_proto::ProblemDetails;
use xqs_domain::QuotaError;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub body: Box<ProblemDetails>,
    pub extra: Option<serde_json::Map<String, serde_json::Value>>,
}

impl ApiError {
    pub fn new(
        status: StatusCode,
        error_type: impl Into<String>,
        title: impl Into<String>,
        code: impl Into<String>,
        detail: Option<String>,
    ) -> Self {
        Self {
            status,
            body: Box::new(ProblemDetails {
                r#type: error_type.into(),
                title: title.into(),
                status: status.as_u16(),
                code: code.into(),
                detail,
                request_id: None,
            }),
            extra: None,
        }
    }

    pub fn with_extra(mut self, extra: serde_json::Map<String, serde_json::Value>) -> Self {
        self.extra = Some(extra);
        self
    }

    pub fn bad_request(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "https://xiangqix.com/errors/bad-request",
            "Bad Request",
            code,
            Some(detail.into()),
        )
    }

    pub fn unauthorized(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "https://xiangqix.com/errors/unauthorized",
            "Unauthorized",
            code,
            Some(detail.into()),
        )
    }

    pub fn forbidden(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "https://xiangqix.com/errors/forbidden",
            "Forbidden",
            code,
            Some(detail.into()),
        )
    }

    pub fn not_found(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "https://xiangqix.com/errors/not-found",
            "Not Found",
            code,
            Some(detail.into()),
        )
    }

    pub fn conflict(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "https://xiangqix.com/errors/conflict",
            "Conflict",
            code,
            Some(detail.into()),
        )
    }

    pub fn too_many_requests(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "https://xiangqix.com/errors/too-many-requests",
            "Too Many Requests",
            code,
            Some(detail.into()),
        )
    }

    pub fn internal(detail: impl Into<String>) -> Self {
        tracing::error!(detail = %detail.into(), "internal server error");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "https://xiangqix.com/errors/internal",
            "Internal Server Error",
            "internal_error",
            Some("an unexpected internal error occurred".to_string()),
        )
    }

    pub fn not_implemented(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::NOT_IMPLEMENTED,
            "https://xiangqix.com/errors/not-implemented",
            "Not Implemented",
            "not_implemented",
            Some(detail.into()),
        )
    }

    pub fn service_unavailable(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "https://xiangqix.com/errors/service-unavailable",
            "Service Unavailable",
            code,
            Some(detail.into()),
        )
    }
}

impl From<QuotaError> for ApiError {
    fn from(err: QuotaError) -> Self {
        match err {
            QuotaError::GameLimitExceeded { .. } => Self::forbidden(err.code(), err.to_string()),
            QuotaError::DeviceLimitExceeded { .. } => Self::conflict(err.code(), err.to_string()),
        }
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(err: sqlx::Error) -> Self {
        Self::internal(format!("database error: {err}"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut val = serde_json::to_value(&*self.body).unwrap_or_else(|_| serde_json::json!({}));
        if let (Some(extra), Some(obj)) = (self.extra, val.as_object_mut()) {
            for (k, v) in extra {
                obj.insert(k, v);
            }
        }
        (
            self.status,
            [(CONTENT_TYPE, "application/problem+json")],
            Json(val),
        )
            .into_response()
    }
}
