use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    Unauthorized,
    InvalidCredentials,
    TotpRequired,
    InvalidTotpCode,
    AlreadyInitialized,
    ValidationError,
    NotFound,
    Conflict,
    InterfaceNotConfigured,
    IpPoolExhausted,
    InternalError,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unauthorized => "UNAUTHORIZED",
            Self::InvalidCredentials => "INVALID_CREDENTIALS",
            Self::TotpRequired => "TOTP_REQUIRED",
            Self::InvalidTotpCode => "INVALID_TOTP_CODE",
            Self::AlreadyInitialized => "ALREADY_INITIALIZED",
            Self::ValidationError => "VALIDATION_ERROR",
            Self::NotFound => "NOT_FOUND",
            Self::Conflict => "CONFLICT",
            Self::InterfaceNotConfigured => "INTERFACE_NOT_CONFIGURED",
            Self::IpPoolExhausted => "IP_POOL_EXHAUSTED",
            Self::InternalError => "INTERNAL_ERROR",
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct AppError {
    pub status: StatusCode,
    pub code: ErrorCode,
    pub message: String,
}

impl AppError {
    pub fn new(status: StatusCode, code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized, message)
    }

    pub fn invalid_credentials() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            ErrorCode::InvalidCredentials,
            "Invalid username or password",
        )
    }

    pub fn totp_required() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            ErrorCode::TotpRequired,
            "Two-factor authentication code required",
        )
    }

    pub fn invalid_totp() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            ErrorCode::InvalidTotpCode,
            "Invalid two-factor authentication or recovery code",
        )
    }

    pub fn already_initialized() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            ErrorCode::AlreadyInitialized,
            "Admin account is already initialized",
        )
    }

    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, ErrorCode::ValidationError, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, ErrorCode::NotFound, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, ErrorCode::Conflict, message)
    }

    pub fn interface_not_configured(status: StatusCode) -> Self {
        Self::new(
            status,
            ErrorCode::InterfaceNotConfigured,
            "WireGuard interface wg0 is not configured",
        )
    }

    pub fn ip_pool_exhausted() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            ErrorCode::IpPoolExhausted,
            "No available host IP addresses remaining in interface CIDR",
        )
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::InternalError,
            message,
        )
    }
}

impl From<sqlx::Error> for AppError {
    fn from(err: sqlx::Error) -> Self {
        tracing::error!(error = %err, "Database error");
        Self::internal("Database operation failed")
    }
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let body = Json(ErrorEnvelope {
            error: ErrorBody {
                code: self.code.as_str(),
                message: &self.message,
            },
        });
        (self.status, body).into_response()
    }
}
