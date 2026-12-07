use axum::{
    Json,
    extract::{FromRequestParts, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{COOKIE, SET_COOKIE},
        request::Parts,
    },
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use crate::{
    crypto, db,
    error::AppError,
    state::AppState,
    totp,
};

pub const SESSION_COOKIE_NAME: &str = "wgscope_session";
const SESSION_TTL_SECS: u64 = 86_400;

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub username: String,
    pub token_hash: String,
}

pub fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(COOKIE) {
        let Ok(cookie_str) = value.to_str() else {
            continue;
        };
        for pair in cookie_str.split(';') {
            let trimmed = pair.trim();
            if let Some((name, val)) = trimmed.split_once('=') {
                if name.trim() == SESSION_COOKIE_NAME {
                    let token = val.trim();
                    if !token.is_empty() {
                        return Some(token.to_string());
                    }
                }
            }
        }
    }
    None
}

pub fn build_session_cookie(token: &str, secure: bool) -> HeaderValue {
    let mut cookie = format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL_SECS}"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    HeaderValue::from_str(&cookie).expect("valid set-cookie header")
}

pub fn build_clear_session_cookie(secure: bool) -> HeaderValue {
    let mut cookie =
        format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
    if secure {
        cookie.push_str("; Secure");
    }
    HeaderValue::from_str(&cookie).expect("valid clear-cookie header")
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let Some(raw_token) = extract_session_cookie(&parts.headers) else {
            return Err(AppError::unauthorized("Authentication required"));
        };
        let token_hash = crypto::hash_session_token(&raw_token);
        let Some(session) = db::get_valid_session(&state.db, &token_hash).await? else {
            return Err(AppError::unauthorized("Session expired or invalid"));
        };
        Ok(AuthUser {
            username: session.username,
            token_hash,
        })
    }
}

#[derive(Serialize)]
pub struct AuthStatusResponse {
    pub initialized: bool,
    pub authenticated: bool,
    pub username: Option<String>,
    pub totp_enabled: bool,
}

pub async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AuthStatusResponse>, AppError> {
    let admin = db::get_admin_user(&state.db).await?;
    let initialized = admin.is_some();

    let mut authenticated = false;
    let mut username = None;
    let mut totp_enabled = false;

    if let Some(admin_row) = admin {
        if let Some(raw_token) = extract_session_cookie(&headers) {
            let token_hash = crypto::hash_session_token(&raw_token);
            if let Some(session) = db::get_valid_session(&state.db, &token_hash).await? {
                if session.username == admin_row.username {
                    authenticated = true;
                    username = Some(session.username);
                    totp_enabled = admin_row.totp_enabled;
                }
            }
        }
    }

    Ok(Json(AuthStatusResponse {
        initialized,
        authenticated,
        username,
        totp_enabled,
    }))
}

#[derive(Deserialize)]
pub struct SetupRequest {
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct AuthUserResponse {
    pub username: String,
}

pub async fn setup(
    State(state): State<AppState>,
    Json(req): Json<SetupRequest>,
) -> Result<Response, AppError> {
    if db::get_admin_user(&state.db).await?.is_some() {
        return Err(AppError::already_initialized());
    }

    let username = req.username.trim().to_string();
    if username.is_empty() || username.chars().count() > 64 {
        return Err(AppError::validation(
            "Username must be between 1 and 64 characters",
        ));
    }
    if req.password.chars().count() < 8 {
        return Err(AppError::validation(
            "Password must be at least 8 characters",
        ));
    }

    let password_hash = crypto::hash_password(&req.password)?;
    let now = db::now_utc_iso();

    let res = sqlx::query(
        "INSERT INTO admin_users (id, username, password_hash, created_at, updated_at) VALUES (1, ?, ?, ?, ?)",
    )
    .bind(&username)
    .bind(&password_hash)
    .bind(&now)
    .bind(&now)
    .execute(&state.db)
    .await;

    if let Err(err) = res {
        if let sqlx::Error::Database(db_err) = &err {
            if db_err.is_unique_violation() || db_err.message().contains("UNIQUE") {
                return Err(AppError::already_initialized());
            }
        }
        return Err(err.into());
    }

    let (raw_token, token_hash) = crypto::generate_session_token();
    db::create_session(&state.db, &token_hash, &username).await?;
    db::insert_audit_log(
        &state.db,
        &username,
        "auth.setup",
        &username,
        serde_json::json!({}),
    )
    .await?;

    let mut resp = (StatusCode::CREATED, Json(AuthUserResponse { username })).into_response();
    resp.headers_mut().insert(
        SET_COOKIE,
        build_session_cookie(&raw_token, state.secure_cookie),
    );
    Ok(resp)
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    pub totp_code: Option<String>,
}

pub async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Response, AppError> {
    let username = req.username.trim();
    let Some(admin) = db::get_admin_user(&state.db).await? else {
        return Err(AppError::invalid_credentials());
    };

    if admin.username != username || !crypto::verify_password(&req.password, &admin.password_hash) {
        return Err(AppError::invalid_credentials());
    }

    let mut used_recovery_code = false;
    if admin.totp_enabled {
        let code = req
            .totp_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(AppError::totp_required)?;

        let now_unix = db::now_utc().timestamp().max(0) as u64;
        let totp_ok = admin
            .totp_secret
            .as_deref()
            .is_some_and(|secret| totp::verify_totp(secret, code, now_unix));

        if !totp_ok {
            if let Some(updated_hashes) =
                totp::consume_recovery_code(&admin.totp_recovery_hashes, code)
            {
                let now = db::now_utc_iso();
                sqlx::query(
                    "UPDATE admin_users SET totp_recovery_hashes = ?, updated_at = ? WHERE id = 1",
                )
                .bind(&updated_hashes)
                .bind(&now)
                .execute(&state.db)
                .await?;
                used_recovery_code = true;
            } else {
                return Err(AppError::invalid_totp());
            }
        }
    }

    let (raw_token, token_hash) = crypto::generate_session_token();
    db::create_session(&state.db, &token_hash, &admin.username).await?;
    db::insert_audit_log(
        &state.db,
        &admin.username,
        "auth.login",
        &admin.username,
        serde_json::json!({
            "totp_enabled": admin.totp_enabled,
            "used_recovery_code": used_recovery_code,
        }),
    )
    .await?;

    let mut resp = (
        StatusCode::OK,
        Json(AuthUserResponse {
            username: admin.username,
        }),
    )
        .into_response();
    resp.headers_mut().insert(
        SET_COOKIE,
        build_session_cookie(&raw_token, state.secure_cookie),
    );
    Ok(resp)
}

pub async fn logout(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Response, AppError> {
    db::delete_session(&state.db, &auth.token_hash).await?;
    db::insert_audit_log(
        &state.db,
        &auth.username,
        "auth.logout",
        &auth.username,
        serde_json::json!({}),
    )
    .await?;

    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().insert(
        SET_COOKIE,
        build_clear_session_cookie(state.secure_cookie),
    );
    Ok(resp)
}

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

pub async fn change_password(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<StatusCode, AppError> {
    if req.new_password.chars().count() < 8 {
        return Err(AppError::validation(
            "New password must be at least 8 characters",
        ));
    }

    let Some(admin) = db::get_admin_user(&state.db).await? else {
        return Err(AppError::unauthorized("Admin user not found"));
    };

    if !crypto::verify_password(&req.current_password, &admin.password_hash) {
        return Err(AppError::invalid_credentials());
    }

    let new_hash = crypto::hash_password(&req.new_password)?;
    let now = db::now_utc_iso();
    sqlx::query("UPDATE admin_users SET password_hash = ?, updated_at = ? WHERE id = 1")
        .bind(&new_hash)
        .bind(&now)
        .execute(&state.db)
        .await?;

    db::delete_other_sessions(&state.db, &auth.token_hash).await?;
    db::insert_audit_log(
        &state.db,
        &auth.username,
        "auth.password_change",
        &auth.username,
        serde_json::json!({}),
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub struct TotpSetupResponse {
    pub secret: String,
    pub otpauth_uri: String,
}

pub async fn setup_totp(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<TotpSetupResponse>, AppError> {
    let Some(admin) = db::get_admin_user(&state.db).await? else {
        return Err(AppError::unauthorized("Admin user not found"));
    };
    if admin.totp_enabled {
        return Err(AppError::conflict(
            "Two-factor authentication is already enabled",
        ));
    }

    let secret = totp::generate_secret();
    let otpauth_uri = totp::build_otpauth_uri("WGScope", &auth.username, &secret);
    let now = db::now_utc_iso();
    sqlx::query("UPDATE admin_users SET totp_pending_secret = ?, updated_at = ? WHERE id = 1")
        .bind(&secret)
        .bind(&now)
        .execute(&state.db)
        .await?;

    Ok(Json(TotpSetupResponse {
        secret,
        otpauth_uri,
    }))
}

#[derive(Deserialize)]
pub struct EnableTotpRequest {
    pub code: String,
}

#[derive(Serialize)]
pub struct EnableTotpResponse {
    pub recovery_codes: Vec<String>,
}

pub async fn enable_totp(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<EnableTotpRequest>,
) -> Result<Json<EnableTotpResponse>, AppError> {
    let Some(admin) = db::get_admin_user(&state.db).await? else {
        return Err(AppError::unauthorized("Admin user not found"));
    };
    if admin.totp_enabled {
        return Err(AppError::conflict(
            "Two-factor authentication is already enabled",
        ));
    }
    let Some(pending_secret) = admin.totp_pending_secret.as_deref() else {
        return Err(AppError::validation(
            "Start TOTP setup before verifying an activation code",
        ));
    };

    let now_unix = db::now_utc().timestamp().max(0) as u64;
    if !totp::verify_totp(pending_secret, &req.code, now_unix) {
        return Err(AppError::invalid_totp());
    }

    let recovery_codes = totp::generate_recovery_codes(8);
    let recovery_hashes: Vec<String> = recovery_codes
        .iter()
        .map(|c| totp::hash_recovery_code(c))
        .collect();
    let recovery_json = serde_json::to_string(&recovery_hashes)
        .map_err(|e| AppError::internal(format!("Failed to serialize recovery hashes: {e}")))?;

    let now = db::now_utc_iso();
    sqlx::query(
        "UPDATE admin_users
         SET totp_secret = ?, totp_enabled = 1, totp_recovery_hashes = ?, totp_pending_secret = NULL, updated_at = ?
         WHERE id = 1",
    )
    .bind(pending_secret)
    .bind(&recovery_json)
    .bind(&now)
    .execute(&state.db)
    .await?;

    db::delete_other_sessions(&state.db, &auth.token_hash).await?;
    db::insert_audit_log(
        &state.db,
        &auth.username,
        "auth.totp_enable",
        &auth.username,
        serde_json::json!({ "recovery_codes_count": recovery_codes.len() }),
    )
    .await?;

    Ok(Json(EnableTotpResponse { recovery_codes }))
}

#[derive(Deserialize)]
pub struct DisableTotpRequest {
    pub password: String,
    pub code: String,
}

pub async fn disable_totp(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<DisableTotpRequest>,
) -> Result<StatusCode, AppError> {
    let Some(admin) = db::get_admin_user(&state.db).await? else {
        return Err(AppError::unauthorized("Admin user not found"));
    };
    if !admin.totp_enabled {
        return Err(AppError::validation(
            "Two-factor authentication is not enabled",
        ));
    }
    if !crypto::verify_password(&req.password, &admin.password_hash) {
        return Err(AppError::invalid_credentials());
    }

    let now_unix = db::now_utc().timestamp().max(0) as u64;
    let totp_ok = admin
        .totp_secret
        .as_deref()
        .is_some_and(|secret| totp::verify_totp(secret, &req.code, now_unix));
    let recovery_ok = totp::consume_recovery_code(&admin.totp_recovery_hashes, &req.code).is_some();
    if !totp_ok && !recovery_ok {
        return Err(AppError::invalid_totp());
    }

    let now = db::now_utc_iso();
    sqlx::query(
        "UPDATE admin_users
         SET totp_secret = NULL, totp_enabled = 0, totp_recovery_hashes = '[]', totp_pending_secret = NULL, updated_at = ?
         WHERE id = 1",
    )
    .bind(&now)
    .execute(&state.db)
    .await?;

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "auth.totp_disable",
        &auth.username,
        serde_json::json!({}),
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}
