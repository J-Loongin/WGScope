use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};

use crate::{
    auth::AuthUser,
    db,
    error::{AppError, ErrorCode},
    share_links::{ClaimResult, ClaimedShare, ShareMetadata},
    state::AppState,
};

#[derive(Deserialize)]
pub struct CreateShareLinkRequest {
    pub client_config: String,
    pub ttl_secs: Option<u64>,
    pub passcode: Option<String>,
}

#[derive(Serialize)]
pub struct CreateShareLinkResponse {
    pub token: String,
    pub expires_at: String,
    pub requires_passcode: bool,
}

#[derive(Deserialize, Default)]
pub struct ClaimShareLinkRequest {
    pub passcode: Option<String>,
}

pub async fn create_share_link(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    Json(req): Json<CreateShareLinkRequest>,
) -> Result<(StatusCode, Json<CreateShareLinkResponse>), AppError> {
    let peer = db::get_peer_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("Peer not found"))?;

    let ttl_secs = req.ttl_secs.unwrap_or(900);
    let (token, expires_at, requires_passcode) = state
        .share_links
        .create(
            peer.id.clone(),
            peer.alias.clone(),
            peer.tunnel_ip.clone(),
            req.client_config,
            ttl_secs,
            req.passcode.as_deref(),
        )
        .await?;

    let expires_iso = db::format_utc(expires_at);
    db::insert_audit_log(
        &state.db,
        &auth.username,
        "peer.share_link_create",
        &format!("{} ({})", peer.alias, peer.tunnel_ip),
        serde_json::json!({
            "ttl_secs": ttl_secs,
            "requires_passcode": requires_passcode,
            "expires_at": expires_iso,
        }),
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(CreateShareLinkResponse {
            token,
            expires_at: expires_iso,
            requires_passcode,
        }),
    ))
}

pub async fn inspect_share_link(
    State(state): State<AppState>,
    Path(token): Path<String>,
) -> Result<Json<ShareMetadata>, AppError> {
    let meta = state
        .share_links
        .inspect(&token)
        .await
        .ok_or_else(|| AppError::not_found("Share link not found or expired"))?;
    Ok(Json(meta))
}

pub async fn claim_share_link(
    State(state): State<AppState>,
    Path(token): Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<ClaimedShare>, AppError> {
    let req: ClaimShareLinkRequest = if body.is_empty() {
        ClaimShareLinkRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| AppError::validation("Invalid JSON body for share claim"))?
    };

    match state
        .share_links
        .claim(&token, req.passcode.as_deref())
        .await
    {
        ClaimResult::Claimed(claimed) => {
            if let Err(err) = db::insert_audit_log(
                &state.db,
                "public_share",
                "peer.share_link_claim",
                &format!("{} ({})", claimed.peer_alias, claimed.tunnel_ip),
                serde_json::json!({ "peer_id": claimed.peer_id }),
            )
            .await
            {
                tracing::warn!(error = %err, "Failed to log peer.share_link_claim audit event");
            }
            Ok(Json(claimed))
        }
        ClaimResult::InvalidPasscode { burned } => {
            if burned {
                Err(AppError::not_found(
                    "Share link burned after too many failed passcode attempts",
                ))
            } else {
                Err(AppError::new(
                    StatusCode::UNAUTHORIZED,
                    ErrorCode::InvalidCredentials,
                    "Invalid share link passcode",
                ))
            }
        }
        ClaimResult::NotFound => Err(AppError::not_found(
            "Share link not found, expired, or already claimed",
        )),
    }
}
