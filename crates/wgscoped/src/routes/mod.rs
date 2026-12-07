pub mod acls;
pub mod aliases;
pub mod audit;
pub mod flows;
pub mod groups;
pub mod health;
pub mod interface;
pub mod overview;
pub mod peers;
pub mod shares;

use axum::{
    Router,
    body::Body,
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
};
use rust_embed::RustEmbed;

use crate::{auth, error::AppError, state::AppState};

#[derive(RustEmbed)]
#[folder = "../../web/dist"]
struct SpaAssets;

pub fn api_router() -> Router<AppState> {
    Router::new()
        .route("/health", get(health::health))
        .route("/auth/status", get(auth::status))
        .route("/auth/setup", post(auth::setup))
        .route("/auth/login", post(auth::login))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/password", post(auth::change_password))
        .route("/auth/totp/setup", post(auth::setup_totp))
        .route("/auth/totp/enable", post(auth::enable_totp))
        .route("/auth/totp/disable", post(auth::disable_totp))
        .route("/overview", get(overview::get_overview))
        .route(
            "/interface",
            get(interface::get_interface).put(interface::update_interface),
        )
        .route("/interface/rebuild", post(interface::rebuild_interface))
        .route(
            "/interface/config-preview",
            get(interface::config_preview),
        )
        .route("/peers", get(peers::list_peers).post(peers::create_peer))
        .route(
            "/peers/{id}",
            patch(peers::update_peer).delete(peers::delete_peer),
        )
        .route("/peers/{id}/rotate-keys", post(peers::rotate_keys))
        .route("/peers/{id}/share-link", post(shares::create_share_link))
        .route(
            "/share/{token}",
            get(shares::inspect_share_link),
        )
        .route(
            "/share/{token}/claim",
            post(shares::claim_share_link),
        )
        .route("/audit-logs", get(audit::list_audit_logs))
        .route("/flows/status", get(flows::get_flow_status))
        .route("/flows/summary", get(flows::get_flow_summary))
        .route("/flows/topology", get(flows::get_flow_topology))
        .route("/flows", get(flows::list_flows))
        .route(
            "/aliases",
            get(aliases::list_aliases).put(aliases::upsert_alias),
        )
        .route("/aliases/{ip}", delete(aliases::delete_alias))
        .route("/acls", get(acls::list_acls).post(acls::create_acl))
        .route("/acls/drops", get(acls::list_drops).delete(acls::clear_drops))
        .route(
            "/acls/{id}",
            patch(acls::update_acl).delete(acls::delete_acl),
        )
        .route("/groups", get(groups::list_groups).post(groups::create_group))
        .route(
            "/groups/{id}",
            patch(groups::update_group).delete(groups::delete_group),
        )
        .fallback(api_not_found)
}

async fn api_not_found(_auth: auth::AuthUser) -> AppError {
    AppError::not_found("API endpoint not found")
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .nest("/api/v1", api_router())
        .route("/api", axum::routing::any(api_root_not_found))
        .route("/api/{*rest}", axum::routing::any(api_root_not_found))
        .fallback(serve_spa)
        .with_state(state)
}

async fn api_root_not_found(_auth: auth::AuthUser) -> AppError {
    AppError::not_found("API endpoint not found")
}

async fn serve_spa(uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');
    let asset_path = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    if let Some(content) = SpaAssets::get(asset_path) {
        let mime = mime_guess::from_path(asset_path).first_or_octet_stream();
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, mime.as_ref())
            .body(Body::from(content.data.into_owned()))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    // SPA fallback to index.html for client-side routes (only when not requesting a file extension or as fallback)
    if let Some(index) = SpaAssets::get("index.html") {
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .body(Body::from(index.data.into_owned()))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    (
        StatusCode::NOT_FOUND,
        "Frontend assets not built (web/dist/index.html missing)",
    )
        .into_response()
}
