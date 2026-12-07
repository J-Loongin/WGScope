use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

use crate::{auth::AuthUser, db, error::AppError, state::AppState};

#[derive(Serialize)]
pub struct ListAliasesResponse {
    pub items: Vec<db::IpAliasRow>,
}

pub async fn list_aliases(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> Result<Json<ListAliasesResponse>, AppError> {
    let items = db::list_ip_aliases(&state.db).await?;
    Ok(Json(ListAliasesResponse { items }))
}

#[derive(Deserialize)]
pub struct UpsertAliasRequest {
    pub ip: String,
    pub alias: String,
    #[serde(default)]
    pub remark: String,
}

pub async fn upsert_alias(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<UpsertAliasRequest>,
) -> Result<Json<db::IpAliasRow>, AppError> {
    let ip_parsed: Ipv4Addr = req
        .ip
        .trim()
        .parse()
        .map_err(|_| AppError::validation("ip must be a valid IPv4 address"))?;
    let ip = ip_parsed.to_string();

    let alias = req.alias.trim().to_string();
    if alias.is_empty() || alias.chars().count() > 64 {
        return Err(AppError::validation(
            "alias must be between 1 and 64 characters",
        ));
    }

    let remark = req.remark.trim().to_string();
    let row = db::upsert_ip_alias(&state.db, &ip, &alias, &remark).await?;

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "alias.upsert",
        &format!("{alias} ({ip})"),
        serde_json::json!({ "ip": ip, "alias": alias }),
    )
    .await?;

    Ok(Json(row))
}

pub async fn delete_alias(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(ip_raw): Path<String>,
) -> Result<StatusCode, AppError> {
    let ip_parsed: Ipv4Addr = ip_raw
        .trim()
        .parse()
        .map_err(|_| AppError::validation("ip must be a valid IPv4 address"))?;
    let ip = ip_parsed.to_string();

    let deleted = db::delete_ip_alias(&state.db, &ip).await?;
    if !deleted {
        return Err(AppError::not_found(format!(
            "No custom alias found for IP {ip}"
        )));
    }

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "alias.delete",
        &ip,
        serde_json::json!({ "ip": ip }),
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}
