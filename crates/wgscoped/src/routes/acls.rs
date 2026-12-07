use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{auth::AuthUser, db, error::AppError, firewall, state::AppState};

#[derive(Serialize)]
pub struct PeerAclView {
    pub id: String,
    pub src_peer_id: String,
    pub src_alias: String,
    pub src_tunnel_ip: String,
    pub dst_peer_id: String,
    pub dst_alias: String,
    pub dst_tunnel_ip: String,
    pub proto: String,
    pub dst_port: Option<u16>,
    pub bidirectional: bool,
    pub enabled: bool,
    pub active_in_firewall: bool,
    pub remark: String,
    pub created_at: String,
    pub updated_at: String,
}

fn to_acl_view(
    row: db::PeerAclJoinedRow,
    nft_isolate_clients: bool,
    nft_active: bool,
) -> PeerAclView {
    let active_in_firewall =
        row.enabled && row.src_enabled && row.dst_enabled && nft_isolate_clients && nft_active;
    PeerAclView {
        id: row.id,
        src_peer_id: row.src_peer_id,
        src_alias: row.src_alias,
        src_tunnel_ip: row.src_tunnel_ip,
        dst_peer_id: row.dst_peer_id,
        dst_alias: row.dst_alias,
        dst_tunnel_ip: row.dst_tunnel_ip,
        proto: row.proto,
        dst_port: row.dst_port.map(|p| p as u16),
        bidirectional: row.bidirectional,
        enabled: row.enabled,
        active_in_firewall,
        remark: row.remark,
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

fn normalize_proto_and_port(
    proto_raw: &str,
    dst_port: Option<i64>,
) -> Result<(&'static str, Option<i64>), AppError> {
    let proto = match proto_raw.trim().to_ascii_lowercase().as_str() {
        "any" => "any",
        "tcp" => "tcp",
        "udp" => "udp",
        "icmp" => "icmp",
        _ => {
            return Err(AppError::validation(
                "proto must be one of: any, tcp, udp, icmp",
            ));
        }
    };

    if let Some(port) = dst_port {
        if proto != "tcp" && proto != "udp" {
            return Err(AppError::validation(
                "dst_port is only valid when proto is tcp or udp",
            ));
        }
        if !(1..=65535).contains(&port) {
            return Err(AppError::validation(
                "dst_port must be between 1 and 65535",
            ));
        }
    }

    Ok((proto, dst_port))
}

#[derive(Serialize)]
pub struct ListAclsResponse {
    pub items: Vec<PeerAclView>,
    pub nft_isolate_clients: bool,
    pub nft_active: bool,
    pub ip_forward_enabled: bool,
}

pub async fn list_acls(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> Result<Json<ListAclsResponse>, AppError> {
    let iface = db::get_interface(&state.db).await?;
    let nft_active = state.firewall.is_isolation_active().await?;
    let ip_forward_enabled = state.firewall.is_ip_forward_enabled().await?;
    let rows = db::list_peer_acls_joined(&state.db).await?;

    let items = rows
        .into_iter()
        .map(|r| to_acl_view(r, iface.nft_isolate_clients, nft_active))
        .collect();

    Ok(Json(ListAclsResponse {
        items,
        nft_isolate_clients: iface.nft_isolate_clients,
        nft_active,
        ip_forward_enabled,
    }))
}

#[derive(Deserialize)]
pub struct CreateAclRequest {
    pub src_peer_id: String,
    pub dst_peer_id: String,
    #[serde(default = "default_proto")]
    pub proto: String,
    pub dst_port: Option<i64>,
    #[serde(default = "default_true")]
    pub bidirectional: bool,
    #[serde(default)]
    pub remark: String,
}

fn default_proto() -> String {
    "any".to_string()
}

fn default_true() -> bool {
    true
}

pub async fn create_acl(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<CreateAclRequest>,
) -> Result<(StatusCode, Json<PeerAclView>), AppError> {
    let src_id = req.src_peer_id.trim().to_string();
    let dst_id = req.dst_peer_id.trim().to_string();

    if src_id.is_empty() || dst_id.is_empty() {
        return Err(AppError::validation(
            "src_peer_id and dst_peer_id are required",
        ));
    }
    if src_id == dst_id {
        return Err(AppError::validation(
            "src_peer_id and dst_peer_id must be different peers",
        ));
    }

    let (proto, dst_port) = normalize_proto_and_port(&req.proto, req.dst_port)?;

    let src_peer = db::get_peer_by_id(&state.db, &src_id)
        .await?
        .ok_or_else(|| AppError::not_found("Source peer not found"))?;
    let dst_peer = db::get_peer_by_id(&state.db, &dst_id)
        .await?
        .ok_or_else(|| AppError::not_found("Destination peer not found"))?;

    let dup: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM peer_acls
         WHERE src_peer_id = ? AND dst_peer_id = ? AND proto = ? AND COALESCE(dst_port, 0) = COALESCE(?, 0)",
    )
    .bind(&src_id)
    .bind(&dst_id)
    .bind(proto)
    .bind(dst_port)
    .fetch_optional(&state.db)
    .await?;
    if dup.is_some() {
        return Err(AppError::conflict(
            "An ACL rule for this peer pair, protocol, and port already exists",
        ));
    }

    let id = Uuid::new_v4().to_string();
    let remark = req.remark.trim().to_string();
    let now = db::now_utc_iso();

    let insert_res = sqlx::query(
        "INSERT INTO peer_acls (id, src_peer_id, dst_peer_id, proto, dst_port, bidirectional, enabled, remark, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&src_id)
    .bind(&dst_id)
    .bind(proto)
    .bind(dst_port)
    .bind(req.bidirectional)
    .bind(&remark)
    .bind(&now)
    .bind(&now)
    .execute(&state.db)
    .await;

    if let Err(err) = insert_res {
        if let sqlx::Error::Database(ref db_err) = err {
            if db_err.is_unique_violation() {
                return Err(AppError::conflict(
                    "An ACL rule for this peer pair, protocol, and port already exists",
                ));
            }
        }
        return Err(err.into());
    }

    firewall::sync_firewall_from_db(&state.db, state.firewall.as_ref()).await?;

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "acl.create",
        &format!("{} -> {}", src_peer.alias, dst_peer.alias),
        serde_json::json!({
            "id": id,
            "src_peer_id": src_id,
            "dst_peer_id": dst_id,
            "proto": proto,
            "dst_port": dst_port,
            "bidirectional": req.bidirectional,
        }),
    )
    .await?;

    let row = db::get_peer_acl_joined_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::internal("Created ACL rule not found"))?;
    let iface = db::get_interface(&state.db).await?;
    let nft_active = state.firewall.is_isolation_active().await?;

    Ok((
        StatusCode::CREATED,
        Json(to_acl_view(row, iface.nft_isolate_clients, nft_active)),
    ))
}

fn deserialize_double_option_i64<'de, D>(
    deserializer: D,
) -> Result<Option<Option<i64>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<i64>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
pub struct UpdateAclRequest {
    pub proto: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option_i64")]
    pub dst_port: Option<Option<i64>>,
    pub bidirectional: Option<bool>,
    pub enabled: Option<bool>,
    pub remark: Option<String>,
}

pub async fn update_acl(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    Json(req): Json<UpdateAclRequest>,
) -> Result<Json<PeerAclView>, AppError> {
    let existing = db::get_peer_acl_joined_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("ACL rule not found"))?;

    let proto_candidate = req.proto.unwrap_or_else(|| existing.proto.clone());
    let dst_port_candidate = match req.dst_port {
        None => existing.dst_port,
        Some(opt) => opt,
    };
    let (proto, dst_port) = normalize_proto_and_port(&proto_candidate, dst_port_candidate)?;

    let dup: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM peer_acls
         WHERE id != ? AND src_peer_id = ? AND dst_peer_id = ? AND proto = ? AND COALESCE(dst_port, 0) = COALESCE(?, 0)",
    )
    .bind(&id)
    .bind(&existing.src_peer_id)
    .bind(&existing.dst_peer_id)
    .bind(proto)
    .bind(dst_port)
    .fetch_optional(&state.db)
    .await?;
    if dup.is_some() {
        return Err(AppError::conflict(
            "An ACL rule for this peer pair, protocol, and port already exists",
        ));
    }

    let bidirectional = req.bidirectional.unwrap_or(existing.bidirectional);
    let enabled = req.enabled.unwrap_or(existing.enabled);
    let remark = match req.remark {
        Some(r) => r.trim().to_string(),
        None => existing.remark.clone(),
    };
    let now = db::now_utc_iso();

    let update_res = sqlx::query(
        "UPDATE peer_acls SET proto = ?, dst_port = ?, bidirectional = ?, enabled = ?, remark = ?, updated_at = ? WHERE id = ?",
    )
    .bind(proto)
    .bind(dst_port)
    .bind(bidirectional)
    .bind(enabled)
    .bind(&remark)
    .bind(&now)
    .bind(&id)
    .execute(&state.db)
    .await;

    if let Err(err) = update_res {
        if let sqlx::Error::Database(ref db_err) = err {
            if db_err.is_unique_violation() {
                return Err(AppError::conflict(
                    "An ACL rule for this peer pair, protocol, and port already exists",
                ));
            }
        }
        return Err(err.into());
    }

    firewall::sync_firewall_from_db(&state.db, state.firewall.as_ref()).await?;

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "acl.update",
        &format!("{} -> {}", existing.src_alias, existing.dst_alias),
        serde_json::json!({
            "id": id,
            "proto": proto,
            "dst_port": dst_port,
            "bidirectional": bidirectional,
            "enabled": enabled,
        }),
    )
    .await?;

    let updated = db::get_peer_acl_joined_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("ACL rule not found"))?;
    let iface = db::get_interface(&state.db).await?;
    let nft_active = state.firewall.is_isolation_active().await?;

    Ok(Json(to_acl_view(
        updated,
        iface.nft_isolate_clients,
        nft_active,
    )))
}

pub async fn delete_acl(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> Result<StatusCode, AppError> {
    let existing = db::get_peer_acl_joined_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("ACL rule not found"))?;

    sqlx::query("DELETE FROM peer_acls WHERE id = ?")
        .bind(&id)
        .execute(&state.db)
        .await?;

    firewall::sync_firewall_from_db(&state.db, state.firewall.as_ref()).await?;

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "acl.delete",
        &format!("{} -> {}", existing.src_alias, existing.dst_alias),
        serde_json::json!({ "id": id }),
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}
