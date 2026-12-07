use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

use crate::{auth::AuthUser, db, error::AppError, firewall, ipam, state::AppState};

#[derive(Serialize)]
pub struct PeerAclView {
    pub id: String,
    pub src_type: String,
    pub src_id: String,
    pub src_label: String,
    pub src_sublabel: String,
    pub dst_type: String,
    pub dst_id: String,
    pub dst_label: String,
    pub dst_sublabel: String,
    pub src_peer_id: Option<String>,
    pub src_alias: String,
    pub src_tunnel_ip: String,
    pub dst_peer_id: Option<String>,
    pub dst_alias: String,
    pub dst_tunnel_ip: String,
    pub proto: String,
    pub dst_port: Option<u16>,
    pub bidirectional: bool,
    pub enabled: bool,
    pub active_in_firewall: bool,
    pub expanded_pair_count: usize,
    pub remark: String,
    pub created_at: String,
    pub updated_at: String,
}

fn count_peer_endpoints(peer: &db::PeerRow) -> usize {
    let mut count = 0;
    if db::strip_cidr_prefix(&peer.tunnel_ip)
        .parse::<std::net::Ipv4Addr>()
        .is_ok()
    {
        count += 1;
    }
    count += ipam::parse_routed_subnets_csv(&peer.routed_subnets).len();
    count
}

fn to_acl_view(
    row: db::PeerAclJoinedRow,
    nft_isolate_clients: bool,
    nft_active: bool,
    peer_map: &HashMap<String, db::PeerRow>,
    group_peers: &HashMap<String, Vec<String>>,
) -> PeerAclView {
    let resolve_peers = |kind: &str, pid: Option<&str>, gid: Option<&str>| -> Vec<&db::PeerRow> {
        match kind {
            "peer" => pid
                .and_then(|id| peer_map.get(id))
                .filter(|p| p.enabled)
                .into_iter()
                .collect(),
            "group" => gid
                .and_then(|id| group_peers.get(id))
                .map(|ids| {
                    ids.iter()
                        .filter_map(|id| peer_map.get(id))
                        .filter(|p| p.enabled)
                        .collect()
                })
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    };

    let src_enabled_peers = resolve_peers(
        &row.src_type,
        row.src_peer_id.as_deref(),
        row.src_group_id.as_deref(),
    );
    let dst_enabled_peers = resolve_peers(
        &row.dst_type,
        row.dst_peer_id.as_deref(),
        row.dst_group_id.as_deref(),
    );

    let mut expanded_pair_count = 0usize;
    if row.enabled {
        for sp in &src_enabled_peers {
            let sc = count_peer_endpoints(sp);
            for dp in &dst_enabled_peers {
                if sp.id == dp.id {
                    continue;
                }
                expanded_pair_count += sc * count_peer_endpoints(dp);
            }
        }
    }

    let (src_id, src_label, src_sublabel) = if row.src_type == "group" {
        let gid = row.src_group_id.clone().unwrap_or_default();
        let name = row
            .src_group_name
            .clone()
            .unwrap_or_else(|| "Unknown group".to_string());
        let total = group_peers.get(&gid).map_or(0, Vec::len);
        (
            gid,
            name,
            format!("{total} {}", if total == 1 { "peer" } else { "peers" }),
        )
    } else {
        let pid = row.src_peer_id.clone().unwrap_or_default();
        let alias = row.src_peer_alias.clone().unwrap_or_default();
        let ip = row.src_peer_tunnel_ip.clone().unwrap_or_default();
        (pid, alias, ip)
    };

    let (dst_id, dst_label, dst_sublabel) = if row.dst_type == "group" {
        let gid = row.dst_group_id.clone().unwrap_or_default();
        let name = row
            .dst_group_name
            .clone()
            .unwrap_or_else(|| "Unknown group".to_string());
        let total = group_peers.get(&gid).map_or(0, Vec::len);
        (
            gid,
            name,
            format!("{total} {}", if total == 1 { "peer" } else { "peers" }),
        )
    } else {
        let pid = row.dst_peer_id.clone().unwrap_or_default();
        let alias = row.dst_peer_alias.clone().unwrap_or_default();
        let ip = row.dst_peer_tunnel_ip.clone().unwrap_or_default();
        (pid, alias, ip)
    };

    let active_in_firewall =
        row.enabled && nft_isolate_clients && nft_active && expanded_pair_count > 0;

    PeerAclView {
        id: row.id,
        src_type: row.src_type,
        src_id,
        src_label: src_label.clone(),
        src_sublabel: src_sublabel.clone(),
        dst_type: row.dst_type,
        dst_id,
        dst_label: dst_label.clone(),
        dst_sublabel: dst_sublabel.clone(),
        src_peer_id: row.src_peer_id,
        src_alias: src_label,
        src_tunnel_ip: src_sublabel,
        dst_peer_id: row.dst_peer_id,
        dst_alias: dst_label,
        dst_tunnel_ip: dst_sublabel,
        proto: row.proto,
        dst_port: row.dst_port.map(|p| p as u16),
        bidirectional: row.bidirectional,
        enabled: row.enabled,
        active_in_firewall,
        expanded_pair_count,
        remark: row.remark,
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

async fn load_acl_resolution_context(
    pool: &sqlx::SqlitePool,
) -> Result<(HashMap<String, db::PeerRow>, HashMap<String, Vec<String>>), AppError> {
    let peers = db::list_peers(pool).await?;
    let memberships = db::list_peer_group_memberships(pool).await?;
    let peer_map: HashMap<String, db::PeerRow> =
        peers.into_iter().map(|p| (p.id.clone(), p)).collect();
    let mut group_peers: HashMap<String, Vec<String>> = HashMap::new();
    for m in memberships {
        group_peers.entry(m.group_id).or_default().push(m.peer_id);
    }
    Ok((peer_map, group_peers))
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
    let (peer_map, group_peers) = load_acl_resolution_context(&state.db).await?;

    let items = rows
        .into_iter()
        .map(|r| {
            to_acl_view(
                r,
                iface.nft_isolate_clients,
                nft_active,
                &peer_map,
                &group_peers,
            )
        })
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
    pub src_type: Option<String>,
    pub src_id: Option<String>,
    pub dst_type: Option<String>,
    pub dst_id: Option<String>,
    // Backward-compatible peer fields
    pub src_peer_id: Option<String>,
    pub dst_peer_id: Option<String>,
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

fn resolve_create_endpoint(
    kind: Option<&str>,
    id: Option<&str>,
    legacy_peer_id: Option<&str>,
    side: &str,
) -> Result<(&'static str, String), AppError> {
    let normalized_kind = match kind.map(str::trim).filter(|s| !s.is_empty()) {
        Some("peer") | None => "peer",
        Some("group") => "group",
        Some(other) => {
            return Err(AppError::validation(format!(
                "{side}_type must be 'peer' or 'group', got '{other}'"
            )));
        }
    };

    let target_id = id
        .or(legacy_peer_id)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation(format!("{side}_id is required")))?
        .to_string();

    Ok((normalized_kind, target_id))
}

pub async fn create_acl(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<CreateAclRequest>,
) -> Result<(StatusCode, Json<PeerAclView>), AppError> {
    let (src_type, src_id) = resolve_create_endpoint(
        req.src_type.as_deref(),
        req.src_id.as_deref(),
        req.src_peer_id.as_deref(),
        "src",
    )?;
    let (dst_type, dst_id) = resolve_create_endpoint(
        req.dst_type.as_deref(),
        req.dst_id.as_deref(),
        req.dst_peer_id.as_deref(),
        "dst",
    )?;

    if src_type == "peer" && dst_type == "peer" && src_id == dst_id {
        return Err(AppError::validation(
            "src_peer_id and dst_peer_id must be different peers",
        ));
    }

    let (proto, dst_port) = normalize_proto_and_port(&req.proto, req.dst_port)?;

    let src_name = if src_type == "peer" {
        db::get_peer_by_id(&state.db, &src_id)
            .await?
            .ok_or_else(|| AppError::not_found("Source peer not found"))?
            .alias
    } else {
        db::get_peer_group_by_id(&state.db, &src_id)
            .await?
            .ok_or_else(|| AppError::not_found("Source peer group not found"))?
            .name
    };

    let dst_name = if dst_type == "peer" {
        db::get_peer_by_id(&state.db, &dst_id)
            .await?
            .ok_or_else(|| AppError::not_found("Destination peer not found"))?
            .alias
    } else {
        db::get_peer_group_by_id(&state.db, &dst_id)
            .await?
            .ok_or_else(|| AppError::not_found("Destination peer group not found"))?
            .name
    };

    let dup: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM peer_acls
         WHERE src_type = ?
           AND COALESCE(src_peer_id, src_group_id) = ?
           AND dst_type = ?
           AND COALESCE(dst_peer_id, dst_group_id) = ?
           AND proto = ?
           AND COALESCE(dst_port, 0) = COALESCE(?, 0)",
    )
    .bind(src_type)
    .bind(&src_id)
    .bind(dst_type)
    .bind(&dst_id)
    .bind(proto)
    .bind(dst_port)
    .fetch_optional(&state.db)
    .await?;
    if dup.is_some() {
        return Err(AppError::conflict(
            "An ACL rule for this source, target, protocol, and port already exists",
        ));
    }

    let src_peer_id = if src_type == "peer" {
        Some(src_id.clone())
    } else {
        None
    };
    let src_group_id = if src_type == "group" {
        Some(src_id.clone())
    } else {
        None
    };
    let dst_peer_id = if dst_type == "peer" {
        Some(dst_id.clone())
    } else {
        None
    };
    let dst_group_id = if dst_type == "group" {
        Some(dst_id.clone())
    } else {
        None
    };

    let id = Uuid::new_v4().to_string();
    let remark = req.remark.trim().to_string();
    let now = db::now_utc_iso();

    let insert_res = sqlx::query(
        "INSERT INTO peer_acls (
            id, src_type, src_peer_id, src_group_id,
            dst_type, dst_peer_id, dst_group_id,
            proto, dst_port, bidirectional, enabled, remark, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)",
    )
    .bind(&id)
    .bind(src_type)
    .bind(&src_peer_id)
    .bind(&src_group_id)
    .bind(dst_type)
    .bind(&dst_peer_id)
    .bind(&dst_group_id)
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
                    "An ACL rule for this source, target, protocol, and port already exists",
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
        &format!("{src_type}:{src_name} -> {dst_type}:{dst_name}"),
        serde_json::json!({
            "id": id,
            "src_type": src_type,
            "src_id": src_id,
            "dst_type": dst_type,
            "dst_id": dst_id,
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
    let (peer_map, group_peers) = load_acl_resolution_context(&state.db).await?;

    Ok((
        StatusCode::CREATED,
        Json(to_acl_view(
            row,
            iface.nft_isolate_clients,
            nft_active,
            &peer_map,
            &group_peers,
        )),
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

    let src_key = existing
        .src_peer_id
        .as_deref()
        .or(existing.src_group_id.as_deref())
        .unwrap_or("");
    let dst_key = existing
        .dst_peer_id
        .as_deref()
        .or(existing.dst_group_id.as_deref())
        .unwrap_or("");

    let dup: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM peer_acls
         WHERE id != ?
           AND src_type = ?
           AND COALESCE(src_peer_id, src_group_id) = ?
           AND dst_type = ?
           AND COALESCE(dst_peer_id, dst_group_id) = ?
           AND proto = ?
           AND COALESCE(dst_port, 0) = COALESCE(?, 0)",
    )
    .bind(&id)
    .bind(&existing.src_type)
    .bind(src_key)
    .bind(&existing.dst_type)
    .bind(dst_key)
    .bind(proto)
    .bind(dst_port)
    .fetch_optional(&state.db)
    .await?;
    if dup.is_some() {
        return Err(AppError::conflict(
            "An ACL rule for this source, target, protocol, and port already exists",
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
                    "An ACL rule for this source, target, protocol, and port already exists",
                ));
            }
        }
        return Err(err.into());
    }

    firewall::sync_firewall_from_db(&state.db, state.firewall.as_ref()).await?;

    let src_label = existing
        .src_group_name
        .as_deref()
        .or(existing.src_peer_alias.as_deref())
        .unwrap_or("");
    let dst_label = existing
        .dst_group_name
        .as_deref()
        .or(existing.dst_peer_alias.as_deref())
        .unwrap_or("");

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "acl.update",
        &format!("{src_label} -> {dst_label}"),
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
    let (peer_map, group_peers) = load_acl_resolution_context(&state.db).await?;

    Ok(Json(to_acl_view(
        updated,
        iface.nft_isolate_clients,
        nft_active,
        &peer_map,
        &group_peers,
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

    let src_label = existing
        .src_group_name
        .as_deref()
        .or(existing.src_peer_alias.as_deref())
        .unwrap_or("");
    let dst_label = existing
        .dst_group_name
        .as_deref()
        .or(existing.dst_peer_alias.as_deref())
        .unwrap_or("");

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "acl.delete",
        &format!("{src_label} -> {dst_label}"),
        serde_json::json!({ "id": id }),
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct ListDropsQuery {
    pub q: Option<String>,
    pub proto: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Serialize)]
pub struct DropCounterView {
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Serialize)]
pub struct FirewallDropView {
    pub id: i64,
    pub occurred_at: String,
    pub src_ip: String,
    pub src_port: u16,
    pub src_alias: String,
    pub src_peer_id: Option<String>,
    pub dst_ip: String,
    pub dst_port: u16,
    pub dst_alias: String,
    pub dst_peer_id: Option<String>,
    pub proto: String,
    pub packet_len: u64,
    pub in_iface: String,
    pub out_iface: String,
    pub reason: String,
}

#[derive(Serialize)]
pub struct ListDropsResponse {
    pub items: Vec<FirewallDropView>,
    pub total: i64,
    pub counter: DropCounterView,
    pub logging_active: bool,
}

pub async fn list_drops(
    State(state): State<AppState>,
    _auth: AuthUser,
    Query(query): Query<ListDropsQuery>,
) -> Result<Json<ListDropsResponse>, AppError> {
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);

    let iface = db::get_interface(&state.db).await?;
    let nft_active = state.firewall.is_isolation_active().await?;
    let counter = state.firewall.drop_counter().await?;
    let (rows, total) = db::list_firewall_drops(
        &state.db,
        query.proto.as_deref(),
        query.q.as_deref(),
        limit,
        offset,
    )
    .await?;

    let peers = db::list_peers(&state.db).await?;
    let mut ip_to_peer: HashMap<String, (String, String)> = HashMap::new();
    let mut subnet_to_peer: Vec<(ipnet::Ipv4Net, String, String)> = Vec::new();
    for p in peers {
        let ip = db::strip_cidr_prefix(&p.tunnel_ip).to_string();
        ip_to_peer.insert(ip, (p.id.clone(), p.alias.clone()));
        for cidr in ipam::parse_routed_subnets_csv(&p.routed_subnets) {
            if let Ok(net) = cidr.parse::<ipnet::Ipv4Net>() {
                subnet_to_peer.push((net, p.id.clone(), p.alias.clone()));
            }
        }
    }

    let find_peer = |ip_str: &str| -> Option<String> {
        if let Some((pid, _)) = ip_to_peer.get(ip_str) {
            return Some(pid.clone());
        }
        if let Ok(addr) = ip_str.parse::<std::net::Ipv4Addr>() {
            for (net, pid, _) in &subnet_to_peer {
                if net.contains(&addr) {
                    return Some(pid.clone());
                }
            }
        }
        None
    };

    let items = rows
        .into_iter()
        .map(|r| {
            let src_peer_id = find_peer(&r.src_ip);
            let dst_peer_id = find_peer(&r.dst_ip);
            FirewallDropView {
                id: r.id,
                occurred_at: r.occurred_at,
                src_ip: r.src_ip,
                src_port: r.src_port.clamp(0, 65535) as u16,
                src_alias: r.src_alias_snapshot,
                src_peer_id,
                dst_ip: r.dst_ip,
                dst_port: r.dst_port.clamp(0, 65535) as u16,
                dst_alias: r.dst_alias_snapshot,
                dst_peer_id,
                proto: r.proto,
                packet_len: r.packet_len.max(0) as u64,
                in_iface: r.in_iface,
                out_iface: r.out_iface,
                reason: r.reason,
            }
        })
        .collect();

    Ok(Json(ListDropsResponse {
        items,
        total,
        counter: DropCounterView {
            packets: counter.packets,
            bytes: counter.bytes,
        },
        logging_active: iface.nft_isolate_clients && nft_active,
    }))
}

pub async fn clear_drops(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<StatusCode, AppError> {
    let deleted = db::clear_firewall_drops(&state.db).await?;
    db::insert_audit_log(
        &state.db,
        &auth.username,
        "firewall_drops.clear",
        "firewall_drops",
        serde_json::json!({ "deleted_rows": deleted }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
