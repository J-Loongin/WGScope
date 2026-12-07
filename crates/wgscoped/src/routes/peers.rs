use axum::{
    Json,
    body::Bytes,
    extract::{Path, Query, State},
    http::StatusCode,
};
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    auth::AuthUser,
    config_render::{self, ClientConfigParams},
    crypto, db,
    error::AppError,
    firewall, ipam, peer_expiry, peer_traffic,
    routes::interface::peers_to_wg_specs,
    state::AppState,
    wg::{PeerRuntimeStats, WgPeerSpec},
};

const ONE_TIME_WARNING: &str = "Client private key is generated once and is not stored on the server. Save or scan this configuration now.";
const HANDSHAKE_ONLINE_WINDOW_SECS: i64 = 180;

#[derive(Serialize)]
pub struct PeerRuntimeDto {
    pub online: bool,
    pub endpoint: Option<String>,
    pub last_handshake_at: Option<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Serialize)]
pub struct PeerWithRuntime {
    pub id: String,
    pub alias: String,
    pub remark: String,
    pub tunnel_ip: String,
    pub public_key: String,
    pub has_preshared_key: bool,
    pub client_allowed_ips: String,
    pub persistent_keepalive: i64,
    pub enabled: bool,
    pub expires_at: Option<String>,
    pub expired: bool,
    pub lifetime_rx_bytes: u64,
    pub lifetime_tx_bytes: u64,
    pub created_at: String,
    pub updated_at: String,
    pub runtime: PeerRuntimeDto,
}

#[derive(Serialize)]
pub struct ProvisioningDto {
    pub one_time_warning: &'static str,
    pub client_config: String,
}

#[derive(Serialize)]
pub struct PeerProvisioningResponse {
    pub peer: PeerWithRuntime,
    pub provisioning: ProvisioningDto,
}

pub fn build_peer_with_runtime(
    peer: &db::PeerRow,
    stats: Option<&PeerRuntimeStats>,
    now_epoch: i64,
) -> PeerWithRuntime {
    let runtime = match stats {
        Some(s) if peer.enabled => {
            let handshake_secs = s.last_handshake_epoch_secs.filter(|&t| t > 0);
            let online = handshake_secs
                .map(|t| now_epoch.saturating_sub(t) <= HANDSHAKE_ONLINE_WINDOW_SECS && t <= now_epoch + 5)
                .unwrap_or(false);
            let last_handshake_at = handshake_secs
                .and_then(|t| DateTime::from_timestamp(t, 0))
                .map(db::format_utc);
            PeerRuntimeDto {
                online,
                endpoint: s.endpoint.clone(),
                last_handshake_at,
                rx_bytes: s.rx_bytes,
                tx_bytes: s.tx_bytes,
            }
        }
        Some(s) => PeerRuntimeDto {
            online: false,
            endpoint: s.endpoint.clone(),
            last_handshake_at: s
                .last_handshake_epoch_secs
                .filter(|&t| t > 0)
                .and_then(|t| DateTime::from_timestamp(t, 0))
                .map(db::format_utc),
            rx_bytes: s.rx_bytes,
            tx_bytes: s.tx_bytes,
        },
        None => PeerRuntimeDto {
            online: false,
            endpoint: None,
            last_handshake_at: None,
            rx_bytes: 0,
            tx_bytes: 0,
        },
    };

    let now_dt = DateTime::from_timestamp(now_epoch, 0).unwrap_or_else(db::now_utc);
    let expired = peer_expiry::is_peer_expired(peer.expires_at.as_deref(), now_dt);
    let (lifetime_rx_bytes, lifetime_tx_bytes) = peer_traffic::compute_lifetime_bytes(peer, stats);

    PeerWithRuntime {
        id: peer.id.clone(),
        alias: peer.alias.clone(),
        remark: peer.remark.clone(),
        tunnel_ip: peer.tunnel_ip.clone(),
        public_key: peer.public_key.clone(),
        has_preshared_key: peer.preshared_key.as_ref().is_some_and(|p| !p.is_empty()),
        client_allowed_ips: peer.client_allowed_ips.clone(),
        persistent_keepalive: peer.persistent_keepalive,
        enabled: peer.enabled,
        expires_at: peer.expires_at.clone(),
        expired,
        lifetime_rx_bytes,
        lifetime_tx_bytes,
        created_at: peer.created_at.clone(),
        updated_at: peer.updated_at.clone(),
        runtime,
    }
}

#[derive(Deserialize)]
pub struct ListPeersQuery {
    pub q: Option<String>,
    pub status: Option<String>,
}

#[derive(Serialize)]
pub struct ListPeersResponse {
    pub items: Vec<PeerWithRuntime>,
}

pub async fn list_peers(
    State(state): State<AppState>,
    _auth: AuthUser,
    Query(query): Query<ListPeersQuery>,
) -> Result<Json<ListPeersResponse>, AppError> {
    let iface = db::get_interface(&state.db).await?;
    let peers = db::list_peers(&state.db).await?;
    let runtime_map = if iface.configured {
        state.wg.peer_stats(&iface.name).await?
    } else {
        Default::default()
    };

    let q_lower = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);
    let status_filter = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("all");

    let now_epoch = db::now_utc().timestamp();
    let mut items = Vec::with_capacity(peers.len());

    for peer in &peers {
        let dto = build_peer_with_runtime(peer, runtime_map.get(&peer.public_key), now_epoch);

        if let Some(ref q) = q_lower {
            let matches_q = dto.alias.to_lowercase().contains(q)
                || dto.tunnel_ip.to_lowercase().contains(q)
                || dto.remark.to_lowercase().contains(q);
            if !matches_q {
                continue;
            }
        }

        let matches_status = match status_filter {
            "all" => true,
            "online" => dto.enabled && dto.runtime.online,
            "offline" => dto.enabled && !dto.runtime.online,
            "disabled" => !dto.enabled,
            "expired" => dto.expired,
            other => {
                return Err(AppError::validation(format!(
                    "Invalid status filter: {other}"
                )));
            }
        };

        if matches_status {
            items.push(dto);
        }
    }

    Ok(Json(ListPeersResponse { items }))
}

#[derive(Deserialize)]
pub struct CreatePeerRequest {
    pub alias: String,
    pub remark: Option<String>,
    pub tunnel_ip: Option<String>,
    pub client_allowed_ips: Option<String>,
    pub persistent_keepalive: Option<i64>,
    pub enable_preshared_key: Option<bool>,
    pub expires_at: Option<String>,
}

pub async fn create_peer(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<CreatePeerRequest>,
) -> Result<(StatusCode, Json<PeerProvisioningResponse>), AppError> {
    let iface = db::get_interface(&state.db).await?;
    if !iface.configured {
        return Err(AppError::interface_not_configured(StatusCode::CONFLICT));
    }
    let server_pub = iface
        .public_key
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::interface_not_configured(StatusCode::CONFLICT))?;

    let alias = req.alias.trim().to_string();
    if alias.is_empty() || alias.chars().count() > 64 {
        return Err(AppError::validation(
            "Peer alias must be between 1 and 64 characters",
        ));
    }
    let remark = req.remark.unwrap_or_default().trim().to_string();

    let existing_peers = db::list_peers(&state.db).await?;
    let existing_ips: Vec<String> = existing_peers
        .iter()
        .map(|p| p.tunnel_ip.clone())
        .collect();

    let tunnel_ip = match req.tunnel_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(requested) => {
            ipam::validate_requested_tunnel_ip(&iface.address_cidr, requested, &existing_ips)?
        }
        None => ipam::allocate_next_tunnel_ip(&iface.address_cidr, &existing_ips)?,
    };

    let client_allowed_ips = match req
        .client_allowed_ips
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => ipam::validate_allowed_ips(raw)?,
        None => ipam::network_cidr_string(&iface.address_cidr)?,
    };

    let persistent_keepalive = req.persistent_keepalive.unwrap_or(25);
    if !(0..=65535).contains(&persistent_keepalive) {
        return Err(AppError::validation(
            "persistent_keepalive must be between 0 and 65535",
        ));
    }

    let enable_psk = req.enable_preshared_key.unwrap_or(true);
    let now_dt = db::now_utc();
    let expires_at = match req.expires_at {
        Some(raw) => Some(peer_expiry::parse_future_expires_at(&raw, now_dt)?),
        None => None,
    };

    // Generated in memory ONLY; client_kp.private_key is NEVER persisted or logged.
    let client_kp = crypto::generate_x25519_keypair();
    let preshared_key = if enable_psk {
        Some(crypto::generate_preshared_key())
    } else {
        None
    };

    let id = Uuid::new_v4().to_string();
    let now = db::format_utc(now_dt);

    sqlx::query(
        "INSERT INTO peers (id, alias, remark, tunnel_ip, public_key, preshared_key, client_allowed_ips, persistent_keepalive, enabled, expires_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&alias)
    .bind(&remark)
    .bind(&tunnel_ip)
    .bind(&client_kp.public_key)
    .bind(&preshared_key)
    .bind(&client_allowed_ips)
    .bind(persistent_keepalive)
    .bind(&expires_at)
    .bind(&now)
    .bind(&now)
    .execute(&state.db)
    .await?;

    let created = db::get_peer_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::internal("Created peer not found"))?;

    let enabled_peers = db::list_enabled_peers(&state.db).await?;
    let rendered = config_render::render_server_config(&iface, &enabled_peers, false);
    let wg_spec = WgPeerSpec {
        public_key: created.public_key.clone(),
        preshared_key: created.preshared_key.clone(),
        tunnel_ip: created.tunnel_ip.clone(),
        persistent_keepalive: created.persistent_keepalive as u16,
    };
    state.wg.upsert_peer(&iface.name, &wg_spec, &rendered).await?;

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "peer.create",
        &format!("{alias} ({tunnel_ip})"),
        serde_json::json!({
            "has_preshared_key": enable_psk,
            "expires_at": created.expires_at,
        }),
    )
    .await?;

    let client_config = config_render::render_client_config(&ClientConfigParams {
        client_private_key: &client_kp.private_key,
        tunnel_ip: &created.tunnel_ip,
        dns: &iface.dns,
        mtu: iface.mtu,
        server_public_key: server_pub,
        preshared_key: created.preshared_key.as_deref(),
        endpoint: &iface.endpoint,
        listen_port: iface.listen_port,
        client_allowed_ips: &created.client_allowed_ips,
        persistent_keepalive: created.persistent_keepalive,
    });

    let dto = build_peer_with_runtime(&created, None, db::now_utc().timestamp());
    Ok((
        StatusCode::CREATED,
        Json(PeerProvisioningResponse {
            peer: dto,
            provisioning: ProvisioningDto {
                one_time_warning: ONE_TIME_WARNING,
                client_config,
            },
        }),
    ))
}

fn deserialize_double_option<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
pub struct UpdatePeerRequest {
    pub alias: Option<String>,
    pub remark: Option<String>,
    pub client_allowed_ips: Option<String>,
    pub persistent_keepalive: Option<i64>,
    pub enabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub expires_at: Option<Option<String>>,
}

pub async fn update_peer(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    Json(req): Json<UpdatePeerRequest>,
) -> Result<Json<PeerWithRuntime>, AppError> {
    let existing = db::get_peer_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("Peer not found"))?;

    let alias = match req.alias {
        Some(a) => {
            let trimmed = a.trim().to_string();
            if trimmed.is_empty() || trimmed.chars().count() > 64 {
                return Err(AppError::validation(
                    "Peer alias must be between 1 and 64 characters",
                ));
            }
            trimmed
        }
        None => existing.alias.clone(),
    };

    let remark = match req.remark {
        Some(r) => r.trim().to_string(),
        None => existing.remark.clone(),
    };

    let client_allowed_ips = match req.client_allowed_ips {
        Some(raw) => ipam::validate_allowed_ips(&raw)?,
        None => existing.client_allowed_ips.clone(),
    };

    let persistent_keepalive = match req.persistent_keepalive {
        Some(k) => {
            if !(0..=65535).contains(&k) {
                return Err(AppError::validation(
                    "persistent_keepalive must be between 0 and 65535",
                ));
            }
            k
        }
        None => existing.persistent_keepalive,
    };

    let now_dt = db::now_utc();
    let expires_at = match req.expires_at {
        None => existing.expires_at.clone(),
        Some(None) => None,
        Some(Some(raw)) => Some(peer_expiry::parse_future_expires_at(&raw, now_dt)?),
    };

    let enabled = req.enabled.unwrap_or(existing.enabled);
    if req.enabled == Some(true) && peer_expiry::is_peer_expired(expires_at.as_deref(), now_dt) {
        return Err(AppError::validation(
            "Cannot enable an expired peer unless expires_at is cleared or extended into the future",
        ));
    }

    let iface = db::get_interface(&state.db).await?;
    let disabling = existing.enabled && !enabled;
    if disabling && iface.configured {
        if let Err(err) = peer_traffic::sync_peer_traffic_counters(
            &state.db,
            state.wg.as_ref(),
            &iface.name,
        )
        .await
        {
            tracing::warn!(
                error = %err,
                interface = %iface.name,
                "Failed to snapshot peer traffic counters prior to disabling peer"
            );
        }
    }

    let now = db::format_utc(now_dt);
    if enabled {
        sqlx::query(
            "UPDATE peers SET alias = ?, remark = ?, client_allowed_ips = ?, persistent_keepalive = ?, enabled = ?, expires_at = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&alias)
        .bind(&remark)
        .bind(&client_allowed_ips)
        .bind(persistent_keepalive)
        .bind(enabled)
        .bind(&expires_at)
        .bind(&now)
        .bind(&id)
        .execute(&state.db)
        .await?;
    } else {
        sqlx::query(
            "UPDATE peers SET alias = ?, remark = ?, client_allowed_ips = ?, persistent_keepalive = ?, enabled = ?, expires_at = ?, last_kernel_rx_bytes = 0, last_kernel_tx_bytes = 0, updated_at = ? WHERE id = ?",
        )
        .bind(&alias)
        .bind(&remark)
        .bind(&client_allowed_ips)
        .bind(persistent_keepalive)
        .bind(enabled)
        .bind(&expires_at)
        .bind(&now)
        .bind(&id)
        .execute(&state.db)
        .await?;
    }

    let updated = db::get_peer_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("Peer not found"))?;

    if iface.configured {
        let enabled_peers = db::list_enabled_peers(&state.db).await?;
        let rendered = config_render::render_server_config(&iface, &enabled_peers, false);
        if updated.enabled {
            let spec = WgPeerSpec {
                public_key: updated.public_key.clone(),
                preshared_key: updated.preshared_key.clone(),
                tunnel_ip: updated.tunnel_ip.clone(),
                persistent_keepalive: updated.persistent_keepalive as u16,
            };
            state.wg.upsert_peer(&iface.name, &spec, &rendered).await?;
        } else {
            state
                .wg
                .remove_peer(&iface.name, &updated.public_key, &rendered)
                .await?;
        }
        let _ = peers_to_wg_specs(&enabled_peers);
    }
    firewall::sync_firewall_from_db(&state.db, state.firewall.as_ref()).await?;

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "peer.update",
        &format!("{} ({})", updated.alias, updated.tunnel_ip),
        serde_json::json!({
            "enabled": updated.enabled,
            "persistent_keepalive": updated.persistent_keepalive,
            "client_allowed_ips": updated.client_allowed_ips,
            "expires_at": updated.expires_at,
        }),
    )
    .await?;

    let runtime_map = if iface.configured {
        state.wg.peer_stats(&iface.name).await?
    } else {
        Default::default()
    };
    let dto = build_peer_with_runtime(
        &updated,
        runtime_map.get(&updated.public_key),
        db::now_utc().timestamp(),
    );
    Ok(Json(dto))
}

#[derive(Deserialize, Default)]
pub struct RotateKeysRequest {
    pub enable_preshared_key: Option<bool>,
}

pub async fn rotate_keys(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<PeerProvisioningResponse>, AppError> {
    let req: RotateKeysRequest = if body.is_empty() {
        RotateKeysRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| AppError::validation("Invalid JSON body for rotate-keys"))?
    };

    let iface = db::get_interface(&state.db).await?;
    if !iface.configured {
        return Err(AppError::interface_not_configured(StatusCode::CONFLICT));
    }
    let server_pub = iface
        .public_key
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::interface_not_configured(StatusCode::CONFLICT))?;

    let existing = db::get_peer_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("Peer not found"))?;

    let use_psk = req
        .enable_preshared_key
        .unwrap_or_else(|| existing.preshared_key.as_ref().is_some_and(|p| !p.is_empty()));

    if let Err(err) = peer_traffic::sync_peer_traffic_counters(
        &state.db,
        state.wg.as_ref(),
        &iface.name,
    )
    .await
    {
        tracing::warn!(
            error = %err,
            interface = %iface.name,
            "Failed to snapshot peer traffic counters prior to key rotation"
        );
    }

    // Generated in memory ONLY; private_key is NEVER persisted or logged.
    let new_kp = crypto::generate_x25519_keypair();
    let new_psk = if use_psk {
        Some(crypto::generate_preshared_key())
    } else {
        None
    };

    let now = db::now_utc_iso();
    sqlx::query(
        "UPDATE peers SET public_key = ?, preshared_key = ?, last_kernel_rx_bytes = 0, last_kernel_tx_bytes = 0, updated_at = ? WHERE id = ?",
    )
    .bind(&new_kp.public_key)
    .bind(&new_psk)
    .bind(&now)
    .bind(&id)
    .execute(&state.db)
    .await?;

    let updated = db::get_peer_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("Peer not found"))?;

    let enabled_peers = db::list_enabled_peers(&state.db).await?;
    let rendered = config_render::render_server_config(&iface, &enabled_peers, false);

    // Hot-swap peer: remove old public key, add new if enabled
    state
        .wg
        .remove_peer(&iface.name, &existing.public_key, &rendered)
        .await?;
    if updated.enabled {
        let spec = WgPeerSpec {
            public_key: updated.public_key.clone(),
            preshared_key: updated.preshared_key.clone(),
            tunnel_ip: updated.tunnel_ip.clone(),
            persistent_keepalive: updated.persistent_keepalive as u16,
        };
        state.wg.upsert_peer(&iface.name, &spec, &rendered).await?;
    }

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "peer.rotate_keys",
        &format!("{} ({})", updated.alias, updated.tunnel_ip),
        serde_json::json!({ "has_preshared_key": use_psk }),
    )
    .await?;

    let client_config = config_render::render_client_config(&ClientConfigParams {
        client_private_key: &new_kp.private_key,
        tunnel_ip: &updated.tunnel_ip,
        dns: &iface.dns,
        mtu: iface.mtu,
        server_public_key: server_pub,
        preshared_key: updated.preshared_key.as_deref(),
        endpoint: &iface.endpoint,
        listen_port: iface.listen_port,
        client_allowed_ips: &updated.client_allowed_ips,
        persistent_keepalive: updated.persistent_keepalive,
    });

    let dto = build_peer_with_runtime(&updated, None, db::now_utc().timestamp());
    Ok(Json(PeerProvisioningResponse {
        peer: dto,
        provisioning: ProvisioningDto {
            one_time_warning: ONE_TIME_WARNING,
            client_config,
        },
    }))
}

pub async fn delete_peer(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> Result<StatusCode, AppError> {
    let existing = db::get_peer_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("Peer not found"))?;

    sqlx::query("DELETE FROM peers WHERE id = ?")
        .bind(&id)
        .execute(&state.db)
        .await?;

    let iface = db::get_interface(&state.db).await?;
    if iface.configured {
        let enabled_peers = db::list_enabled_peers(&state.db).await?;
        let rendered = config_render::render_server_config(&iface, &enabled_peers, false);
        state
            .wg
            .remove_peer(&iface.name, &existing.public_key, &rendered)
            .await?;
    }
    firewall::sync_firewall_from_db(&state.db, state.firewall.as_ref()).await?;

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "peer.delete",
        &format!("{} ({})", existing.alias, existing.tunnel_ip),
        serde_json::json!({}),
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}
