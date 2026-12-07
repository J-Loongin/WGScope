use axum::{Json, extract::State, http::StatusCode};
use serde::{Deserialize, Serialize};

use crate::{
    auth::AuthUser,
    config_render, crypto, db,
    error::AppError,
    firewall, ipam, peer_traffic,
    state::AppState,
    wg::{InterfaceLinkState, WgInterfaceSpec, WgPeerSpec},
};

#[derive(Serialize)]
pub struct InterfaceResponse {
    pub configured: bool,
    pub name: String,
    pub state: &'static str,
    pub listen_port: i64,
    pub endpoint: String,
    pub address_cidr: String,
    pub dns: String,
    pub mtu: i64,
    pub public_key: Option<String>,
    pub nft_isolate_clients: bool,
    pub nft_active: bool,
    pub nat_enabled: bool,
    pub nat_egress_interface: String,
    pub detected_egress_interface: Option<String>,
    pub available_egress_interfaces: Vec<String>,
    pub nat_active: bool,
    pub ip_forward_enabled: bool,
    pub active_routed_subnets: Vec<String>,
    pub updated_at: Option<String>,
}

async fn build_interface_response(
    state: &AppState,
    iface: db::WgInterfaceRow,
) -> Result<InterfaceResponse, AppError> {
    let nft_active = state.firewall.is_isolation_active().await?;
    let nat_active = state.firewall.is_nat_active().await?;
    let ip_forward_enabled = state.firewall.is_ip_forward_enabled().await?;
    let (detected_egress_interface, available_egress_interfaces) =
        state.firewall.detect_egress_interfaces().await?;
    let enabled_peers = db::list_enabled_peers(&state.db).await?;
    let active_routed_subnets = db::collect_active_routed_subnets(&enabled_peers);

    if !iface.configured {
        return Ok(InterfaceResponse {
            configured: false,
            name: iface.name,
            state: "unconfigured",
            listen_port: 51820,
            endpoint: String::new(),
            address_cidr: "10.88.0.1/24".to_string(),
            dns: String::new(),
            mtu: 1420,
            public_key: None,
            nft_isolate_clients: iface.nft_isolate_clients,
            nft_active,
            nat_enabled: iface.nat_enabled,
            nat_egress_interface: iface.nat_egress_interface,
            detected_egress_interface,
            available_egress_interfaces,
            nat_active,
            ip_forward_enabled,
            active_routed_subnets,
            updated_at: None,
        });
    }

    let link_state = state.wg.interface_state(&iface.name).await?;
    Ok(InterfaceResponse {
        configured: true,
        name: iface.name,
        state: link_state.as_str(),
        listen_port: iface.listen_port,
        endpoint: iface.endpoint,
        address_cidr: iface.address_cidr,
        dns: iface.dns,
        mtu: iface.mtu,
        public_key: iface.public_key,
        nft_isolate_clients: iface.nft_isolate_clients,
        nft_active,
        nat_enabled: iface.nat_enabled,
        nat_egress_interface: iface.nat_egress_interface,
        detected_egress_interface,
        available_egress_interfaces,
        nat_active,
        ip_forward_enabled,
        active_routed_subnets,
        updated_at: iface.updated_at,
    })
}

pub async fn get_interface(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> Result<Json<InterfaceResponse>, AppError> {
    let iface = db::get_interface(&state.db).await?;
    Ok(Json(build_interface_response(&state, iface).await?))
}

#[derive(Deserialize)]
pub struct UpdateInterfaceRequest {
    pub listen_port: i64,
    pub endpoint: String,
    pub address_cidr: String,
    pub dns: String,
    pub mtu: i64,
    pub nft_isolate_clients: bool,
    pub nat_enabled: Option<bool>,
    pub nat_egress_interface: Option<String>,
    pub enable_ip_forward: Option<bool>,
}

fn validate_interface_params(
    listen_port: i64,
    address_cidr: &str,
    mtu: i64,
) -> Result<(u16, String, u16), AppError> {
    if !(1..=65535).contains(&listen_port) {
        return Err(AppError::validation(
            "listen_port must be between 1 and 65535",
        ));
    }
    let parsed_cidr = ipam::parse_interface_cidr(address_cidr)?;
    if !(576..=9000).contains(&mtu) {
        return Err(AppError::validation("mtu must be between 576 and 9000"));
    }
    Ok((listen_port as u16, parsed_cidr.to_string(), mtu as u16))
}

pub fn peers_to_wg_specs(peers: &[db::PeerRow]) -> Vec<WgPeerSpec> {
    peers
        .iter()
        .filter(|p| p.enabled)
        .map(|p| WgPeerSpec {
            public_key: p.public_key.clone(),
            preshared_key: p.preshared_key.clone(),
            tunnel_ip: p.tunnel_ip.clone(),
            routed_subnets: ipam::parse_routed_subnets_csv(&p.routed_subnets),
            persistent_keepalive: p.persistent_keepalive.clamp(0, 65535) as u16,
        })
        .collect()
}

pub async fn update_interface(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<UpdateInterfaceRequest>,
) -> Result<Json<InterfaceResponse>, AppError> {
    let current = db::get_interface(&state.db).await?;
    if !current.configured {
        return Err(AppError::interface_not_configured(StatusCode::NOT_FOUND));
    }

    let (port, normalized_cidr, mtu) =
        validate_interface_params(req.listen_port, &req.address_cidr, req.mtu)?;
    let endpoint = req.endpoint.trim().to_string();
    let dns = req.dns.trim().to_string();
    let nat_enabled = req.nat_enabled.unwrap_or(current.nat_enabled);
    let nat_egress_interface = match req.nat_egress_interface {
        Some(raw) => ipam::validate_linux_ifname(&raw)?,
        None => current.nat_egress_interface.clone(),
    };
    let now = db::now_utc_iso();

    if let Some(forward_val) = req.enable_ip_forward {
        state.firewall.set_ip_forward(forward_val).await?;
    }

    sqlx::query(
        "UPDATE wg_interface
         SET listen_port = ?, endpoint = ?, address_cidr = ?, dns = ?, mtu = ?,
             nft_isolate_clients = ?, nat_enabled = ?, nat_egress_interface = ?, updated_at = ?
         WHERE id = 1",
    )
    .bind(port as i64)
    .bind(&endpoint)
    .bind(&normalized_cidr)
    .bind(&dns)
    .bind(mtu as i64)
    .bind(req.nft_isolate_clients)
    .bind(nat_enabled)
    .bind(&nat_egress_interface)
    .bind(&now)
    .execute(&state.db)
    .await?;

    let updated = db::get_interface(&state.db).await?;
    let enabled_peers = db::list_enabled_peers(&state.db).await?;
    let rendered = config_render::render_server_config(&updated, &enabled_peers, false);
    let iface_spec = WgInterfaceSpec {
        name: updated.name.clone(),
        address_cidr: updated.address_cidr.clone(),
        listen_port: port,
        private_key: updated.private_key.clone(),
        mtu,
    };
    let peer_specs = peers_to_wg_specs(&enabled_peers);

    state
        .wg
        .update_interface(&iface_spec, &peer_specs, &rendered)
        .await?;
    let active_subnets = db::collect_active_routed_subnets(&enabled_peers);
    state.wg.sync_routes(&updated.name, &active_subnets).await?;
    let active_limits = crate::routes::peers::collect_active_rate_limits(&enabled_peers);
    state.wg.sync_rate_limits(&updated.name, &active_limits).await?;
    firewall::sync_firewall_from_db(&state.db, state.firewall.as_ref()).await?;

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "interface.update",
        &updated.name,
        serde_json::json!({
            "listen_port": port,
            "endpoint": endpoint,
            "address_cidr": normalized_cidr,
            "mtu": mtu,
            "nft_isolate_clients": updated.nft_isolate_clients,
            "nat_enabled": updated.nat_enabled,
            "nat_egress_interface": updated.nat_egress_interface,
        }),
    )
    .await?;

    Ok(Json(build_interface_response(&state, updated).await?))
}

#[derive(Deserialize)]
pub struct RebuildInterfaceRequest {
    pub address_cidr: String,
    pub listen_port: i64,
    pub endpoint: String,
    #[serde(default)]
    pub dns: String,
    #[serde(default = "default_mtu")]
    pub mtu: i64,
    #[serde(default = "default_true")]
    pub nft_isolate_clients: bool,
    pub nat_enabled: Option<bool>,
    pub nat_egress_interface: Option<String>,
    pub enable_ip_forward: Option<bool>,
    #[serde(default)]
    pub regenerate_server_key: bool,
}

fn default_mtu() -> i64 {
    1420
}

fn default_true() -> bool {
    true
}

pub async fn rebuild_interface(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<RebuildInterfaceRequest>,
) -> Result<Json<InterfaceResponse>, AppError> {
    let (port, normalized_cidr, mtu) =
        validate_interface_params(req.listen_port, &req.address_cidr, req.mtu)?;
    let endpoint = req.endpoint.trim().to_string();
    let dns = req.dns.trim().to_string();

    let current = db::get_interface(&state.db).await?;
    if current.configured {
        if let Err(err) = peer_traffic::sync_peer_traffic_counters(
            &state.db,
            state.wg.as_ref(),
            &current.name,
        )
        .await
        {
            tracing::warn!(
                error = %err,
                interface = %current.name,
                "Failed to snapshot peer traffic counters prior to interface rebuild"
            );
        }
        sqlx::query("UPDATE peers SET last_kernel_rx_bytes = 0, last_kernel_tx_bytes = 0")
            .execute(&state.db)
            .await?;
    }

    let need_new_key =
        !current.configured || current.private_key.is_empty() || req.regenerate_server_key;

    let (private_key, public_key) = if need_new_key {
        let kp = crypto::generate_x25519_keypair();
        (kp.private_key, kp.public_key)
    } else {
        let pub_key = current.public_key.clone().unwrap_or_default();
        (current.private_key.clone(), pub_key)
    };

    let nat_enabled = req.nat_enabled.unwrap_or(current.nat_enabled);
    let nat_egress_interface = match req.nat_egress_interface {
        Some(raw) => ipam::validate_linux_ifname(&raw)?,
        None => current.nat_egress_interface.clone(),
    };
    if let Some(forward_val) = req.enable_ip_forward {
        state.firewall.set_ip_forward(forward_val).await?;
    }

    let now = db::now_utc_iso();
    sqlx::query(
        "UPDATE wg_interface SET configured = 1, listen_port = ?, endpoint = ?, address_cidr = ?, dns = ?, mtu = ?, private_key = ?, public_key = ?, nft_isolate_clients = ?, nat_enabled = ?, nat_egress_interface = ?, updated_at = ? WHERE id = 1",
    )
    .bind(port as i64)
    .bind(&endpoint)
    .bind(&normalized_cidr)
    .bind(&dns)
    .bind(mtu as i64)
    .bind(&private_key)
    .bind(&public_key)
    .bind(req.nft_isolate_clients)
    .bind(nat_enabled)
    .bind(&nat_egress_interface)
    .bind(&now)
    .execute(&state.db)
    .await?;

    let updated = db::get_interface(&state.db).await?;
    let enabled_peers = db::list_enabled_peers(&state.db).await?;
    let rendered = config_render::render_server_config(&updated, &enabled_peers, false);
    let iface_spec = WgInterfaceSpec {
        name: updated.name.clone(),
        address_cidr: updated.address_cidr.clone(),
        listen_port: port,
        private_key: updated.private_key.clone(),
        mtu,
    };
    let peer_specs = peers_to_wg_specs(&enabled_peers);

    state
        .wg
        .rebuild_interface(&iface_spec, &peer_specs, &rendered)
        .await?;
    let active_subnets = db::collect_active_routed_subnets(&enabled_peers);
    state.wg.sync_routes(&updated.name, &active_subnets).await?;
    let active_limits = crate::routes::peers::collect_active_rate_limits(&enabled_peers);
    state.wg.sync_rate_limits(&updated.name, &active_limits).await?;
    firewall::sync_firewall_from_db(&state.db, state.firewall.as_ref()).await?;
    if let Err(err) = state.flows.attach(&updated.name) {
        tracing::warn!(error = %err, interface = %updated.name, "Failed to attach flow collector after interface rebuild");
    }

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "interface.rebuild",
        &updated.name,
        serde_json::json!({
            "listen_port": port,
            "address_cidr": normalized_cidr,
            "regenerate_server_key": need_new_key,
            "nft_isolate_clients": updated.nft_isolate_clients,
            "enabled_peers": peer_specs.len(),
        }),
    )
    .await?;

    // Verify link state is queryable (not strictly required, keeps response consistent)
    let _ = InterfaceLinkState::Up;

    Ok(Json(build_interface_response(&state, updated).await?))
}

#[derive(Serialize)]
pub struct ConfigPreviewResponse {
    pub content: String,
}

pub async fn config_preview(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> Result<Json<ConfigPreviewResponse>, AppError> {
    let iface = db::get_interface(&state.db).await?;
    if !iface.configured {
        return Err(AppError::interface_not_configured(StatusCode::NOT_FOUND));
    }
    let peers = db::list_enabled_peers(&state.db).await?;
    let content = config_render::render_server_config(&iface, &peers, true);
    Ok(Json(ConfigPreviewResponse { content }))
}
