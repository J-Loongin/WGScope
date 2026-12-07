use axum::{Json, extract::State};
use serde::Serialize;

use crate::{
    auth::AuthUser,
    db,
    error::AppError,
    routes::peers::build_peer_with_runtime,
    state::AppState,
    wg::InterfaceLinkState,
};

#[derive(Serialize)]
pub struct OverviewInterface {
    pub configured: bool,
    pub name: String,
    pub state: &'static str,
    pub listen_port: Option<i64>,
    pub endpoint: Option<String>,
    pub address_cidr: Option<String>,
    pub public_key: Option<String>,
    pub nft_isolate_clients: bool,
    pub nft_active: bool,
    pub nat_enabled: bool,
    pub nat_active: bool,
    pub ip_forward_enabled: bool,
}

#[derive(Serialize)]
pub struct OverviewStats {
    pub total_peers: usize,
    pub enabled_peers: usize,
    pub online_peers: usize,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub lifetime_rx_bytes: u64,
    pub lifetime_tx_bytes: u64,
}

#[derive(Serialize)]
pub struct OverviewResponse {
    pub interface: OverviewInterface,
    pub stats: OverviewStats,
    pub driver_mode: &'static str,
}

pub async fn get_overview(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> Result<Json<OverviewResponse>, AppError> {
    let iface = db::get_interface(&state.db).await?;
    let link_state = if iface.configured {
        state.wg.interface_state(&iface.name).await?
    } else {
        InterfaceLinkState::Unconfigured
    };
    let nft_active = state.firewall.is_isolation_active().await?;
    let nat_active = state.firewall.is_nat_active().await?;
    let ip_forward_enabled = state.firewall.is_ip_forward_enabled().await?;
    let peers = db::list_peers(&state.db).await?;
    let runtime_map = if iface.configured {
        state.wg.peer_stats(&iface.name).await?
    } else {
        Default::default()
    };

    let now_epoch = db::now_utc().timestamp();
    let total_peers = peers.len();
    let mut enabled_peers = 0usize;
    let mut online_peers = 0usize;
    let mut total_rx_bytes = 0u64;
    let mut total_tx_bytes = 0u64;
    let mut lifetime_rx_bytes = 0u64;
    let mut lifetime_tx_bytes = 0u64;

    for peer in &peers {
        if peer.enabled {
            enabled_peers += 1;
        }
        let item = build_peer_with_runtime(peer, runtime_map.get(&peer.public_key), now_epoch);
        if item.runtime.online {
            online_peers += 1;
        }
        total_rx_bytes = total_rx_bytes.saturating_add(item.runtime.rx_bytes);
        total_tx_bytes = total_tx_bytes.saturating_add(item.runtime.tx_bytes);
        lifetime_rx_bytes = lifetime_rx_bytes.saturating_add(item.lifetime_rx_bytes);
        lifetime_tx_bytes = lifetime_tx_bytes.saturating_add(item.lifetime_tx_bytes);
    }

    let overview_iface = if iface.configured {
        OverviewInterface {
            configured: true,
            name: iface.name,
            state: link_state.as_str(),
            listen_port: Some(iface.listen_port),
            endpoint: Some(iface.endpoint),
            address_cidr: Some(iface.address_cidr),
            public_key: iface.public_key,
            nft_isolate_clients: iface.nft_isolate_clients,
            nft_active,
            nat_enabled: iface.nat_enabled,
            nat_active,
            ip_forward_enabled,
        }
    } else {
        OverviewInterface {
            configured: false,
            name: iface.name,
            state: "unconfigured",
            listen_port: Some(iface.listen_port),
            endpoint: Some(iface.endpoint),
            address_cidr: Some(iface.address_cidr),
            public_key: None,
            nft_isolate_clients: iface.nft_isolate_clients,
            nft_active,
            nat_enabled: iface.nat_enabled,
            nat_active,
            ip_forward_enabled,
        }
    };

    Ok(Json(OverviewResponse {
        interface: overview_iface,
        stats: OverviewStats {
            total_peers,
            enabled_peers,
            online_peers,
            total_rx_bytes,
            total_tx_bytes,
            lifetime_rx_bytes,
            lifetime_tx_bytes,
        },
        driver_mode: state.driver_mode,
    }))
}
