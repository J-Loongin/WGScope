#[cfg(target_os = "linux")]
pub mod linux;
pub mod mock;

use async_trait::async_trait;
use std::collections::HashMap;

use crate::error::AppError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterfaceLinkState {
    Up,
    Down,
    Unconfigured,
}

impl InterfaceLinkState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
            Self::Unconfigured => "unconfigured",
        }
    }
}

#[derive(Debug, Clone)]
pub struct WgPeerSpec {
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub tunnel_ip: String,
    pub routed_subnets: Vec<String>,
    pub persistent_keepalive: u16,
}

#[derive(Debug, Clone)]
pub struct WgInterfaceSpec {
    pub name: String,
    pub address_cidr: String,
    pub listen_port: u16,
    pub private_key: String,
    pub mtu: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgPeerRateLimit {
    pub tunnel_ip: String,
    pub down_kbps: Option<u32>,
    pub up_kbps: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct PeerRuntimeStats {
    pub endpoint: Option<String>,
    pub last_handshake_epoch_secs: Option<i64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[async_trait]
pub trait WireGuardDriver: Send + Sync {
    async fn interface_state(&self, ifname: &str) -> Result<InterfaceLinkState, AppError>;

    async fn rebuild_interface(
        &self,
        iface: &WgInterfaceSpec,
        enabled_peers: &[WgPeerSpec],
        rendered_conf: &str,
    ) -> Result<(), AppError>;

    async fn update_interface(
        &self,
        iface: &WgInterfaceSpec,
        enabled_peers: &[WgPeerSpec],
        rendered_conf: &str,
    ) -> Result<(), AppError>;

    async fn upsert_peer(
        &self,
        ifname: &str,
        peer: &WgPeerSpec,
        rendered_conf: &str,
    ) -> Result<(), AppError>;

    async fn remove_peer(
        &self,
        ifname: &str,
        public_key: &str,
        rendered_conf: &str,
    ) -> Result<(), AppError>;

    async fn sync_routes(&self, ifname: &str, subnets: &[String]) -> Result<(), AppError>;

    async fn sync_rate_limits(
        &self,
        ifname: &str,
        limits: &[WgPeerRateLimit],
    ) -> Result<(), AppError>;

    async fn peer_stats(
        &self,
        ifname: &str,
    ) -> Result<HashMap<String, PeerRuntimeStats>, AppError>;
}
