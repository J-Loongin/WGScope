use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::Mutex;

use crate::error::AppError;
use crate::wg::{
    InterfaceLinkState, PeerRuntimeStats, WgInterfaceSpec, WgPeerRateLimit, WgPeerSpec,
    WireGuardDriver,
};

#[derive(Debug, Default)]
struct MockState {
    configured: bool,
    up: bool,
    listen_port: u16,
    address_cidr: String,
    peers: HashMap<String, WgPeerSpec>,
    routes: Vec<String>,
    rate_limits: Vec<WgPeerRateLimit>,
    stats: HashMap<String, PeerRuntimeStats>,
    last_conf: String,
}

#[derive(Debug, Default)]
pub struct MockWireGuardDriver {
    state: Mutex<MockState>,
}

impl MockWireGuardDriver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn last_written_conf(&self) -> String {
        self.state.lock().unwrap().last_conf.clone()
    }

    pub fn active_peer_keys(&self) -> Vec<String> {
        self.state.lock().unwrap().peers.keys().cloned().collect()
    }

    pub fn active_routes(&self) -> Vec<String> {
        self.state.lock().unwrap().routes.clone()
    }

    pub fn active_rate_limits(&self) -> Vec<WgPeerRateLimit> {
        self.state.lock().unwrap().rate_limits.clone()
    }

    pub fn peer_spec(&self, public_key: &str) -> Option<WgPeerSpec> {
        self.state.lock().unwrap().peers.get(public_key).cloned()
    }

    pub fn set_mock_peer_stats(&self, public_key: &str, stats: PeerRuntimeStats) {
        self.state
            .lock()
            .unwrap()
            .stats
            .insert(public_key.to_string(), stats);
    }

    pub fn set_interface_down(&self) {
        let mut state = self.state.lock().unwrap();
        state.up = false;
        state.peers.clear();
        state.routes.clear();
        state.rate_limits.clear();
        state.stats.clear();
    }
}

#[async_trait]
impl WireGuardDriver for MockWireGuardDriver {
    async fn interface_state(&self, _ifname: &str) -> Result<InterfaceLinkState, AppError> {
        let state = self.state.lock().unwrap();
        if !state.configured {
            Ok(InterfaceLinkState::Unconfigured)
        } else if state.up {
            Ok(InterfaceLinkState::Up)
        } else {
            Ok(InterfaceLinkState::Down)
        }
    }

    async fn rebuild_interface(
        &self,
        iface: &WgInterfaceSpec,
        enabled_peers: &[WgPeerSpec],
        rendered_conf: &str,
    ) -> Result<(), AppError> {
        let mut state = self.state.lock().unwrap();
        state.configured = true;
        state.up = true;
        state.listen_port = iface.listen_port;
        state.address_cidr = iface.address_cidr.clone();
        state.peers.clear();
        state.stats.clear();
        for peer in enabled_peers {
            state.peers.insert(peer.public_key.clone(), peer.clone());
        }
        state.last_conf = rendered_conf.to_string();
        Ok(())
    }

    async fn update_interface(
        &self,
        iface: &WgInterfaceSpec,
        enabled_peers: &[WgPeerSpec],
        rendered_conf: &str,
    ) -> Result<(), AppError> {
        let mut state = self.state.lock().unwrap();
        state.configured = true;
        state.up = true;
        state.listen_port = iface.listen_port;
        state.address_cidr = iface.address_cidr.clone();
        state.peers.clear();
        for peer in enabled_peers {
            state.peers.insert(peer.public_key.clone(), peer.clone());
        }
        state.last_conf = rendered_conf.to_string();
        Ok(())
    }

    async fn upsert_peer(
        &self,
        _ifname: &str,
        peer: &WgPeerSpec,
        rendered_conf: &str,
    ) -> Result<(), AppError> {
        let mut state = self.state.lock().unwrap();
        state.peers.insert(peer.public_key.clone(), peer.clone());
        state.last_conf = rendered_conf.to_string();
        Ok(())
    }

    async fn remove_peer(
        &self,
        _ifname: &str,
        public_key: &str,
        rendered_conf: &str,
    ) -> Result<(), AppError> {
        let mut state = self.state.lock().unwrap();
        state.peers.remove(public_key);
        state.stats.remove(public_key);
        state.last_conf = rendered_conf.to_string();
        Ok(())
    }

    async fn sync_routes(&self, _ifname: &str, subnets: &[String]) -> Result<(), AppError> {
        let mut state = self.state.lock().unwrap();
        state.routes = subnets.to_vec();
        Ok(())
    }

    async fn sync_rate_limits(
        &self,
        _ifname: &str,
        limits: &[WgPeerRateLimit],
    ) -> Result<(), AppError> {
        let mut state = self.state.lock().unwrap();
        state.rate_limits = limits.to_vec();
        Ok(())
    }

    async fn peer_stats(
        &self,
        _ifname: &str,
    ) -> Result<HashMap<String, PeerRuntimeStats>, AppError> {
        let state = self.state.lock().unwrap();
        Ok(state.stats.clone())
    }
}
