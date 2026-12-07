use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    error::AppError,
    flow::{FlowCollector, FlowCollectorStatus, RawFlowDelta},
};

#[derive(Debug, Default)]
struct MockFlowState {
    attached: bool,
    interface: String,
    pending_deltas: Vec<RawFlowDelta>,
    server_ip: Option<u32>,
    peer_ips: Vec<u32>,
    tick: u64,
}

#[derive(Debug, Default)]
pub struct MockFlowCollector {
    state: Mutex<MockFlowState>,
}

impl MockFlowCollector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_delta(&self, delta: RawFlowDelta) {
        self.state.lock().unwrap().pending_deltas.push(delta);
    }
}

fn now_epoch_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

impl FlowCollector for MockFlowCollector {
    fn attach(&self, ifname: &str) -> Result<(), AppError> {
        let mut state = self.state.lock().unwrap();
        state.attached = true;
        state.interface = ifname.to_string();
        Ok(())
    }

    fn detach(&self) -> Result<(), AppError> {
        let mut state = self.state.lock().unwrap();
        state.attached = false;
        Ok(())
    }

    fn sync_mock_peers(&self, server_ip: Option<u32>, peer_ips: &[u32]) {
        let mut state = self.state.lock().unwrap();
        state.server_ip = server_ip;
        state.peer_ips = peer_ips.to_vec();
    }

    fn drain_deltas(&self) -> Result<Vec<RawFlowDelta>, AppError> {
        let mut state = self.state.lock().unwrap();
        let mut out = std::mem::take(&mut state.pending_deltas);

        if state.attached && !state.peer_ips.is_empty() {
            state.tick = state.tick.wrapping_add(1);
            let tick = state.tick;
            let now_ns = now_epoch_ns();
            let req_ns = now_ns.saturating_sub(1_500_000_000);
            let resp_ns = now_ns.saturating_sub(1_200_000_000);
            let server_ip = state
                .server_ip
                .unwrap_or_else(|| u32::from(Ipv4Addr::new(10, 88, 0, 1)));
            let dns_ip = u32::from(Ipv4Addr::new(1, 1, 1, 1));
            let web_ip = u32::from(Ipv4Addr::new(93, 184, 216, 34));

            for (idx, &peer_ip) in state.peer_ips.iter().take(4).enumerate() {
                let sport_base = 54000u16 + ((idx as u16) * 100) + ((tick % 20) as u16);

                // Peer -> Server SSH (TCP:22)
                out.push(RawFlowDelta {
                    src_ip: peer_ip,
                    dst_ip: server_ip,
                    src_port: sport_base,
                    dst_port: 22,
                    proto: 6,
                    direction: 0,
                    delta_bytes: 1280 + (tick % 5) * 256,
                    delta_packets: 12,
                    first_seen_ns: req_ns,
                    last_seen_ns: now_ns,
                });
                out.push(RawFlowDelta {
                    src_ip: server_ip,
                    dst_ip: peer_ip,
                    src_port: 22,
                    dst_port: sport_base,
                    proto: 6,
                    direction: 1,
                    delta_bytes: 6400 + (tick % 7) * 512,
                    delta_packets: 18,
                    first_seen_ns: resp_ns,
                    last_seen_ns: now_ns,
                });

                // Peer -> External HTTPS (TCP:443)
                let https_sport = sport_base + 1;
                out.push(RawFlowDelta {
                    src_ip: peer_ip,
                    dst_ip: web_ip,
                    src_port: https_sport,
                    dst_port: 443,
                    proto: 6,
                    direction: 0,
                    delta_bytes: 2048 + (tick % 4) * 512,
                    delta_packets: 14,
                    first_seen_ns: req_ns,
                    last_seen_ns: now_ns,
                });
                out.push(RawFlowDelta {
                    src_ip: web_ip,
                    dst_ip: peer_ip,
                    src_port: 443,
                    dst_port: https_sport,
                    proto: 6,
                    direction: 1,
                    delta_bytes: 16384 + (tick % 6) * 2048,
                    delta_packets: 26,
                    first_seen_ns: resp_ns,
                    last_seen_ns: now_ns,
                });

                // Peer -> DNS (UDP:53)
                let dns_sport = sport_base + 2;
                out.push(RawFlowDelta {
                    src_ip: peer_ip,
                    dst_ip: dns_ip,
                    src_port: dns_sport,
                    dst_port: 53,
                    proto: 17,
                    direction: 0,
                    delta_bytes: 96,
                    delta_packets: 1,
                    first_seen_ns: req_ns,
                    last_seen_ns: now_ns,
                });
                out.push(RawFlowDelta {
                    src_ip: dns_ip,
                    dst_ip: peer_ip,
                    src_port: 53,
                    dst_port: dns_sport,
                    proto: 17,
                    direction: 1,
                    delta_bytes: 256,
                    delta_packets: 1,
                    first_seen_ns: resp_ns,
                    last_seen_ns: now_ns,
                });
            }

            if state.peer_ips.len() >= 2 {
                let p0 = state.peer_ips[0];
                let p1 = state.peer_ips[1];
                let p2p_port = 55100 + ((tick % 10) as u16);
                out.push(RawFlowDelta {
                    src_ip: p0,
                    dst_ip: p1,
                    src_port: p2p_port,
                    dst_port: 8080,
                    proto: 6,
                    direction: 0,
                    delta_bytes: 1024,
                    delta_packets: 8,
                    first_seen_ns: req_ns,
                    last_seen_ns: now_ns,
                });
                out.push(RawFlowDelta {
                    src_ip: p1,
                    dst_ip: p0,
                    src_port: 8080,
                    dst_port: p2p_port,
                    proto: 6,
                    direction: 1,
                    delta_bytes: 4096,
                    delta_packets: 10,
                    first_seen_ns: resp_ns,
                    last_seen_ns: now_ns,
                });
            }
        }

        Ok(out)
    }

    fn status(&self) -> FlowCollectorStatus {
        let state = self.state.lock().unwrap();
        let active = if state.attached {
            state.peer_ips.len() * 6 + state.pending_deltas.len()
        } else {
            state.pending_deltas.len()
        };
        FlowCollectorStatus {
            mode: "mock",
            attached: state.attached,
            interface: if state.interface.is_empty() {
                "wg0".to_string()
            } else {
                state.interface.clone()
            },
            active_map_entries: active,
            last_error: None,
        }
    }
}
