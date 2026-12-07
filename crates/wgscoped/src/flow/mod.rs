pub mod aggregator;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub mod ebpf;
pub mod mock;
pub mod service;

use serde::Serialize;
use std::sync::Mutex;

use crate::error::AppError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFlowDelta {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub direction: u8,
    pub delta_bytes: u64,
    pub delta_packets: u64,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowCollectorStatus {
    pub mode: &'static str,
    pub attached: bool,
    pub interface: String,
    pub active_map_entries: usize,
    pub last_error: Option<String>,
}

pub trait FlowCollector: Send + Sync {
    fn attach(&self, ifname: &str) -> Result<(), AppError>;
    fn detach(&self) -> Result<(), AppError>;
    fn drain_deltas(&self) -> Result<Vec<RawFlowDelta>, AppError>;
    fn status(&self) -> FlowCollectorStatus;

    fn sync_mock_peers(&self, _server_ip: Option<u32>, _peer_ips: &[u32]) {}
}

/// Collector used on Linux builds compiled without the `ebpf` feature and without `--mock`.
#[derive(Debug)]
pub struct UnavailableFlowCollector {
    interface: Mutex<String>,
    reason: String,
}

impl UnavailableFlowCollector {
    pub fn new(interface: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            interface: Mutex::new(interface.into()),
            reason: reason.into(),
        }
    }
}

impl FlowCollector for UnavailableFlowCollector {
    fn attach(&self, ifname: &str) -> Result<(), AppError> {
        *self.interface.lock().unwrap() = ifname.to_string();
        Ok(())
    }

    fn detach(&self) -> Result<(), AppError> {
        Ok(())
    }

    fn drain_deltas(&self) -> Result<Vec<RawFlowDelta>, AppError> {
        Ok(Vec::new())
    }

    fn status(&self) -> FlowCollectorStatus {
        FlowCollectorStatus {
            mode: "unavailable",
            attached: false,
            interface: self.interface.lock().unwrap().clone(),
            active_map_entries: 0,
            last_error: Some(self.reason.clone()),
        }
    }
}
