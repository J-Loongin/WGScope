use aya::{
    Ebpf,
    maps::HashMap as EbpfHashMap,
    programs::{SchedClassifier, TcAttachType, tc},
};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use wgscope_common::{RawFlowKey, RawFlowValue};

use crate::{
    error::AppError,
    flow::{FlowCollector, FlowCollectorStatus, RawFlowDelta},
};

const IDLE_EVICT_NS: u64 = 60_000_000_000;

struct EbpfState {
    bpf: Option<Ebpf>,
    attached: bool,
    interface: String,
    prev_totals: HashMap<RawFlowKey, (u64, u64)>,
    active_map_entries: usize,
    last_error: Option<String>,
}

impl Default for EbpfState {
    fn default() -> Self {
        Self {
            bpf: None,
            attached: false,
            interface: "wg0".to_string(),
            prev_totals: HashMap::new(),
            active_map_entries: 0,
            last_error: None,
        }
    }
}

pub struct EbpfFlowCollector {
    state: Mutex<EbpfState>,
}

impl EbpfFlowCollector {
    pub fn new(interface: impl Into<String>) -> Self {
        Self {
            state: Mutex::new(EbpfState {
                interface: interface.into(),
                ..Default::default()
            }),
        }
    }
}

fn monotonic_now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    } else {
        0
    }
}

fn wall_now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

fn attach_inner(ifname: &str) -> Result<Ebpf, AppError> {
    let mut bpf = Ebpf::load(aya::include_bytes_aligned!("../../assets/wgscope-ebpf.o"))
        .map_err(|e| AppError::internal(format!("Failed to load eBPF object: {e}")))?;

    let c_ifname =
        CString::new(ifname).map_err(|_| AppError::validation("Invalid interface name"))?;

    if let Err(err) = tc::qdisc_add_clsact(c_ifname.as_c_str()) {
        let already_exists = match &err {
            tc::TcError::AlreadyAttached => true,
            tc::TcError::NetlinkError(nl) => nl.raw_os_error() == Some(libc::EEXIST),
            tc::TcError::IoError(io_err) => io_err.kind() == std::io::ErrorKind::AlreadyExists,
            _ => false,
        };
        if !already_exists {
            tracing::warn!(
                error = %err,
                interface = %ifname,
                "qdisc_add_clsact returned non-EEXIST error; continuing attach"
            );
        }
    }

    let ingress: &mut SchedClassifier = bpf
        .program_mut("wgscope_ingress")
        .ok_or_else(|| AppError::internal("Missing wgscope_ingress program in eBPF object"))?
        .try_into()
        .map_err(|e| AppError::internal(format!("Invalid wgscope_ingress program type: {e}")))?;
    ingress
        .load()
        .map_err(|e| AppError::internal(format!("Failed to load wgscope_ingress: {e}")))?;
    ingress
        .attach(c_ifname.as_c_str(), TcAttachType::Ingress)
        .map_err(|e| AppError::internal(format!("Failed to attach wgscope_ingress: {e}")))?;

    let egress: &mut SchedClassifier = bpf
        .program_mut("wgscope_egress")
        .ok_or_else(|| AppError::internal("Missing wgscope_egress program in eBPF object"))?
        .try_into()
        .map_err(|e| AppError::internal(format!("Invalid wgscope_egress program type: {e}")))?;
    egress
        .load()
        .map_err(|e| AppError::internal(format!("Failed to load wgscope_egress: {e}")))?;
    egress
        .attach(c_ifname.as_c_str(), TcAttachType::Egress)
        .map_err(|e| AppError::internal(format!("Failed to attach wgscope_egress: {e}")))?;

    Ok(bpf)
}

impl FlowCollector for EbpfFlowCollector {
    fn attach(&self, ifname: &str) -> Result<(), AppError> {
        let mut state = self.state.lock().unwrap();
        // Drop previous Ebpf instance first so old TC links are cleanly detached.
        state.bpf = None;
        state.attached = false;
        state.prev_totals.clear();
        state.active_map_entries = 0;
        state.interface = ifname.to_string();

        match attach_inner(ifname) {
            Ok(bpf) => {
                state.bpf = Some(bpf);
                state.attached = true;
                state.last_error = None;
                Ok(())
            }
            Err(err) => {
                state.last_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    fn detach(&self) -> Result<(), AppError> {
        let mut state = self.state.lock().unwrap();
        state.bpf = None;
        state.attached = false;
        state.prev_totals.clear();
        state.active_map_entries = 0;
        Ok(())
    }

    fn drain_deltas(&self) -> Result<Vec<RawFlowDelta>, AppError> {
        let mut state = self.state.lock().unwrap();
        let EbpfState {
            bpf,
            attached,
            prev_totals,
            active_map_entries,
            last_error,
            ..
        } = &mut *state;

        let Some(bpf_obj) = bpf.as_mut() else {
            return Ok(Vec::new());
        };
        if !*attached {
            return Ok(Vec::new());
        }

        let map = bpf_obj
            .map_mut("FLOW_STATS")
            .ok_or_else(|| AppError::internal("FLOW_STATS map missing from eBPF object"))?;
        let mut flow_map: EbpfHashMap<_, RawFlowKey, RawFlowValue> =
            EbpfHashMap::try_from(map).map_err(|e| {
                let err = AppError::internal(format!("Failed to open FLOW_STATS map: {e}"));
                *last_error = Some(err.to_string());
                err
            })?;

        let mono_now = monotonic_now_ns();
        let wall_now = wall_now_ns();

        let entries: Vec<(RawFlowKey, RawFlowValue)> =
            flow_map.iter().filter_map(Result::ok).collect();

        let mut deltas = Vec::new();
        let mut seen_keys = HashSet::with_capacity(entries.len());
        let mut stale_keys = Vec::new();

        for (key, val) in &entries {
            seen_keys.insert(*key);

            let (prev_bytes, prev_packets) = prev_totals.get(key).copied().unwrap_or((0, 0));
            let (delta_bytes, delta_packets) =
                if val.bytes >= prev_bytes && val.packets >= prev_packets {
                    (val.bytes - prev_bytes, val.packets - prev_packets)
                } else {
                    // Key was LRU-evicted and reinserted since last drain
                    (val.bytes, val.packets)
                };

            prev_totals.insert(*key, (val.bytes, val.packets));

            if delta_bytes > 0 || delta_packets > 0 {
                let first_epoch_ns =
                    wall_now.saturating_sub(mono_now.saturating_sub(val.first_seen_ns));
                let last_epoch_ns =
                    wall_now.saturating_sub(mono_now.saturating_sub(val.last_seen_ns));
                deltas.push(RawFlowDelta {
                    src_ip: key.src_ip,
                    dst_ip: key.dst_ip,
                    src_port: key.src_port,
                    dst_port: key.dst_port,
                    proto: key.proto,
                    direction: key.direction,
                    delta_bytes,
                    delta_packets,
                    first_seen_ns: first_epoch_ns,
                    last_seen_ns: last_epoch_ns,
                });
            }

            if mono_now > 0 && mono_now.saturating_sub(val.last_seen_ns) > IDLE_EVICT_NS {
                stale_keys.push(*key);
            }
        }

        // Remove LRU-evicted entries from userspace cache
        prev_totals.retain(|k, _| seen_keys.contains(k));

        let mut removed = 0usize;
        for stale in &stale_keys {
            if flow_map.remove(stale).is_ok() {
                removed += 1;
            }
            prev_totals.remove(stale);
        }

        *active_map_entries = entries.len().saturating_sub(removed);
        *last_error = None;
        Ok(deltas)
    }

    fn status(&self) -> FlowCollectorStatus {
        let state = self.state.lock().unwrap();
        FlowCollectorStatus {
            mode: "ebpf",
            attached: state.attached,
            interface: state.interface.clone(),
            active_map_entries: state.active_map_entries,
            last_error: state.last_error.clone(),
        }
    }
}
