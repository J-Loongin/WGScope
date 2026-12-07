#![no_std]

/// 5-tuple + direction key shared between the eBPF TC classifier and `wgscoped`.
///
/// IPv4 addresses and TCP/UDP ports are stored in host byte order (`u32::from_be_bytes`,
/// `u16::from_be_bytes`). `_pad` must always be zero-initialized so hash lookups match.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RawFlowKey {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub direction: u8,
    pub _pad: u16,
}

/// Cumulative flow counters stored in the eBPF LRU hash map.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawFlowValue {
    pub bytes: u64,
    pub packets: u64,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for RawFlowKey {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for RawFlowValue {}
