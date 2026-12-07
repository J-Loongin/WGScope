#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::bpf_ktime_get_ns,
    macros::{classifier, map},
    maps::LruHashMap,
    programs::TcContext,
};
use wgscope_common::{RawFlowKey, RawFlowValue};

// TC_ACT_UNSPEC (-1) / TCX_NEXT (-1): pass packet to the next TC/TCX hook cleanly.
const TCX_NEXT: i32 = -1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

#[map]
static FLOW_STATS: LruHashMap<RawFlowKey, RawFlowValue> =
    LruHashMap::with_max_entries(16384, 0);

#[classifier]
pub fn wgscope_ingress(ctx: TcContext) -> i32 {
    handle_packet(&ctx, 0).unwrap_or(TCX_NEXT)
}

#[classifier]
pub fn wgscope_egress(ctx: TcContext) -> i32 {
    handle_packet(&ctx, 1).unwrap_or(TCX_NEXT)
}

#[inline(always)]
fn handle_packet(ctx: &TcContext, direction: u8) -> Result<i32, ()> {
    // WireGuard wg0 is a pure Layer-3 TUN interface — NO Ethernet header at offset 0.
    let ver_ihl: u8 = ctx.load(0).map_err(|_| ())?;
    let version = ver_ihl >> 4;
    let ihl = ver_ihl & 0x0f;
    if version != 4 || ihl < 5 {
        return Ok(TCX_NEXT);
    }

    let total_len_bytes: [u8; 2] = ctx.load(2).map_err(|_| ())?;
    let total_len = u16::from_be_bytes(total_len_bytes);
    let ip_hdr_len = (ihl as u16) * 4;
    if total_len < ip_hdr_len {
        return Ok(TCX_NEXT);
    }

    let frag_bytes: [u8; 2] = ctx.load(6).map_err(|_| ())?;
    let frag_offset = u16::from_be_bytes(frag_bytes) & 0x1fff;

    let proto: u8 = ctx.load(9).map_err(|_| ())?;
    let src_ip = u32::from_be_bytes(ctx.load::<[u8; 4]>(12).map_err(|_| ())?);
    let dst_ip = u32::from_be_bytes(ctx.load::<[u8; 4]>(16).map_err(|_| ())?);

    let (src_port, dst_port) = if frag_offset == 0 && (proto == IPPROTO_TCP || proto == IPPROTO_UDP)
    {
        let l4_offset = (ihl as usize) * 4;
        let sp = u16::from_be_bytes(ctx.load::<[u8; 2]>(l4_offset).map_err(|_| ())?);
        let dp = u16::from_be_bytes(ctx.load::<[u8; 2]>(l4_offset + 2).map_err(|_| ())?);
        (sp, dp)
    } else {
        (0, 0)
    };

    let key = RawFlowKey {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        proto,
        direction,
        _pad: 0,
    };

    let now_ns = unsafe { bpf_ktime_get_ns() };
    let pkt_bytes = total_len as u64;

    if let Some(val_ptr) = FLOW_STATS.get_ptr_mut(&key) {
        let val = unsafe { &mut *val_ptr };
        val.bytes = val.bytes.saturating_add(pkt_bytes);
        val.packets = val.packets.saturating_add(1);
        val.last_seen_ns = now_ns;
    } else {
        let val = RawFlowValue {
            bytes: pkt_bytes,
            packets: 1,
            first_seen_ns: now_ns,
            last_seen_ns: now_ns,
        };
        let _ = FLOW_STATS.insert(&key, &val, 0);
    }

    Ok(TCX_NEXT)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
