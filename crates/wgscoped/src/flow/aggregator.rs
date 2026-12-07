use chrono::{DateTime, Duration, Utc};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::net::Ipv4Addr;

use crate::{db, error::AppError, flow::RawFlowDelta};

#[derive(Debug, Clone)]
pub struct AliasResolver {
    peers: HashMap<String, String>,
    ip_aliases: HashMap<String, String>,
    server_ip: Option<String>,
}

impl AliasResolver {
    pub async fn load_from_db(pool: &SqlitePool) -> Result<Self, AppError> {
        let iface = db::get_interface(pool).await?;
        let peers_rows = db::list_peers(pool).await?;
        let alias_rows = db::list_ip_aliases(pool).await?;

        let mut peers = HashMap::with_capacity(peers_rows.len());
        for p in peers_rows {
            let ip = db::strip_cidr_prefix(&p.tunnel_ip).to_string();
            peers.insert(ip, p.alias);
        }

        let mut ip_aliases = HashMap::with_capacity(alias_rows.len());
        for a in alias_rows {
            ip_aliases.insert(a.ip, a.alias);
        }

        let server_ip = if iface.configured {
            Some(db::strip_cidr_prefix(&iface.address_cidr).to_string())
        } else {
            None
        };

        Ok(Self {
            peers,
            ip_aliases,
            server_ip,
        })
    }

    pub fn from_maps(
        peers: HashMap<String, String>,
        ip_aliases: HashMap<String, String>,
        server_ip: Option<String>,
    ) -> Self {
        Self {
            peers,
            ip_aliases,
            server_ip,
        }
    }

    pub fn resolve(&self, ip: &str) -> String {
        if let Some(alias) = self.peers.get(ip) {
            return alias.clone();
        }
        if let Some(alias) = self.ip_aliases.get(ip) {
            return alias.clone();
        }
        if self.server_ip.as_deref() == Some(ip) {
            return "wg0-server".to_string();
        }
        String::new()
    }
}

pub fn proto_name(proto: u8) -> &'static str {
    match proto {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        _ => "OTHER",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregatedFlow {
    pub bucket_start: String,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub src_ip: String,
    pub src_port: u16,
    pub src_alias_snapshot: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub dst_alias_snapshot: String,
    pub proto: &'static str,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub packets_sent: u64,
    pub packets_recv: u64,
    pub paired_both_directions: bool,
}

#[derive(Debug, Clone)]
struct DirectedFlow {
    src_ip: u32,
    src_port: u16,
    dst_ip: u32,
    dst_port: u16,
    proto: u8,
    bytes: u64,
    packets: u64,
    first_seen_ns: u64,
    last_seen_ns: u64,
}

fn ns_to_utc(ns: u64, fallback: DateTime<Utc>) -> DateTime<Utc> {
    // Valid Unix epoch nanoseconds after ~2001-09-09
    if ns >= 1_000_000_000_000_000_000 {
        DateTime::from_timestamp_nanos(ns as i64)
    } else {
        fallback
    }
}

pub fn bucket_start_utc(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:00Z").to_string()
}

fn is_fwd_initiator(fwd: &DirectedFlow, rev: &DirectedFlow) -> bool {
    if fwd.first_seen_ns != rev.first_seen_ns {
        return fwd.first_seen_ns < rev.first_seen_ns;
    }
    let fwd_ephem = fwd.src_port > 1024 && fwd.dst_port <= 1024;
    let rev_ephem = rev.src_port > 1024 && rev.dst_port <= 1024;
    if fwd_ephem != rev_ephem {
        return fwd_ephem;
    }
    if fwd.src_port != fwd.dst_port {
        return fwd.src_port > fwd.dst_port;
    }
    (fwd.src_ip, fwd.src_port) <= (rev.src_ip, rev.src_port)
}

pub fn aggregate_deltas(
    deltas: &[RawFlowDelta],
    resolver: &AliasResolver,
    now: DateTime<Utc>,
) -> Vec<AggregatedFlow> {
    if deltas.is_empty() {
        return Vec::new();
    }

    // 1. Coalesce within each (5-tuple, direction)
    let mut by_dir: HashMap<(u32, u16, u32, u16, u8, u8), DirectedFlow> = HashMap::new();
    for d in deltas {
        if d.delta_bytes == 0 && d.delta_packets == 0 {
            continue;
        }
        let key = (d.src_ip, d.src_port, d.dst_ip, d.dst_port, d.proto, d.direction);
        by_dir
            .entry(key)
            .and_modify(|existing| {
                existing.bytes = existing.bytes.saturating_add(d.delta_bytes);
                existing.packets = existing.packets.saturating_add(d.delta_packets);
                if d.first_seen_ns > 0
                    && (existing.first_seen_ns == 0 || d.first_seen_ns < existing.first_seen_ns)
                {
                    existing.first_seen_ns = d.first_seen_ns;
                }
                if d.last_seen_ns > existing.last_seen_ns {
                    existing.last_seen_ns = d.last_seen_ns;
                }
            })
            .or_insert_with(|| DirectedFlow {
                src_ip: d.src_ip,
                src_port: d.src_port,
                dst_ip: d.dst_ip,
                dst_port: d.dst_port,
                proto: d.proto,
                bytes: d.delta_bytes,
                packets: d.delta_packets,
                first_seen_ns: d.first_seen_ns,
                last_seen_ns: d.last_seen_ns,
            });
    }

    // 2. Deduplicate forwarded peer-to-peer packets that hit both wg0 ingress (dir=0) & egress (dir=1)
    let mut directed: HashMap<(u32, u16, u32, u16, u8), DirectedFlow> = HashMap::new();
    for ((src_ip, src_port, dst_ip, dst_port, proto, _dir), flow) in by_dir {
        let key = (src_ip, src_port, dst_ip, dst_port, proto);
        directed
            .entry(key)
            .and_modify(|existing| {
                existing.bytes = existing.bytes.max(flow.bytes);
                existing.packets = existing.packets.max(flow.packets);
                if flow.first_seen_ns > 0
                    && (existing.first_seen_ns == 0 || flow.first_seen_ns < existing.first_seen_ns)
                {
                    existing.first_seen_ns = flow.first_seen_ns;
                }
                if flow.last_seen_ns > existing.last_seen_ns {
                    existing.last_seen_ns = flow.last_seen_ns;
                }
            })
            .or_insert(flow);
    }

    // 3. Pair bidirectional 5-tuples into canonical initiator -> responder flows
    type Endpoint = (u32, u16);
    type PairKey = (Endpoint, Endpoint, u8);
    let mut pairs: HashMap<PairKey, (Option<DirectedFlow>, Option<DirectedFlow>)> = HashMap::new();

    for (_, flow) in directed {
        let ep_src = (flow.src_ip, flow.src_port);
        let ep_dst = (flow.dst_ip, flow.dst_port);
        if ep_src <= ep_dst {
            let entry = pairs.entry((ep_src, ep_dst, flow.proto)).or_insert((None, None));
            entry.0 = Some(flow);
        } else {
            let entry = pairs.entry((ep_dst, ep_src, flow.proto)).or_insert((None, None));
            entry.1 = Some(flow);
        }
    }

    let mut out = Vec::with_capacity(pairs.len());
    for (_, (fwd_opt, rev_opt)) in pairs {
        let (sent, recv_opt, paired_both) = match (fwd_opt, rev_opt) {
            (Some(fwd), Some(rev)) => {
                if is_fwd_initiator(&fwd, &rev) {
                    (fwd, Some(rev), true)
                } else {
                    (rev, Some(fwd), true)
                }
            }
            (Some(single), None) | (None, Some(single)) => (single, None, false),
            (None, None) => continue,
        };

        let mut min_first_ns = sent.first_seen_ns;
        let mut max_last_ns = sent.last_seen_ns;
        if let Some(ref recv) = recv_opt {
            if recv.first_seen_ns > 0 && (min_first_ns == 0 || recv.first_seen_ns < min_first_ns) {
                min_first_ns = recv.first_seen_ns;
            }
            if recv.last_seen_ns > max_last_ns {
                max_last_ns = recv.last_seen_ns;
            }
        }

        let first_dt = ns_to_utc(min_first_ns, now);
        let last_dt = ns_to_utc(max_last_ns, now);
        let bucket_start = bucket_start_utc(last_dt);
        let src_ip = Ipv4Addr::from(sent.src_ip).to_string();
        let dst_ip = Ipv4Addr::from(sent.dst_ip).to_string();
        let src_alias_snapshot = resolver.resolve(&src_ip);
        let dst_alias_snapshot = resolver.resolve(&dst_ip);

        out.push(AggregatedFlow {
            bucket_start,
            first_seen_at: db::format_utc(first_dt),
            last_seen_at: db::format_utc(last_dt),
            src_ip,
            src_port: sent.src_port,
            src_alias_snapshot,
            dst_ip,
            dst_port: sent.dst_port,
            dst_alias_snapshot,
            proto: proto_name(sent.proto),
            bytes_sent: sent.bytes,
            bytes_recv: recv_opt.as_ref().map_or(0, |r| r.bytes),
            packets_sent: sent.packets,
            packets_recv: recv_opt.as_ref().map_or(0, |r| r.packets),
            paired_both_directions: paired_both,
        });
    }

    out
}

pub async fn flush_deltas_to_db(
    pool: &SqlitePool,
    deltas: Vec<RawFlowDelta>,
    now: DateTime<Utc>,
) -> Result<usize, AppError> {
    if deltas.is_empty() {
        return Ok(0);
    }

    let resolver = AliasResolver::load_from_db(pool).await?;
    let aggregated = aggregate_deltas(&deltas, &resolver, now);
    if aggregated.is_empty() {
        return Ok(0);
    }

    let mut tx = pool.begin().await?;
    let count = aggregated.len();

    for flow in aggregated {
        // If only one direction arrived in this batch, check if the reverse direction
        // already exists in this 1-minute bucket so we fold into bytes_recv/packets_recv.
        if !flow.paired_both_directions {
            let rev_updated = sqlx::query(
                "UPDATE flow_records
                 SET first_seen_at = MIN(first_seen_at, ?),
                     last_seen_at = MAX(last_seen_at, ?),
                     bytes_recv = bytes_recv + ?,
                     packets_recv = packets_recv + ?
                 WHERE bucket_start = ? AND src_ip = ? AND src_port = ? AND dst_ip = ? AND dst_port = ? AND proto = ?",
            )
            .bind(&flow.first_seen_at)
            .bind(&flow.last_seen_at)
            .bind(flow.bytes_sent as i64)
            .bind(flow.packets_sent as i64)
            .bind(&flow.bucket_start)
            .bind(&flow.dst_ip)
            .bind(flow.dst_port as i64)
            .bind(&flow.src_ip)
            .bind(flow.src_port as i64)
            .bind(flow.proto)
            .execute(&mut *tx)
            .await?;

            if rev_updated.rows_affected() > 0 {
                continue;
            }
        }

        sqlx::query(
            "INSERT INTO flow_records (
                bucket_start, first_seen_at, last_seen_at,
                src_ip, src_port, src_alias_snapshot,
                dst_ip, dst_port, dst_alias_snapshot,
                proto, bytes_sent, bytes_recv, packets_sent, packets_recv
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(bucket_start, src_ip, src_port, dst_ip, dst_port, proto) DO UPDATE SET
                first_seen_at = MIN(flow_records.first_seen_at, excluded.first_seen_at),
                last_seen_at = MAX(flow_records.last_seen_at, excluded.last_seen_at),
                src_alias_snapshot = CASE WHEN excluded.src_alias_snapshot != '' THEN excluded.src_alias_snapshot ELSE flow_records.src_alias_snapshot END,
                dst_alias_snapshot = CASE WHEN excluded.dst_alias_snapshot != '' THEN excluded.dst_alias_snapshot ELSE flow_records.dst_alias_snapshot END,
                bytes_sent = flow_records.bytes_sent + excluded.bytes_sent,
                bytes_recv = flow_records.bytes_recv + excluded.bytes_recv,
                packets_sent = flow_records.packets_sent + excluded.packets_sent,
                packets_recv = flow_records.packets_recv + excluded.packets_recv",
        )
        .bind(&flow.bucket_start)
        .bind(&flow.first_seen_at)
        .bind(&flow.last_seen_at)
        .bind(&flow.src_ip)
        .bind(flow.src_port as i64)
        .bind(&flow.src_alias_snapshot)
        .bind(&flow.dst_ip)
        .bind(flow.dst_port as i64)
        .bind(&flow.dst_alias_snapshot)
        .bind(flow.proto)
        .bind(flow.bytes_sent as i64)
        .bind(flow.bytes_recv as i64)
        .bind(flow.packets_sent as i64)
        .bind(flow.packets_recv as i64)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok(count)
}

pub async fn purge_expired_flows(
    pool: &SqlitePool,
    retention_days: u64,
    now: DateTime<Utc>,
) -> Result<u64, AppError> {
    let cutoff = now - Duration::days(retention_days as i64);
    let cutoff_iso = db::format_utc(cutoff);
    let res = sqlx::query("DELETE FROM flow_records WHERE bucket_start < ?")
        .bind(&cutoff_iso)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip_u32(a: u8, b: u8, c: u8, d: u8) -> u32 {
        u32::from(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn pairs_bidirectional_5_tuple_by_earliest_first_seen() {
        let mut peers = HashMap::new();
        peers.insert("10.88.0.2".to_string(), "alice-macbook".to_string());
        let mut aliases = HashMap::new();
        aliases.insert("10.88.0.1".to_string(), "wg-gateway".to_string());
        let resolver = AliasResolver::from_maps(peers, aliases, Some("10.88.0.1".to_string()));

        let base_ns = 1_765_080_600_000_000_000u64;
        // Put reply first in slice, but with later first_seen_ns to test initiator detection
        let deltas = vec![
            RawFlowDelta {
                src_ip: ip_u32(10, 88, 0, 1),
                dst_ip: ip_u32(10, 88, 0, 2),
                src_port: 22,
                dst_port: 54120,
                proto: 6,
                direction: 1,
                delta_bytes: 16384,
                delta_packets: 24,
                first_seen_ns: base_ns + 5_000_000_000,
                last_seen_ns: base_ns + 10_000_000_000,
            },
            RawFlowDelta {
                src_ip: ip_u32(10, 88, 0, 2),
                dst_ip: ip_u32(10, 88, 0, 1),
                src_port: 54120,
                dst_port: 22,
                proto: 6,
                direction: 0,
                delta_bytes: 4096,
                delta_packets: 18,
                first_seen_ns: base_ns + 1_000_000_000,
                last_seen_ns: base_ns + 9_000_000_000,
            },
        ];

        let agg = aggregate_deltas(&deltas, &resolver, Utc::now());
        assert_eq!(agg.len(), 1);
        let f = &agg[0];
        assert_eq!(f.src_ip, "10.88.0.2");
        assert_eq!(f.src_port, 54120);
        assert_eq!(f.src_alias_snapshot, "alice-macbook");
        assert_eq!(f.dst_ip, "10.88.0.1");
        assert_eq!(f.dst_port, 22);
        assert_eq!(f.dst_alias_snapshot, "wg-gateway");
        assert_eq!(f.proto, "TCP");
        assert_eq!(f.bytes_sent, 4096);
        assert_eq!(f.bytes_recv, 16384);
        assert_eq!(f.packets_sent, 18);
        assert_eq!(f.packets_recv, 24);
        assert!(f.paired_both_directions);
    }

    #[test]
    fn tie_breaker_picks_ephemeral_port_initiator_and_server_fallback_alias() {
        let mut peers = HashMap::new();
        peers.insert("10.88.0.2".to_string(), "alice".to_string());
        let resolver = AliasResolver::from_maps(peers, HashMap::new(), Some("10.88.0.1".to_string()));

        let same_ns = 1_765_080_600_000_000_000u64;
        let deltas = vec![
            RawFlowDelta {
                src_ip: ip_u32(10, 88, 0, 1),
                dst_ip: ip_u32(10, 88, 0, 2),
                src_port: 443,
                dst_port: 51234,
                proto: 6,
                direction: 1,
                delta_bytes: 2000,
                delta_packets: 4,
                first_seen_ns: same_ns,
                last_seen_ns: same_ns,
            },
            RawFlowDelta {
                src_ip: ip_u32(10, 88, 0, 2),
                dst_ip: ip_u32(10, 88, 0, 1),
                src_port: 51234,
                dst_port: 443,
                proto: 6,
                direction: 0,
                delta_bytes: 500,
                delta_packets: 2,
                first_seen_ns: same_ns,
                last_seen_ns: same_ns,
            },
        ];

        let agg = aggregate_deltas(&deltas, &resolver, Utc::now());
        assert_eq!(agg.len(), 1);
        assert_eq!(agg[0].src_ip, "10.88.0.2");
        assert_eq!(agg[0].src_port, 51234);
        assert_eq!(agg[0].dst_ip, "10.88.0.1");
        assert_eq!(agg[0].dst_alias_snapshot, "wg0-server");
    }

    #[test]
    fn deduplicates_peer_to_peer_ingress_and_egress_same_5_tuple() {
        let mut peers = HashMap::new();
        peers.insert("10.88.0.2".to_string(), "peer-a".to_string());
        peers.insert("10.88.0.3".to_string(), "peer-b".to_string());
        let resolver = AliasResolver::from_maps(peers, HashMap::new(), Some("10.88.0.1".to_string()));

        let base_ns = 1_765_080_600_000_000_000u64;
        let deltas = vec![
            RawFlowDelta {
                src_ip: ip_u32(10, 88, 0, 2),
                dst_ip: ip_u32(10, 88, 0, 3),
                src_port: 55000,
                dst_port: 8080,
                proto: 6,
                direction: 0,
                delta_bytes: 1200,
                delta_packets: 3,
                first_seen_ns: base_ns,
                last_seen_ns: base_ns,
            },
            RawFlowDelta {
                src_ip: ip_u32(10, 88, 0, 2),
                dst_ip: ip_u32(10, 88, 0, 3),
                src_port: 55000,
                dst_port: 8080,
                proto: 6,
                direction: 1,
                delta_bytes: 1200,
                delta_packets: 3,
                first_seen_ns: base_ns + 100,
                last_seen_ns: base_ns + 100,
            },
        ];

        let agg = aggregate_deltas(&deltas, &resolver, Utc::now());
        assert_eq!(agg.len(), 1);
        assert_eq!(agg[0].bytes_sent, 1200);
        assert_eq!(agg[0].packets_sent, 3);
    }

    #[tokio::test]
    async fn retention_purge_removes_only_expired_buckets() {
        let pool = db::init_in_memory_db().await.unwrap();
        let now = DateTime::parse_from_rfc3339("2026-12-07T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let old_dt = now - Duration::days(31);
        let recent_dt = now - Duration::days(5);

        for (bucket, bytes) in [
            (bucket_start_utc(old_dt), 100i64),
            (bucket_start_utc(recent_dt), 200i64),
        ] {
            sqlx::query(
                "INSERT INTO flow_records (
                    bucket_start, first_seen_at, last_seen_at,
                    src_ip, src_port, src_alias_snapshot,
                    dst_ip, dst_port, dst_alias_snapshot,
                    proto, bytes_sent, bytes_recv, packets_sent, packets_recv
                 ) VALUES (?, ?, ?, '10.88.0.2', 50000, 'alice', '10.88.0.1', 443, 'wg0-server', 'TCP', ?, 0, 1, 0)",
            )
            .bind(&bucket)
            .bind(&bucket)
            .bind(&bucket)
            .bind(bytes)
            .execute(&pool)
            .await
            .unwrap();
        }

        let deleted = purge_expired_flows(&pool, 30, now).await.unwrap();
        assert_eq!(deleted, 1);

        let (remaining,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM flow_records")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(remaining, 1);
    }
}
