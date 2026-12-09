use axum::{
    Json,
    extract::{Query, State},
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, QueryBuilder, Sqlite};
use std::collections::HashMap;
use std::net::Ipv4Addr;

use crate::{
    auth::AuthUser,
    db,
    error::AppError,
    ipam,
    routes::peers::build_peer_with_runtime,
    state::AppState,
    wg::InterfaceLinkState,
};

#[derive(Serialize)]
pub struct FlowStatusResponse {
    pub mode: &'static str,
    pub attached: bool,
    pub interface: String,
    pub active_map_entries: usize,
    pub retention_days: u64,
    pub flush_interval_secs: u64,
    pub last_error: Option<String>,
}

pub async fn get_flow_status(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> Json<FlowStatusResponse> {
    let s = state.flows.status();
    Json(FlowStatusResponse {
        mode: s.mode,
        attached: s.attached,
        interface: s.interface,
        active_map_entries: s.active_map_entries,
        retention_days: state.flow_retention_days,
        flush_interval_secs: state.flow_flush_interval_secs,
        last_error: s.last_error,
    })
}

#[derive(Deserialize)]
pub struct ListFlowsQuery {
    pub from: Option<String>,
    pub to: Option<String>,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub peer_id: Option<String>,
    pub proto: Option<String>,
    pub port: Option<String>,
    pub q: Option<String>,
    pub sort: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

struct FlowEndpointResolver {
    alias_map: HashMap<String, String>,
    subnet_routes: Vec<(ipnet::Ipv4Net, String, String, String)>,
}

impl FlowEndpointResolver {
    async fn load(pool: &sqlx::SqlitePool) -> Result<Self, AppError> {
        let iface = db::get_interface(pool).await?;
        let peers = db::list_peers(pool).await?;
        let ip_aliases = db::list_ip_aliases(pool).await?;
        Ok(Self::from_data(&iface, &peers, &ip_aliases))
    }

    fn from_data(
        iface: &db::WgInterfaceRow,
        peers: &[db::PeerRow],
        ip_aliases: &[db::IpAliasRow],
    ) -> Self {
        let mut alias_map: HashMap<String, String> = HashMap::new();
        for a in ip_aliases {
            alias_map.insert(a.ip.clone(), a.alias.clone());
        }

        if iface.configured {
            let hub_ip = db::strip_cidr_prefix(&iface.address_cidr).to_string();
            if !hub_ip.is_empty() {
                alias_map
                    .entry(hub_ip)
                    .or_insert_with(|| format!("{}-server", iface.name));
            }
        }

        let mut subnet_routes: Vec<(ipnet::Ipv4Net, String, String, String)> = Vec::new();
        for peer in peers {
            let peer_ip = db::strip_cidr_prefix(&peer.tunnel_ip).to_string();
            if peer_ip.is_empty() {
                continue;
            }
            alias_map.insert(peer_ip.clone(), peer.alias.clone());
            if peer.enabled {
                for cidr in ipam::parse_routed_subnets_csv(&peer.routed_subnets) {
                    if let Ok(net) = cidr.parse::<ipnet::Ipv4Net>() {
                        subnet_routes.push((net, peer_ip.clone(), peer.alias.clone(), cidr));
                    }
                }
            }
        }
        subnet_routes.sort_by(|a, b| b.0.prefix_len().cmp(&a.0.prefix_len()));

        Self {
            alias_map,
            subnet_routes,
        }
    }

    fn resolve_alias(&self, ip: &str, snapshot: &str) -> String {
        self.alias_map
            .get(ip)
            .cloned()
            .unwrap_or_else(|| snapshot.to_string())
    }

    fn match_routed_via(&self, ip_str: &str) -> (Option<String>, Option<String>, Option<String>) {
        let Ok(addr) = ip_str.parse::<Ipv4Addr>() else {
            return (None, None, None);
        };
        for (net, gw_ip, gw_alias, cidr) in &self.subnet_routes {
            if net.contains(&addr) {
                return (
                    Some(gw_ip.clone()),
                    Some(gw_alias.clone()),
                    Some(cidr.clone()),
                );
            }
        }
        (None, None, None)
    }
}

#[derive(Serialize)]
pub struct FlowRecordDto {
    pub id: i64,
    pub bucket_start: String,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub src_ip: String,
    pub src_port: i64,
    pub src_alias_snapshot: String,
    pub src_routed_via_ip: Option<String>,
    pub src_routed_via_alias: Option<String>,
    pub src_routed_via_subnet: Option<String>,
    pub dst_ip: String,
    pub dst_port: i64,
    pub dst_alias_snapshot: String,
    pub dst_routed_via_ip: Option<String>,
    pub dst_routed_via_alias: Option<String>,
    pub dst_routed_via_subnet: Option<String>,
    pub proto: String,
    pub bytes_sent: i64,
    pub bytes_recv: i64,
    pub total_bytes: i64,
    pub packets_sent: i64,
    pub packets_recv: i64,
}

impl FlowRecordDto {
    fn from_row(r: db::FlowRecordRow, resolver: &FlowEndpointResolver) -> Self {
        let total_bytes = r.bytes_sent.saturating_add(r.bytes_recv);
        let src_alias_snapshot = resolver.resolve_alias(&r.src_ip, &r.src_alias_snapshot);
        let dst_alias_snapshot = resolver.resolve_alias(&r.dst_ip, &r.dst_alias_snapshot);
        let (src_routed_via_ip, src_routed_via_alias, src_routed_via_subnet) =
            resolver.match_routed_via(&r.src_ip);
        let (dst_routed_via_ip, dst_routed_via_alias, dst_routed_via_subnet) =
            resolver.match_routed_via(&r.dst_ip);
        Self {
            id: r.id,
            bucket_start: r.bucket_start,
            first_seen_at: r.first_seen_at,
            last_seen_at: r.last_seen_at,
            src_ip: r.src_ip,
            src_port: r.src_port,
            src_alias_snapshot,
            src_routed_via_ip,
            src_routed_via_alias,
            src_routed_via_subnet,
            dst_ip: r.dst_ip,
            dst_port: r.dst_port,
            dst_alias_snapshot,
            dst_routed_via_ip,
            dst_routed_via_alias,
            dst_routed_via_subnet,
            proto: r.proto,
            bytes_sent: r.bytes_sent,
            bytes_recv: r.bytes_recv,
            total_bytes,
            packets_sent: r.packets_sent,
            packets_recv: r.packets_recv,
        }
    }
}

fn flow_matches_query(dto: &FlowRecordDto, q_lower: &str) -> bool {
    let contains = |s: &str| s.to_lowercase().contains(q_lower);
    let contains_opt = |opt: Option<&str>| opt.is_some_and(contains);
    contains(&dto.src_ip)
        || contains(&dto.dst_ip)
        || contains(&dto.src_alias_snapshot)
        || contains(&dto.dst_alias_snapshot)
        || contains_opt(dto.src_routed_via_ip.as_deref())
        || contains_opt(dto.src_routed_via_alias.as_deref())
        || contains_opt(dto.src_routed_via_subnet.as_deref())
        || contains_opt(dto.dst_routed_via_ip.as_deref())
        || contains_opt(dto.dst_routed_via_alias.as_deref())
        || contains_opt(dto.dst_routed_via_subnet.as_deref())
        || contains(&dto.proto)
        || dto.src_port.to_string().contains(q_lower)
        || dto.dst_port.to_string().contains(q_lower)
}

fn ip_matches_peer_or_subnets(
    ip: &str,
    peer_ip: &str,
    peer_routed_nets: &[ipnet::Ipv4Net],
) -> bool {
    if ip == peer_ip {
        return true;
    }
    if peer_routed_nets.is_empty() {
        return false;
    }
    ip.parse::<Ipv4Addr>()
        .ok()
        .is_some_and(|addr| peer_routed_nets.iter().any(|net| net.contains(&addr)))
}

#[derive(Serialize)]
pub struct ListFlowsResponse {
    pub items: Vec<FlowRecordDto>,
    pub total: i64,
}

fn non_empty_opt(val: Option<&str>) -> Option<&str> {
    val.map(str::trim).filter(|s| !s.is_empty())
}

fn parse_utc_param(raw: &str, name: &str) -> Result<DateTime<Utc>, AppError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| AppError::validation(format!("Invalid ISO-8601 UTC timestamp for {name}")))
}

fn parse_ipv4_param(raw: &str, name: &str) -> Result<String, AppError> {
    raw.parse::<Ipv4Addr>()
        .map(|ip| ip.to_string())
        .map_err(|_| AppError::validation(format!("Invalid IPv4 address for {name}")))
}

struct FlowFilter {
    from_iso: Option<String>,
    to_iso: Option<String>,
    src_ip: Option<String>,
    dst_ip: Option<String>,
    peer_ip: Option<String>,
    proto: Option<&'static str>,
    port: Option<i64>,
}

fn push_flow_where<'a>(qb: &mut QueryBuilder<'a, Sqlite>, filter: &'a FlowFilter) {
    qb.push(" WHERE 1 = 1");
    if let Some(ref from) = filter.from_iso {
        qb.push(" AND last_seen_at >= ").push_bind(from);
    }
    if let Some(ref to) = filter.to_iso {
        qb.push(" AND last_seen_at <= ").push_bind(to);
    }
    if let Some(ref src_ip) = filter.src_ip {
        qb.push(" AND src_ip = ").push_bind(src_ip);
    }
    if let Some(ref dst_ip) = filter.dst_ip {
        qb.push(" AND dst_ip = ").push_bind(dst_ip);
    }
    if let Some(ref peer_ip) = filter.peer_ip {
        qb.push(" AND (src_ip = ")
            .push_bind(peer_ip)
            .push(" OR dst_ip = ")
            .push_bind(peer_ip)
            .push(")");
    }
    if let Some(proto) = filter.proto {
        qb.push(" AND proto = ").push_bind(proto);
    }
    if let Some(port) = filter.port {
        qb.push(" AND (src_port = ")
            .push_bind(port)
            .push(" OR dst_port = ")
            .push_bind(port)
            .push(")");
    }
}

pub async fn list_flows(
    State(state): State<AppState>,
    _auth: AuthUser,
    Query(query): Query<ListFlowsQuery>,
) -> Result<Json<ListFlowsResponse>, AppError> {
    let from_raw = non_empty_opt(query.from.as_deref());
    let to_raw = non_empty_opt(query.to.as_deref());

    let (from_iso, to_iso) = match (from_raw, to_raw) {
        (None, None) => (Some(db::format_utc(db::now_utc() - Duration::hours(1))), None),
        (Some(f), None) => (Some(db::format_utc(parse_utc_param(f, "from")?)), None),
        (None, Some(t)) => (None, Some(db::format_utc(parse_utc_param(t, "to")?))),
        (Some(f), Some(t)) => (
            Some(db::format_utc(parse_utc_param(f, "from")?)),
            Some(db::format_utc(parse_utc_param(t, "to")?)),
        ),
    };

    let src_ip = match non_empty_opt(query.src_ip.as_deref()) {
        Some(raw) => Some(parse_ipv4_param(raw, "src_ip")?),
        None => None,
    };
    let dst_ip = match non_empty_opt(query.dst_ip.as_deref()) {
        Some(raw) => Some(parse_ipv4_param(raw, "dst_ip")?),
        None => None,
    };

    let (peer_ip, peer_routed_nets) = match non_empty_opt(query.peer_id.as_deref()) {
        Some(pid) => match db::get_peer_by_id(&state.db, pid).await? {
            Some(peer) => {
                let ip = db::strip_cidr_prefix(&peer.tunnel_ip).to_string();
                let nets: Vec<ipnet::Ipv4Net> = ipam::parse_routed_subnets_csv(&peer.routed_subnets)
                    .into_iter()
                    .filter_map(|cidr| cidr.parse::<ipnet::Ipv4Net>().ok())
                    .collect();
                (Some(ip), nets)
            }
            None => {
                return Ok(Json(ListFlowsResponse {
                    items: Vec::new(),
                    total: 0,
                }));
            }
        },
        None => (None, Vec::new()),
    };

    let proto = match non_empty_opt(query.proto.as_deref()) {
        Some(raw) => match raw.to_ascii_uppercase().as_str() {
            "ALL" => None,
            "TCP" => Some("TCP"),
            "UDP" => Some("UDP"),
            "ICMP" => Some("ICMP"),
            "OTHER" => Some("OTHER"),
            _ => {
                return Err(AppError::validation(
                    "Invalid proto filter (expected all, TCP, UDP, ICMP, or OTHER)",
                ));
            }
        },
        None => None,
    };

    let port = match non_empty_opt(query.port.as_deref()) {
        Some(raw) => {
            let parsed: u16 = raw
                .parse()
                .map_err(|_| AppError::validation("port must be an integer between 0 and 65535"))?;
            Some(i64::from(parsed))
        }
        None => None,
    };

    let q_lower = non_empty_opt(query.q.as_deref()).map(str::to_lowercase);

    let sort_bytes = match non_empty_opt(query.sort.as_deref()) {
        None | Some("last_seen") => false,
        Some("bytes") => true,
        Some(_) => {
            return Err(AppError::validation(
                "Invalid sort parameter (expected last_seen or bytes)",
            ));
        }
    };

    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);
    let resolver = FlowEndpointResolver::load(&state.db).await?;

    let use_enriched_filter = !peer_routed_nets.is_empty() || q_lower.is_some();

    if !use_enriched_filter {
        let filter = FlowFilter {
            from_iso,
            to_iso,
            src_ip,
            dst_ip,
            peer_ip,
            proto,
            port,
        };

        let mut count_qb = QueryBuilder::<Sqlite>::new("SELECT COUNT(*) FROM flow_records");
        push_flow_where(&mut count_qb, &filter);
        let (total,): (i64,) = count_qb.build_query_as().fetch_one(&state.db).await?;

        let mut rows_qb = QueryBuilder::<Sqlite>::new(
            "SELECT id, bucket_start, first_seen_at, last_seen_at,
                    src_ip, src_port, src_alias_snapshot,
                    dst_ip, dst_port, dst_alias_snapshot,
                    proto, bytes_sent, bytes_recv, packets_sent, packets_recv
             FROM flow_records",
        );
        push_flow_where(&mut rows_qb, &filter);
        if sort_bytes {
            rows_qb.push(" ORDER BY (bytes_sent + bytes_recv) DESC, last_seen_at DESC, id DESC");
        } else {
            rows_qb.push(" ORDER BY last_seen_at DESC, id DESC");
        }
        rows_qb
            .push(" LIMIT ")
            .push_bind(limit)
            .push(" OFFSET ")
            .push_bind(offset);

        let rows: Vec<db::FlowRecordRow> = rows_qb.build_query_as().fetch_all(&state.db).await?;
        let items = rows
            .into_iter()
            .map(|r| FlowRecordDto::from_row(r, &resolver))
            .collect();

        return Ok(Json(ListFlowsResponse { items, total }));
    }

    let filter = FlowFilter {
        from_iso,
        to_iso,
        src_ip,
        dst_ip,
        peer_ip: None,
        proto,
        port,
    };

    let mut rows_qb = QueryBuilder::<Sqlite>::new(
        "SELECT id, bucket_start, first_seen_at, last_seen_at,
                src_ip, src_port, src_alias_snapshot,
                dst_ip, dst_port, dst_alias_snapshot,
                proto, bytes_sent, bytes_recv, packets_sent, packets_recv
         FROM flow_records",
    );
    push_flow_where(&mut rows_qb, &filter);
    if sort_bytes {
        rows_qb.push(" ORDER BY (bytes_sent + bytes_recv) DESC, last_seen_at DESC, id DESC");
    } else {
        rows_qb.push(" ORDER BY last_seen_at DESC, id DESC");
    }

    let rows: Vec<db::FlowRecordRow> = rows_qb.build_query_as().fetch_all(&state.db).await?;
    let matched: Vec<FlowRecordDto> = rows
        .into_iter()
        .map(|r| FlowRecordDto::from_row(r, &resolver))
        .filter(|dto| {
            if let Some(ref target_ip) = peer_ip {
                if !ip_matches_peer_or_subnets(&dto.src_ip, target_ip, &peer_routed_nets)
                    && !ip_matches_peer_or_subnets(&dto.dst_ip, target_ip, &peer_routed_nets)
                {
                    return false;
                }
            }
            if let Some(ref q) = q_lower {
                if !flow_matches_query(dto, q) {
                    return false;
                }
            }
            true
        })
        .collect();

    let total = i64::try_from(matched.len()).unwrap_or(i64::MAX);
    let items = matched
        .into_iter()
        .skip(offset as usize)
        .take(limit as usize)
        .collect();

    Ok(Json(ListFlowsResponse { items, total }))
}

#[derive(Deserialize)]
pub struct FlowSummaryQuery {
    pub range: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct TimeseriesPoint {
    pub bucket: String,
    pub bytes_sent: i64,
    pub bytes_recv: i64,
    pub flows: i64,
}

#[derive(Debug, Clone, FromRow)]
struct TopIpAggRow {
    pub ip: String,
    pub alias: String,
    pub bytes_sent: i64,
    pub bytes_recv: i64,
    pub total_bytes: i64,
    pub flows: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TopIpEntry {
    pub ip: String,
    pub alias: String,
    pub routed_via_ip: Option<String>,
    pub routed_via_alias: Option<String>,
    pub routed_via_subnet: Option<String>,
    pub bytes_sent: i64,
    pub bytes_recv: i64,
    pub total_bytes: i64,
    pub flows: i64,
}

fn enrich_top_ip(row: TopIpAggRow, resolver: &FlowEndpointResolver) -> TopIpEntry {
    let alias = resolver.resolve_alias(&row.ip, &row.alias);
    let (routed_via_ip, routed_via_alias, routed_via_subnet) = resolver.match_routed_via(&row.ip);
    TopIpEntry {
        ip: row.ip,
        alias,
        routed_via_ip,
        routed_via_alias,
        routed_via_subnet,
        bytes_sent: row.bytes_sent,
        bytes_recv: row.bytes_recv,
        total_bytes: row.total_bytes,
        flows: row.flows,
    }
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct TopPortEntry {
    pub proto: String,
    pub port: i64,
    pub total_bytes: i64,
    pub flows: i64,
}

#[derive(Serialize)]
pub struct FlowSummaryResponse {
    pub range: String,
    pub total_bytes_sent: i64,
    pub total_bytes_recv: i64,
    pub total_flows: i64,
    pub timeseries: Vec<TimeseriesPoint>,
    pub top_sources: Vec<TopIpEntry>,
    pub top_destinations: Vec<TopIpEntry>,
    pub top_ports: Vec<TopPortEntry>,
}

fn resolve_range_filter(query: &FlowSummaryQuery) -> Result<(String, bool, FlowFilter), AppError> {
    let range_str = non_empty_opt(query.range.as_deref())
        .unwrap_or("1h")
        .to_string();

    let (range_duration, hourly_buckets) = match range_str.as_str() {
        "15m" => (Duration::minutes(15), false),
        "1h" => (Duration::hours(1), false),
        "6h" => (Duration::hours(6), false),
        "24h" => (Duration::hours(24), true),
        "7d" => (Duration::days(7), true),
        _ => {
            return Err(AppError::validation(
                "Invalid range parameter (expected 15m, 1h, 6h, 24h, or 7d)",
            ));
        }
    };

    let from_raw = non_empty_opt(query.from.as_deref());
    let to_raw = non_empty_opt(query.to.as_deref());
    let now = db::now_utc();

    let (from_iso, to_iso) = match (from_raw, to_raw) {
        (None, None) => (Some(db::format_utc(now - range_duration)), None),
        (Some(f), None) => (Some(db::format_utc(parse_utc_param(f, "from")?)), None),
        (None, Some(t)) => {
            let t_dt = parse_utc_param(t, "to")?;
            (
                Some(db::format_utc(t_dt - range_duration)),
                Some(db::format_utc(t_dt)),
            )
        }
        (Some(f), Some(t)) => (
            Some(db::format_utc(parse_utc_param(f, "from")?)),
            Some(db::format_utc(parse_utc_param(t, "to")?)),
        ),
    };

    let filter = FlowFilter {
        from_iso,
        to_iso,
        src_ip: None,
        dst_ip: None,
        peer_ip: None,
        proto: None,
        port: None,
    };

    Ok((range_str, hourly_buckets, filter))
}

pub async fn get_flow_summary(
    State(state): State<AppState>,
    _auth: AuthUser,
    Query(query): Query<FlowSummaryQuery>,
) -> Result<Json<FlowSummaryResponse>, AppError> {
    let (range_str, hourly_buckets, filter) = resolve_range_filter(&query)?;

    let mut totals_qb = QueryBuilder::<Sqlite>::new(
        "SELECT COALESCE(SUM(bytes_sent), 0), COALESCE(SUM(bytes_recv), 0), COUNT(*) FROM flow_records",
    );
    push_flow_where(&mut totals_qb, &filter);
    let (total_bytes_sent, total_bytes_recv, total_flows): (i64, i64, i64) =
        totals_qb.build_query_as().fetch_one(&state.db).await?;

    let bucket_expr = if hourly_buckets {
        "substr(bucket_start, 1, 13) || ':00:00Z'"
    } else {
        "bucket_start"
    };

    let mut ts_qb = QueryBuilder::<Sqlite>::new(format!(
        "SELECT {bucket_expr} AS bucket,
                COALESCE(SUM(bytes_sent), 0) AS bytes_sent,
                COALESCE(SUM(bytes_recv), 0) AS bytes_recv,
                COUNT(*) AS flows
         FROM flow_records"
    ));
    push_flow_where(&mut ts_qb, &filter);
    ts_qb.push(" GROUP BY bucket ORDER BY bucket ASC");
    let timeseries: Vec<TimeseriesPoint> = ts_qb.build_query_as().fetch_all(&state.db).await?;

    let mut src_qb = QueryBuilder::<Sqlite>::new(
        "SELECT src_ip AS ip,
                COALESCE(MAX(NULLIF(src_alias_snapshot, '')), '') AS alias,
                COALESCE(SUM(bytes_sent), 0) AS bytes_sent,
                COALESCE(SUM(bytes_recv), 0) AS bytes_recv,
                COALESCE(SUM(bytes_sent + bytes_recv), 0) AS total_bytes,
                COUNT(*) AS flows
         FROM flow_records",
    );
    push_flow_where(&mut src_qb, &filter);
    src_qb.push(" GROUP BY src_ip ORDER BY total_bytes DESC, ip ASC LIMIT 10");
    let raw_top_sources: Vec<TopIpAggRow> = src_qb.build_query_as().fetch_all(&state.db).await?;

    let mut dst_qb = QueryBuilder::<Sqlite>::new(
        "SELECT dst_ip AS ip,
                COALESCE(MAX(NULLIF(dst_alias_snapshot, '')), '') AS alias,
                COALESCE(SUM(bytes_sent), 0) AS bytes_sent,
                COALESCE(SUM(bytes_recv), 0) AS bytes_recv,
                COALESCE(SUM(bytes_sent + bytes_recv), 0) AS total_bytes,
                COUNT(*) AS flows
         FROM flow_records",
    );
    push_flow_where(&mut dst_qb, &filter);
    dst_qb.push(" GROUP BY dst_ip ORDER BY total_bytes DESC, ip ASC LIMIT 10");
    let raw_top_destinations: Vec<TopIpAggRow> =
        dst_qb.build_query_as().fetch_all(&state.db).await?;

    let resolver = FlowEndpointResolver::load(&state.db).await?;
    let top_sources = raw_top_sources
        .into_iter()
        .map(|row| enrich_top_ip(row, &resolver))
        .collect();
    let top_destinations = raw_top_destinations
        .into_iter()
        .map(|row| enrich_top_ip(row, &resolver))
        .collect();

    let mut ports_qb = QueryBuilder::<Sqlite>::new(
        "SELECT proto,
                dst_port AS port,
                COALESCE(SUM(bytes_sent + bytes_recv), 0) AS total_bytes,
                COUNT(*) AS flows
         FROM flow_records",
    );
    push_flow_where(&mut ports_qb, &filter);
    ports_qb.push(" GROUP BY proto, dst_port ORDER BY total_bytes DESC, proto ASC, port ASC LIMIT 10");
    let top_ports: Vec<TopPortEntry> = ports_qb.build_query_as().fetch_all(&state.db).await?;

    Ok(Json(FlowSummaryResponse {
        range: range_str,
        total_bytes_sent,
        total_bytes_recv,
        total_flows,
        timeseries,
        top_sources,
        top_destinations,
        top_ports,
    }))
}

#[derive(Serialize)]
pub struct TopologyNode {
    pub ip: String,
    pub alias: String,
    pub role: &'static str,
    pub peer_id: Option<String>,
    pub online: bool,
    pub enabled: bool,
    pub is_broadcast: bool,
    pub routed_subnets: Vec<String>,
    pub routed_via_ip: Option<String>,
    pub routed_via_alias: Option<String>,
    pub routed_via_subnet: Option<String>,
    pub bytes_sent: i64,
    pub bytes_recv: i64,
    pub total_bytes: i64,
    pub flow_count: i64,
}

fn is_broadcast_or_multicast(
    ip_str: &str,
    hub_net: Option<ipnet::Ipv4Net>,
    subnet_routes: &[(ipnet::Ipv4Net, String, String, String)],
) -> bool {
    let Ok(addr) = ip_str.parse::<Ipv4Addr>() else {
        return false;
    };
    if addr.is_broadcast() || addr.is_multicast() {
        return true;
    }
    if hub_net.is_some_and(|n| n.prefix_len() <= 30 && addr == n.broadcast()) {
        return true;
    }
    subnet_routes
        .iter()
        .any(|(n, _, _, _)| n.prefix_len() <= 30 && addr == n.broadcast())
}

fn insert_or_update_topology_external(
    nodes_map: &mut HashMap<String, TopologyNode>,
    ip: &str,
    alias_snapshot: &str,
    bytes_sent: i64,
    bytes_recv: i64,
    row_total: i64,
    flow_count: i64,
    resolver: &FlowEndpointResolver,
    hub_net: Option<ipnet::Ipv4Net>,
) {
    let node = nodes_map.entry(ip.to_string()).or_insert_with(|| {
        let alias = resolver.resolve_alias(ip, alias_snapshot);
        let (routed_via_ip, routed_via_alias, routed_via_subnet) = resolver.match_routed_via(ip);
        let is_broadcast = is_broadcast_or_multicast(ip, hub_net, &resolver.subnet_routes);
        TopologyNode {
            ip: ip.to_string(),
            alias,
            role: "external",
            peer_id: None,
            online: false,
            enabled: false,
            is_broadcast,
            routed_subnets: Vec::new(),
            routed_via_ip,
            routed_via_alias,
            routed_via_subnet,
            bytes_sent: 0,
            bytes_recv: 0,
            total_bytes: 0,
            flow_count: 0,
        }
    });
    if node.alias.is_empty() && !alias_snapshot.is_empty() {
        node.alias = alias_snapshot.to_string();
    }
    node.bytes_sent = node.bytes_sent.saturating_add(bytes_sent);
    node.bytes_recv = node.bytes_recv.saturating_add(bytes_recv);
    node.total_bytes = node.total_bytes.saturating_add(row_total);
    node.flow_count = node.flow_count.saturating_add(flow_count);
}

#[derive(Serialize)]
pub struct TopologyEdge {
    pub src_ip: String,
    pub src_alias: String,
    pub dst_ip: String,
    pub dst_alias: String,
    pub bytes_sent: i64,
    pub bytes_recv: i64,
    pub total_bytes: i64,
    pub flow_count: i64,
    pub protocols: Vec<String>,
}

#[derive(Serialize)]
pub struct FlowTopologyResponse {
    pub range: String,
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
}

#[derive(Debug, FromRow)]
struct TopologyFlowAggRow {
    src_ip: String,
    dst_ip: String,
    proto: String,
    dst_port: i64,
    src_alias_snapshot: String,
    dst_alias_snapshot: String,
    bytes_sent: i64,
    bytes_recv: i64,
    flow_count: i64,
}

#[derive(Default)]
struct EdgeAcc {
    bytes_sent: i64,
    bytes_recv: i64,
    total_bytes: i64,
    flow_count: i64,
    proto_bytes: HashMap<String, i64>,
}

pub async fn get_flow_topology(
    State(state): State<AppState>,
    _auth: AuthUser,
    Query(query): Query<FlowSummaryQuery>,
) -> Result<Json<FlowTopologyResponse>, AppError> {
    let (range_str, _hourly_buckets, filter) = resolve_range_filter(&query)?;

    let iface = db::get_interface(&state.db).await?;
    let peers = db::list_peers(&state.db).await?;
    let ip_aliases = db::list_ip_aliases(&state.db).await?;

    let (hub_online, runtime_map) = if iface.configured {
        let link_state = state.wg.interface_state(&iface.name).await?;
        let stats = state.wg.peer_stats(&iface.name).await?;
        (link_state == InterfaceLinkState::Up, stats)
    } else {
        (false, HashMap::new())
    };

    let resolver = FlowEndpointResolver::from_data(&iface, &peers, &ip_aliases);
    let hub_net = if iface.configured {
        iface.address_cidr.parse::<ipnet::Ipv4Net>().ok()
    } else {
        None
    };

    let mut nodes_map: HashMap<String, TopologyNode> = HashMap::new();

    if iface.configured {
        let hub_ip = db::strip_cidr_prefix(&iface.address_cidr).to_string();
        if !hub_ip.is_empty() {
            let hub_alias = resolver
                .alias_map
                .get(&hub_ip)
                .cloned()
                .unwrap_or_else(|| format!("{}-server", iface.name));
            nodes_map.insert(
                hub_ip.clone(),
                TopologyNode {
                    ip: hub_ip,
                    alias: hub_alias,
                    role: "hub",
                    peer_id: None,
                    online: hub_online,
                    enabled: true,
                    is_broadcast: false,
                    routed_subnets: Vec::new(),
                    routed_via_ip: None,
                    routed_via_alias: None,
                    routed_via_subnet: None,
                    bytes_sent: 0,
                    bytes_recv: 0,
                    total_bytes: 0,
                    flow_count: 0,
                },
            );
        }
    }

    let now_epoch = db::now_utc().timestamp();

    for peer in &peers {
        let peer_ip = db::strip_cidr_prefix(&peer.tunnel_ip).to_string();
        if peer_ip.is_empty() {
            continue;
        }
        let dto = build_peer_with_runtime(peer, runtime_map.get(&peer.public_key), now_epoch);
        let peer_subnets = ipam::parse_routed_subnets_csv(&peer.routed_subnets);
        nodes_map.insert(
            peer_ip.clone(),
            TopologyNode {
                ip: peer_ip,
                alias: peer.alias.clone(),
                role: "peer",
                peer_id: Some(peer.id.clone()),
                online: dto.runtime.online,
                enabled: peer.enabled,
                is_broadcast: false,
                routed_subnets: peer_subnets,
                routed_via_ip: None,
                routed_via_alias: None,
                routed_via_subnet: None,
                bytes_sent: 0,
                bytes_recv: 0,
                total_bytes: 0,
                flow_count: 0,
            },
        );
    }

    let mut qb = QueryBuilder::<Sqlite>::new(
        "SELECT src_ip,
                dst_ip,
                proto,
                dst_port,
                COALESCE(MAX(NULLIF(src_alias_snapshot, '')), '') AS src_alias_snapshot,
                COALESCE(MAX(NULLIF(dst_alias_snapshot, '')), '') AS dst_alias_snapshot,
                COALESCE(SUM(bytes_sent), 0) AS bytes_sent,
                COALESCE(SUM(bytes_recv), 0) AS bytes_recv,
                COUNT(*) AS flow_count
         FROM flow_records",
    );
    push_flow_where(&mut qb, &filter);
    qb.push(" GROUP BY src_ip, dst_ip, proto, dst_port");
    let rows: Vec<TopologyFlowAggRow> = qb.build_query_as().fetch_all(&state.db).await?;

    let mut edges_map: HashMap<(String, String), EdgeAcc> = HashMap::new();

    for row in rows {
        let row_total = row.bytes_sent.saturating_add(row.bytes_recv);

        insert_or_update_topology_external(
            &mut nodes_map,
            &row.src_ip,
            &row.src_alias_snapshot,
            row.bytes_sent,
            row.bytes_recv,
            row_total,
            row.flow_count,
            &resolver,
            hub_net,
        );

        if row.dst_ip != row.src_ip {
            insert_or_update_topology_external(
                &mut nodes_map,
                &row.dst_ip,
                &row.dst_alias_snapshot,
                row.bytes_recv,
                row.bytes_sent,
                row_total,
                row.flow_count,
                &resolver,
                hub_net,
            );
        }

        let proto_label = match row.proto.as_str() {
            "TCP" | "UDP" => format!("{}:{}", row.proto, row.dst_port),
            "ICMP" => "ICMP".to_string(),
            _ => "OTHER".to_string(),
        };

        let edge = edges_map
            .entry((row.src_ip, row.dst_ip))
            .or_default();
        edge.bytes_sent = edge.bytes_sent.saturating_add(row.bytes_sent);
        edge.bytes_recv = edge.bytes_recv.saturating_add(row.bytes_recv);
        edge.total_bytes = edge.total_bytes.saturating_add(row_total);
        edge.flow_count = edge.flow_count.saturating_add(row.flow_count);
        *edge.proto_bytes.entry(proto_label).or_insert(0) += row_total;
    }

    let mut edges: Vec<TopologyEdge> = edges_map
        .into_iter()
        .map(|((src_ip, dst_ip), acc)| {
            let mut protos: Vec<(String, i64)> = acc.proto_bytes.into_iter().collect();
            protos.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            protos.truncate(8);
            let protocols = protos.into_iter().map(|(label, _)| label).collect();

            let src_alias = nodes_map
                .get(&src_ip)
                .map(|n| n.alias.clone())
                .unwrap_or_default();
            let dst_alias = nodes_map
                .get(&dst_ip)
                .map(|n| n.alias.clone())
                .unwrap_or_default();

            TopologyEdge {
                src_ip,
                src_alias,
                dst_ip,
                dst_alias,
                bytes_sent: acc.bytes_sent,
                bytes_recv: acc.bytes_recv,
                total_bytes: acc.total_bytes,
                flow_count: acc.flow_count,
                protocols,
            }
        })
        .collect();

    edges.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| a.src_ip.cmp(&b.src_ip))
            .then_with(|| a.dst_ip.cmp(&b.dst_ip))
    });

    let mut nodes: Vec<TopologyNode> = nodes_map.into_values().collect();
    nodes.sort_by(|a, b| {
        let rank = |role: &str| match role {
            "hub" => 0,
            "peer" => 1,
            _ => 2,
        };
        rank(a.role)
            .cmp(&rank(b.role))
            .then_with(|| b.total_bytes.cmp(&a.total_bytes))
            .then_with(|| a.ip.cmp(&b.ip))
    });

    Ok(Json(FlowTopologyResponse {
        range: range_str,
        nodes,
        edges,
    }))
}
