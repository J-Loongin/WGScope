use axum::{
    Json,
    extract::{Query, State},
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, QueryBuilder, Sqlite};
use std::net::Ipv4Addr;

use crate::{auth::AuthUser, db, error::AppError, state::AppState};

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

#[derive(Serialize)]
pub struct FlowRecordDto {
    pub id: i64,
    pub bucket_start: String,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub src_ip: String,
    pub src_port: i64,
    pub src_alias_snapshot: String,
    pub dst_ip: String,
    pub dst_port: i64,
    pub dst_alias_snapshot: String,
    pub proto: String,
    pub bytes_sent: i64,
    pub bytes_recv: i64,
    pub total_bytes: i64,
    pub packets_sent: i64,
    pub packets_recv: i64,
}

impl From<db::FlowRecordRow> for FlowRecordDto {
    fn from(r: db::FlowRecordRow) -> Self {
        let total_bytes = r.bytes_sent.saturating_add(r.bytes_recv);
        Self {
            id: r.id,
            bucket_start: r.bucket_start,
            first_seen_at: r.first_seen_at,
            last_seen_at: r.last_seen_at,
            src_ip: r.src_ip,
            src_port: r.src_port,
            src_alias_snapshot: r.src_alias_snapshot,
            dst_ip: r.dst_ip,
            dst_port: r.dst_port,
            dst_alias_snapshot: r.dst_alias_snapshot,
            proto: r.proto,
            bytes_sent: r.bytes_sent,
            bytes_recv: r.bytes_recv,
            total_bytes,
            packets_sent: r.packets_sent,
            packets_recv: r.packets_recv,
        }
    }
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

fn escape_like(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 4);
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    out
}

struct FlowFilter {
    from_iso: Option<String>,
    to_iso: Option<String>,
    src_ip: Option<String>,
    dst_ip: Option<String>,
    peer_ip: Option<String>,
    proto: Option<&'static str>,
    port: Option<i64>,
    q_like: Option<String>,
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
    if let Some(ref q_like) = filter.q_like {
        qb.push(" AND (LOWER(src_ip) LIKE ")
            .push_bind(q_like)
            .push(" ESCAPE '\\' OR LOWER(dst_ip) LIKE ")
            .push_bind(q_like)
            .push(" ESCAPE '\\' OR LOWER(src_alias_snapshot) LIKE ")
            .push_bind(q_like)
            .push(" ESCAPE '\\' OR LOWER(dst_alias_snapshot) LIKE ")
            .push_bind(q_like)
            .push(" ESCAPE '\\' OR LOWER(proto) LIKE ")
            .push_bind(q_like)
            .push(" ESCAPE '\\' OR CAST(src_port AS TEXT) LIKE ")
            .push_bind(q_like)
            .push(" ESCAPE '\\' OR CAST(dst_port AS TEXT) LIKE ")
            .push_bind(q_like)
            .push(" ESCAPE '\\')");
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

    let peer_ip = match non_empty_opt(query.peer_id.as_deref()) {
        Some(pid) => match db::get_peer_by_id(&state.db, pid).await? {
            Some(peer) => Some(db::strip_cidr_prefix(&peer.tunnel_ip).to_string()),
            None => {
                return Ok(Json(ListFlowsResponse {
                    items: Vec::new(),
                    total: 0,
                }));
            }
        },
        None => None,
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

    let q_like = non_empty_opt(query.q.as_deref())
        .map(|raw| format!("%{}%", escape_like(&raw.to_lowercase())));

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

    let filter = FlowFilter {
        from_iso,
        to_iso,
        src_ip,
        dst_ip,
        peer_ip,
        proto,
        port,
        q_like,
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
    let items = rows.into_iter().map(FlowRecordDto::from).collect();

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

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct TopIpEntry {
    pub ip: String,
    pub alias: String,
    pub bytes_sent: i64,
    pub bytes_recv: i64,
    pub total_bytes: i64,
    pub flows: i64,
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

pub async fn get_flow_summary(
    State(state): State<AppState>,
    _auth: AuthUser,
    Query(query): Query<FlowSummaryQuery>,
) -> Result<Json<FlowSummaryResponse>, AppError> {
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
        q_like: None,
    };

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
    let top_sources: Vec<TopIpEntry> = src_qb.build_query_as().fetch_all(&state.db).await?;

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
    let top_destinations: Vec<TopIpEntry> = dst_qb.build_query_as().fetch_all(&state.db).await?;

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
