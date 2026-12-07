use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::Serialize;
use sqlx::{
    FromRow, QueryBuilder, Sqlite, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::time::Duration as StdDuration;

use crate::{error::AppError, ipam};

pub fn now_utc() -> DateTime<Utc> {
    Utc::now()
}

pub fn format_utc(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

pub fn now_utc_iso() -> String {
    format_utc(now_utc())
}

pub async fn init_db(db_path: &Path) -> Result<SqlitePool, AppError> {
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await.map_err(|e| {
                AppError::internal(format!("Failed to create database directory: {e}"))
            })?;
        }
    }

    let opts = SqliteConnectOptions::new()
        .filename(db_path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(StdDuration::from_secs(5));

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(opts)
        .await?;

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .map_err(|e| AppError::internal(format!("Database migration failed: {e}")))?;

    Ok(pool)
}

pub async fn init_in_memory_db() -> Result<SqlitePool, AppError> {
    let opts = SqliteConnectOptions::new()
        .filename(":memory:")
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(StdDuration::from_secs(5));

    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await?;

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .map_err(|e| AppError::internal(format!("Database migration failed: {e}")))?;

    Ok(pool)
}

#[derive(Debug, Clone, FromRow)]
pub struct AdminUserRow {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub totp_secret: Option<String>,
    pub totp_enabled: bool,
    pub totp_recovery_hashes: String,
    pub totp_pending_secret: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, FromRow)]
pub struct SessionRow {
    pub token_hash: String,
    pub username: String,
    pub expires_at: String,
    pub created_at: String,
}

#[derive(Debug, Clone, FromRow)]
pub struct WgInterfaceRow {
    pub id: i64,
    pub name: String,
    pub configured: bool,
    pub listen_port: i64,
    pub endpoint: String,
    pub address_cidr: String,
    pub dns: String,
    pub mtu: i64,
    pub private_key: String,
    pub public_key: Option<String>,
    pub nft_isolate_clients: bool,
    pub nat_enabled: bool,
    pub nat_egress_interface: String,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, FromRow)]
pub struct PeerRow {
    pub id: String,
    pub alias: String,
    pub remark: String,
    pub tunnel_ip: String,
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub client_allowed_ips: String,
    pub routed_subnets: String,
    pub persistent_keepalive: i64,
    pub enabled: bool,
    pub expires_at: Option<String>,
    pub total_rx_bytes: i64,
    pub total_tx_bytes: i64,
    pub last_kernel_rx_bytes: i64,
    pub last_kernel_tx_bytes: i64,
    pub quota_bytes: Option<i64>,
    pub quota_base_bytes: i64,
    pub quota_exceeded_at: Option<String>,
    pub rate_limit_down_kbps: Option<i64>,
    pub rate_limit_up_kbps: Option<i64>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct AuditLogRow {
    pub id: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub details: String,
    pub created_at: String,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct IpAliasRow {
    pub ip: String,
    pub alias: String,
    pub remark: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, FromRow)]
pub struct PeerGroupRow {
    pub id: String,
    pub name: String,
    pub description: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, FromRow)]
pub struct PeerGroupMembershipRow {
    pub group_id: String,
    pub group_name: String,
    pub peer_id: String,
    pub peer_alias: String,
    pub peer_tunnel_ip: String,
    pub peer_enabled: bool,
}

#[derive(Debug, Clone, FromRow)]
pub struct PeerAclJoinedRow {
    pub id: String,
    pub src_type: String,
    pub src_peer_id: Option<String>,
    pub src_group_id: Option<String>,
    pub src_peer_alias: Option<String>,
    pub src_peer_tunnel_ip: Option<String>,
    pub src_peer_enabled: Option<bool>,
    pub src_group_name: Option<String>,
    pub dst_type: String,
    pub dst_peer_id: Option<String>,
    pub dst_group_id: Option<String>,
    pub dst_peer_alias: Option<String>,
    pub dst_peer_tunnel_ip: Option<String>,
    pub dst_peer_enabled: Option<bool>,
    pub dst_group_name: Option<String>,
    pub proto: String,
    pub dst_port: Option<i64>,
    pub bidirectional: bool,
    pub enabled: bool,
    pub remark: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct FirewallDropRow {
    pub id: i64,
    pub occurred_at: String,
    pub src_ip: String,
    pub src_port: i64,
    pub src_alias_snapshot: String,
    pub dst_ip: String,
    pub dst_port: i64,
    pub dst_alias_snapshot: String,
    pub proto: String,
    pub packet_len: i64,
    pub in_iface: String,
    pub out_iface: String,
    pub reason: String,
    pub journal_cursor: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewFirewallDrop {
    pub occurred_at: String,
    pub src_ip: String,
    pub src_port: i64,
    pub src_alias_snapshot: String,
    pub dst_ip: String,
    pub dst_port: i64,
    pub dst_alias_snapshot: String,
    pub proto: String,
    pub packet_len: i64,
    pub in_iface: String,
    pub out_iface: String,
    pub reason: String,
    pub journal_cursor: Option<String>,
}

#[derive(Debug, Clone, FromRow)]
pub struct FlowRecordRow {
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
    pub packets_sent: i64,
    pub packets_recv: i64,
}

pub async fn get_admin_user(pool: &SqlitePool) -> Result<Option<AdminUserRow>, AppError> {
    let row = sqlx::query_as::<_, AdminUserRow>(
        "SELECT id, username, password_hash, totp_secret, totp_enabled, totp_recovery_hashes, totp_pending_secret, created_at, updated_at FROM admin_users WHERE id = 1",
    )
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn create_session(
    pool: &SqlitePool,
    token_hash: &str,
    username: &str,
) -> Result<(), AppError> {
    let now = now_utc();
    let expires = now + Duration::hours(24);
    sqlx::query(
        "INSERT INTO sessions (token_hash, username, expires_at, created_at) VALUES (?, ?, ?, ?)",
    )
    .bind(token_hash)
    .bind(username)
    .bind(format_utc(expires))
    .bind(format_utc(now))
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn get_valid_session(
    pool: &SqlitePool,
    token_hash: &str,
) -> Result<Option<SessionRow>, AppError> {
    let row = sqlx::query_as::<_, SessionRow>(
        "SELECT token_hash, username, expires_at, created_at FROM sessions WHERE token_hash = ?",
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await?;

    let Some(session) = row else {
        return Ok(None);
    };

    let parsed_exp = DateTime::parse_from_rfc3339(&session.expires_at)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| DateTime::<Utc>::MIN_UTC);

    if parsed_exp <= now_utc() {
        let _ = sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
            .bind(token_hash)
            .execute(pool)
            .await;
        return Ok(None);
    }

    Ok(Some(session))
}

pub async fn delete_session(pool: &SqlitePool, token_hash: &str) -> Result<(), AppError> {
    sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
        .bind(token_hash)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn delete_other_sessions(
    pool: &SqlitePool,
    keep_token_hash: &str,
) -> Result<(), AppError> {
    sqlx::query("DELETE FROM sessions WHERE token_hash != ?")
        .bind(keep_token_hash)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn get_interface(pool: &SqlitePool) -> Result<WgInterfaceRow, AppError> {
    let row = sqlx::query_as::<_, WgInterfaceRow>(
        "SELECT id, name, configured, listen_port, endpoint, address_cidr, dns, mtu, private_key, public_key, nft_isolate_clients, nat_enabled, nat_egress_interface, updated_at FROM wg_interface WHERE id = 1",
    )
    .fetch_one(pool)
    .await?;
    Ok(row)
}

const PEER_SELECT_COLS: &str = "id, alias, remark, tunnel_ip, public_key, preshared_key, client_allowed_ips, routed_subnets, persistent_keepalive, enabled, expires_at, total_rx_bytes, total_tx_bytes, last_kernel_rx_bytes, last_kernel_tx_bytes, quota_bytes, quota_base_bytes, quota_exceeded_at, rate_limit_down_kbps, rate_limit_up_kbps, created_at, updated_at";

pub async fn list_peers(pool: &SqlitePool) -> Result<Vec<PeerRow>, AppError> {
    let sql = format!("SELECT {PEER_SELECT_COLS} FROM peers ORDER BY created_at ASC, id ASC");
    let rows = sqlx::query_as::<_, PeerRow>(&sql)
        .fetch_all(pool)
        .await?;
    Ok(rows)
}

pub async fn list_enabled_peers(pool: &SqlitePool) -> Result<Vec<PeerRow>, AppError> {
    let sql = format!(
        "SELECT {PEER_SELECT_COLS} FROM peers WHERE enabled = 1 ORDER BY created_at ASC, id ASC"
    );
    let rows = sqlx::query_as::<_, PeerRow>(&sql)
        .fetch_all(pool)
        .await?;
    Ok(rows)
}

pub async fn list_enabled_peers_with_expiry(pool: &SqlitePool) -> Result<Vec<PeerRow>, AppError> {
    let sql = format!(
        "SELECT {PEER_SELECT_COLS} FROM peers WHERE enabled = 1 AND expires_at IS NOT NULL ORDER BY created_at ASC, id ASC"
    );
    let rows = sqlx::query_as::<_, PeerRow>(&sql)
        .fetch_all(pool)
        .await?;
    Ok(rows)
}

pub async fn list_enabled_peers_with_quota(pool: &SqlitePool) -> Result<Vec<PeerRow>, AppError> {
    let sql = format!(
        "SELECT {PEER_SELECT_COLS} FROM peers WHERE enabled = 1 AND quota_bytes IS NOT NULL AND quota_bytes > 0 ORDER BY created_at ASC, id ASC"
    );
    let rows = sqlx::query_as::<_, PeerRow>(&sql)
        .fetch_all(pool)
        .await?;
    Ok(rows)
}

pub async fn get_peer_by_id(pool: &SqlitePool, id: &str) -> Result<Option<PeerRow>, AppError> {
    let sql = format!("SELECT {PEER_SELECT_COLS} FROM peers WHERE id = ?");
    let row = sqlx::query_as::<_, PeerRow>(&sql)
        .bind(id)
        .fetch_optional(pool)
        .await?;
    Ok(row)
}

pub async fn insert_audit_log(
    pool: &SqlitePool,
    actor: &str,
    action: &str,
    target: &str,
    details: serde_json::Value,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO audit_logs (actor, action, target, details, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(actor)
    .bind(action)
    .bind(target)
    .bind(details.to_string())
    .bind(now_utc_iso())
    .execute(pool)
    .await?;
    Ok(())
}

pub fn strip_cidr_prefix(value: &str) -> &str {
    value.split('/').next().unwrap_or(value).trim()
}

pub async fn list_ip_aliases(pool: &SqlitePool) -> Result<Vec<IpAliasRow>, AppError> {
    let rows = sqlx::query_as::<_, IpAliasRow>(
        "SELECT ip, alias, remark, created_at, updated_at FROM ip_aliases ORDER BY ip ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn upsert_ip_alias(
    pool: &SqlitePool,
    ip: &str,
    alias: &str,
    remark: &str,
) -> Result<IpAliasRow, AppError> {
    let now = now_utc_iso();
    sqlx::query(
        "INSERT INTO ip_aliases (ip, alias, remark, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(ip) DO UPDATE SET
             alias = excluded.alias,
             remark = excluded.remark,
             updated_at = excluded.updated_at",
    )
    .bind(ip)
    .bind(alias)
    .bind(remark)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;

    let row = sqlx::query_as::<_, IpAliasRow>(
        "SELECT ip, alias, remark, created_at, updated_at FROM ip_aliases WHERE ip = ?",
    )
    .bind(ip)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

pub async fn delete_ip_alias(pool: &SqlitePool, ip: &str) -> Result<bool, AppError> {
    let res = sqlx::query("DELETE FROM ip_aliases WHERE ip = ?")
        .bind(ip)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() > 0)
}

pub async fn list_peer_groups(pool: &SqlitePool) -> Result<Vec<PeerGroupRow>, AppError> {
    let rows = sqlx::query_as::<_, PeerGroupRow>(
        "SELECT id, name, description, created_at, updated_at FROM peer_groups ORDER BY name ASC, id ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn get_peer_group_by_id(
    pool: &SqlitePool,
    id: &str,
) -> Result<Option<PeerGroupRow>, AppError> {
    let row = sqlx::query_as::<_, PeerGroupRow>(
        "SELECT id, name, description, created_at, updated_at FROM peer_groups WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn list_peer_group_memberships(
    pool: &SqlitePool,
) -> Result<Vec<PeerGroupMembershipRow>, AppError> {
    let rows = sqlx::query_as::<_, PeerGroupMembershipRow>(
        "SELECT
            m.group_id,
            g.name AS group_name,
            m.peer_id,
            p.alias AS peer_alias,
            p.tunnel_ip AS peer_tunnel_ip,
            p.enabled AS peer_enabled
         FROM peer_group_members m
         INNER JOIN peer_groups g ON g.id = m.group_id
         INNER JOIN peers p ON p.id = m.peer_id
         ORDER BY g.name ASC, p.alias ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn set_group_members(
    pool: &SqlitePool,
    group_id: &str,
    peer_ids: &[String],
) -> Result<(), AppError> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM peer_group_members WHERE group_id = ?")
        .bind(group_id)
        .execute(&mut *tx)
        .await?;

    let now = now_utc_iso();
    let unique: BTreeSet<&str> = peer_ids
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    for peer_id in unique {
        sqlx::query(
            "INSERT INTO peer_group_members (group_id, peer_id, created_at) VALUES (?, ?, ?)",
        )
        .bind(group_id)
        .bind(peer_id)
        .bind(&now)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn set_peer_groups(
    pool: &SqlitePool,
    peer_id: &str,
    group_ids: &[String],
) -> Result<(), AppError> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM peer_group_members WHERE peer_id = ?")
        .bind(peer_id)
        .execute(&mut *tx)
        .await?;

    let now = now_utc_iso();
    let unique: BTreeSet<&str> = group_ids
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    for group_id in unique {
        sqlx::query(
            "INSERT INTO peer_group_members (group_id, peer_id, created_at) VALUES (?, ?, ?)",
        )
        .bind(group_id)
        .bind(peer_id)
        .bind(&now)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

const ACL_JOIN_SELECT: &str = "
    SELECT
        a.id,
        a.src_type,
        a.src_peer_id,
        a.src_group_id,
        sp.alias AS src_peer_alias,
        sp.tunnel_ip AS src_peer_tunnel_ip,
        sp.enabled AS src_peer_enabled,
        sg.name AS src_group_name,
        a.dst_type,
        a.dst_peer_id,
        a.dst_group_id,
        dp.alias AS dst_peer_alias,
        dp.tunnel_ip AS dst_peer_tunnel_ip,
        dp.enabled AS dst_peer_enabled,
        dg.name AS dst_group_name,
        a.proto,
        a.dst_port,
        a.bidirectional,
        a.enabled,
        a.remark,
        a.created_at,
        a.updated_at
    FROM peer_acls a
    LEFT JOIN peers sp ON sp.id = a.src_peer_id
    LEFT JOIN peer_groups sg ON sg.id = a.src_group_id
    LEFT JOIN peers dp ON dp.id = a.dst_peer_id
    LEFT JOIN peer_groups dg ON dg.id = a.dst_group_id
";

pub async fn list_peer_acls_joined(pool: &SqlitePool) -> Result<Vec<PeerAclJoinedRow>, AppError> {
    let sql = format!("{ACL_JOIN_SELECT} ORDER BY a.created_at ASC, a.id ASC");
    let rows = sqlx::query_as::<_, PeerAclJoinedRow>(&sql)
        .fetch_all(pool)
        .await?;
    Ok(rows)
}

pub async fn get_peer_acl_joined_by_id(
    pool: &SqlitePool,
    id: &str,
) -> Result<Option<PeerAclJoinedRow>, AppError> {
    let sql = format!("{ACL_JOIN_SELECT} WHERE a.id = ?");
    let row = sqlx::query_as::<_, PeerAclJoinedRow>(&sql)
        .bind(id)
        .fetch_optional(pool)
        .await?;
    Ok(row)
}

fn peer_ipv4_endpoints(peer: &PeerRow) -> Vec<String> {
    let mut endpoints = Vec::new();
    let tunnel = strip_cidr_prefix(&peer.tunnel_ip);
    if tunnel.parse::<std::net::Ipv4Addr>().is_ok() {
        endpoints.push(tunnel.to_string());
    }
    for cidr in ipam::parse_routed_subnets_csv(&peer.routed_subnets) {
        if cidr.parse::<ipnet::Ipv4Net>().is_ok() {
            endpoints.push(cidr);
        }
    }
    endpoints
}

pub fn collect_active_routed_subnets(enabled_peers: &[PeerRow]) -> Vec<String> {
    let mut subnets = BTreeSet::new();
    for peer in enabled_peers {
        if !peer.enabled {
            continue;
        }
        for cidr in ipam::parse_routed_subnets_csv(&peer.routed_subnets) {
            subnets.insert(cidr);
        }
    }
    subnets.into_iter().collect()
}

pub async fn list_active_acl_policy(
    pool: &SqlitePool,
) -> Result<crate::firewall::FirewallAclPolicy, AppError> {
    let acls = list_peer_acls_joined(pool).await?;
    let peers = list_peers(pool).await?;
    let memberships = list_peer_group_memberships(pool).await?;

    let peer_map: HashMap<String, PeerRow> =
        peers.into_iter().map(|p| (p.id.clone(), p)).collect();
    let mut group_peers: HashMap<String, Vec<String>> = HashMap::new();
    for m in memberships {
        group_peers.entry(m.group_id).or_default().push(m.peer_id);
    }

    let mut any_pairs = BTreeSet::new();
    let mut icmp_pairs = BTreeSet::new();
    let mut tcp_all_ports_pairs = BTreeSet::new();
    let mut udp_all_ports_pairs = BTreeSet::new();
    let mut tcp_port_rules = BTreeSet::new();
    let mut udp_port_rules = BTreeSet::new();

    for acl in acls {
        if !acl.enabled {
            continue;
        }

        let resolve_side = |kind: &str,
                            peer_id: Option<&str>,
                            group_id: Option<&str>|
         -> Vec<&PeerRow> {
            match kind {
                "peer" => peer_id
                    .and_then(|pid| peer_map.get(pid))
                    .filter(|p| p.enabled)
                    .into_iter()
                    .collect(),
                "group" => group_id
                    .and_then(|gid| group_peers.get(gid))
                    .map(|pids| {
                        pids.iter()
                            .filter_map(|pid| peer_map.get(pid))
                            .filter(|p| p.enabled)
                            .collect()
                    })
                    .unwrap_or_default(),
                _ => Vec::new(),
            }
        };

        let src_peers = resolve_side(
            &acl.src_type,
            acl.src_peer_id.as_deref(),
            acl.src_group_id.as_deref(),
        );
        let dst_peers = resolve_side(
            &acl.dst_type,
            acl.dst_peer_id.as_deref(),
            acl.dst_group_id.as_deref(),
        );

        for sp in &src_peers {
            let src_eps = peer_ipv4_endpoints(sp);
            if src_eps.is_empty() {
                continue;
            }
            for dp in &dst_peers {
                if sp.id == dp.id {
                    continue;
                }
                let dst_eps = peer_ipv4_endpoints(dp);
                if dst_eps.is_empty() {
                    continue;
                }
                for src_ep in &src_eps {
                    for dst_ep in &dst_eps {
                        let mut directions = vec![(src_ep.clone(), dst_ep.clone())];
                        if acl.bidirectional {
                            directions.push((dst_ep.clone(), src_ep.clone()));
                        }

                        for (s, d) in directions {
                            match (acl.proto.as_str(), acl.dst_port) {
                                ("any", _) => {
                                    any_pairs.insert((s, d));
                                }
                                ("icmp", _) => {
                                    icmp_pairs.insert((s, d));
                                }
                                ("tcp", None) => {
                                    tcp_all_ports_pairs.insert((s, d));
                                }
                                ("udp", None) => {
                                    udp_all_ports_pairs.insert((s, d));
                                }
                                ("tcp", Some(port)) if (1..=65535).contains(&port) => {
                                    tcp_port_rules.insert((s, d, port as u16));
                                }
                                ("udp", Some(port)) if (1..=65535).contains(&port) => {
                                    udp_port_rules.insert((s, d, port as u16));
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(crate::firewall::FirewallAclPolicy {
        any_pairs: any_pairs.into_iter().collect(),
        icmp_pairs: icmp_pairs.into_iter().collect(),
        tcp_all_ports_pairs: tcp_all_ports_pairs.into_iter().collect(),
        udp_all_ports_pairs: udp_all_ports_pairs.into_iter().collect(),
        tcp_port_rules: tcp_port_rules.into_iter().collect(),
        udp_port_rules: udp_port_rules.into_iter().collect(),
    })
}

pub async fn insert_firewall_drops(
    pool: &SqlitePool,
    drops: &[NewFirewallDrop],
) -> Result<usize, AppError> {
    if drops.is_empty() {
        return Ok(0);
    }
    let mut tx = pool.begin().await?;
    let mut inserted = 0usize;
    for drop in drops {
        let res = sqlx::query(
            "INSERT OR IGNORE INTO firewall_drops (
                occurred_at, src_ip, src_port, src_alias_snapshot,
                dst_ip, dst_port, dst_alias_snapshot,
                proto, packet_len, in_iface, out_iface, reason, journal_cursor
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&drop.occurred_at)
        .bind(&drop.src_ip)
        .bind(drop.src_port)
        .bind(&drop.src_alias_snapshot)
        .bind(&drop.dst_ip)
        .bind(drop.dst_port)
        .bind(&drop.dst_alias_snapshot)
        .bind(&drop.proto)
        .bind(drop.packet_len)
        .bind(&drop.in_iface)
        .bind(&drop.out_iface)
        .bind(&drop.reason)
        .bind(&drop.journal_cursor)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() > 0 {
            inserted += 1;
        }
    }
    tx.commit().await?;
    Ok(inserted)
}

pub async fn list_firewall_drops(
    pool: &SqlitePool,
    proto_filter: Option<&str>,
    query_str: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<FirewallDropRow>, i64), AppError> {
    let mut count_qb = QueryBuilder::<Sqlite>::new("SELECT COUNT(*) FROM firewall_drops WHERE 1=1");
    let mut list_qb = QueryBuilder::<Sqlite>::new(
        "SELECT id, occurred_at, src_ip, src_port, src_alias_snapshot,
                dst_ip, dst_port, dst_alias_snapshot, proto, packet_len,
                in_iface, out_iface, reason, journal_cursor
         FROM firewall_drops WHERE 1=1",
    );

    if let Some(proto) = proto_filter.filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case("all")) {
        let upper = proto.to_ascii_uppercase();
        count_qb.push(" AND proto = ");
        count_qb.push_bind(upper.clone());
        list_qb.push(" AND proto = ");
        list_qb.push_bind(upper);
    }

    if let Some(q) = query_str.map(str::trim).filter(|s| !s.is_empty()) {
        let pattern = format!("%{q}%");
        for qb in [&mut count_qb, &mut list_qb] {
            qb.push(" AND (src_ip LIKE ");
            qb.push_bind(pattern.clone());
            qb.push(" OR dst_ip LIKE ");
            qb.push_bind(pattern.clone());
            qb.push(" OR src_alias_snapshot LIKE ");
            qb.push_bind(pattern.clone());
            qb.push(" OR dst_alias_snapshot LIKE ");
            qb.push_bind(pattern.clone());
            qb.push(" OR CAST(src_port AS TEXT) LIKE ");
            qb.push_bind(pattern.clone());
            qb.push(" OR CAST(dst_port AS TEXT) LIKE ");
            qb.push_bind(pattern.clone());
            qb.push(" OR proto LIKE ");
            qb.push_bind(pattern.clone());
            qb.push(")");
        }
    }

    list_qb.push(" ORDER BY occurred_at DESC, id DESC LIMIT ");
    list_qb.push_bind(limit);
    list_qb.push(" OFFSET ");
    list_qb.push_bind(offset);

    let (total,): (i64,) = count_qb.build_query_as().fetch_one(pool).await?;
    let items: Vec<FirewallDropRow> = list_qb.build_query_as().fetch_all(pool).await?;
    Ok((items, total))
}

pub async fn clear_firewall_drops(pool: &SqlitePool) -> Result<u64, AppError> {
    let res = sqlx::query("DELETE FROM firewall_drops")
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

pub async fn prune_old_firewall_drops(
    pool: &SqlitePool,
    retention_days: u64,
) -> Result<u64, AppError> {
    let cutoff = format_utc(now_utc() - Duration::days(retention_days.max(1) as i64));
    let res = sqlx::query("DELETE FROM firewall_drops WHERE occurred_at < ?")
        .bind(cutoff)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}
