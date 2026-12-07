use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::Serialize;
use sqlx::{
    FromRow, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::path::Path;
use std::time::Duration as StdDuration;

use crate::error::AppError;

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
    pub persistent_keepalive: i64,
    pub enabled: bool,
    pub expires_at: Option<String>,
    pub total_rx_bytes: i64,
    pub total_tx_bytes: i64,
    pub last_kernel_rx_bytes: i64,
    pub last_kernel_tx_bytes: i64,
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
pub struct PeerAclRow {
    pub id: String,
    pub src_peer_id: String,
    pub dst_peer_id: String,
    pub proto: String,
    pub dst_port: Option<i64>,
    pub bidirectional: bool,
    pub enabled: bool,
    pub remark: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, FromRow)]
pub struct PeerAclJoinedRow {
    pub id: String,
    pub src_peer_id: String,
    pub src_alias: String,
    pub src_tunnel_ip: String,
    pub src_enabled: bool,
    pub dst_peer_id: String,
    pub dst_alias: String,
    pub dst_tunnel_ip: String,
    pub dst_enabled: bool,
    pub proto: String,
    pub dst_port: Option<i64>,
    pub bidirectional: bool,
    pub enabled: bool,
    pub remark: String,
    pub created_at: String,
    pub updated_at: String,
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
        "SELECT id, username, password_hash, created_at, updated_at FROM admin_users WHERE id = 1",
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
        "SELECT id, name, configured, listen_port, endpoint, address_cidr, dns, mtu, private_key, public_key, nft_isolate_clients, updated_at FROM wg_interface WHERE id = 1",
    )
    .fetch_one(pool)
    .await?;
    Ok(row)
}

const PEER_SELECT_COLS: &str = "id, alias, remark, tunnel_ip, public_key, preshared_key, client_allowed_ips, persistent_keepalive, enabled, expires_at, total_rx_bytes, total_tx_bytes, last_kernel_rx_bytes, last_kernel_tx_bytes, created_at, updated_at";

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

const ACL_JOIN_SELECT: &str = "
    SELECT
        a.id,
        a.src_peer_id,
        sp.alias AS src_alias,
        sp.tunnel_ip AS src_tunnel_ip,
        sp.enabled AS src_enabled,
        a.dst_peer_id,
        dp.alias AS dst_alias,
        dp.tunnel_ip AS dst_tunnel_ip,
        dp.enabled AS dst_enabled,
        a.proto,
        a.dst_port,
        a.bidirectional,
        a.enabled,
        a.remark,
        a.created_at,
        a.updated_at
    FROM peer_acls a
    INNER JOIN peers sp ON sp.id = a.src_peer_id
    INNER JOIN peers dp ON dp.id = a.dst_peer_id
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

pub async fn list_active_acl_policy(
    pool: &SqlitePool,
) -> Result<crate::firewall::FirewallAclPolicy, AppError> {
    use std::collections::BTreeSet;
    let acls = list_peer_acls_joined(pool).await?;

    let mut any_pairs = BTreeSet::new();
    let mut icmp_pairs = BTreeSet::new();
    let mut tcp_all_ports_pairs = BTreeSet::new();
    let mut udp_all_ports_pairs = BTreeSet::new();
    let mut tcp_port_rules = BTreeSet::new();
    let mut udp_port_rules = BTreeSet::new();

    for acl in acls {
        if !acl.enabled || !acl.src_enabled || !acl.dst_enabled {
            continue;
        }
        let src_ip = strip_cidr_prefix(&acl.src_tunnel_ip);
        let dst_ip = strip_cidr_prefix(&acl.dst_tunnel_ip);
        if src_ip.parse::<std::net::Ipv4Addr>().is_err()
            || dst_ip.parse::<std::net::Ipv4Addr>().is_err()
        {
            continue;
        }

        let mut directions = vec![(src_ip.to_string(), dst_ip.to_string())];
        if acl.bidirectional {
            directions.push((dst_ip.to_string(), src_ip.to_string()));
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

    Ok(crate::firewall::FirewallAclPolicy {
        any_pairs: any_pairs.into_iter().collect(),
        icmp_pairs: icmp_pairs.into_iter().collect(),
        tcp_all_ports_pairs: tcp_all_ports_pairs.into_iter().collect(),
        udp_all_ports_pairs: udp_all_ports_pairs.into_iter().collect(),
        tcp_port_rules: tcp_port_rules.into_iter().collect(),
        udp_port_rules: udp_port_rules.into_iter().collect(),
    })
}
