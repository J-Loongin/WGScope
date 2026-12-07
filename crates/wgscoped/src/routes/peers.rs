use axum::{
    Json,
    body::Bytes,
    extract::{Path, Query, State},
    http::StatusCode,
};
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use uuid::Uuid;

use crate::{
    auth::AuthUser,
    config_render::{self, ClientConfigParams},
    crypto, db,
    error::AppError,
    firewall, ipam, peer_expiry, peer_traffic,
    routes::interface::peers_to_wg_specs,
    state::AppState,
    wg::{PeerRuntimeStats, WgPeerRateLimit, WgPeerSpec},
};

const ONE_TIME_WARNING: &str = "Client private key is generated once and is not stored on the server. Save or scan this configuration now.";
const HANDSHAKE_ONLINE_WINDOW_SECS: i64 = 180;

#[derive(Serialize)]
pub struct PeerRuntimeDto {
    pub online: bool,
    pub endpoint: Option<String>,
    pub last_handshake_at: Option<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Serialize, Clone)]
pub struct PeerGroupSummary {
    pub id: String,
    pub name: String,
}

#[derive(Serialize)]
pub struct PeerWithRuntime {
    pub id: String,
    pub alias: String,
    pub remark: String,
    pub tunnel_ip: String,
    pub public_key: String,
    pub has_preshared_key: bool,
    pub client_allowed_ips: String,
    pub routed_subnets: Vec<String>,
    pub groups: Vec<PeerGroupSummary>,
    pub persistent_keepalive: i64,
    pub enabled: bool,
    pub expires_at: Option<String>,
    pub expired: bool,
    pub lifetime_rx_bytes: u64,
    pub lifetime_tx_bytes: u64,
    pub quota_bytes: Option<i64>,
    pub quota_used_bytes: u64,
    pub quota_exceeded: bool,
    pub quota_exceeded_at: Option<String>,
    pub rate_limit_down_kbps: Option<u32>,
    pub rate_limit_up_kbps: Option<u32>,
    pub created_at: String,
    pub updated_at: String,
    pub runtime: PeerRuntimeDto,
}

pub fn collect_active_rate_limits(enabled_peers: &[db::PeerRow]) -> Vec<WgPeerRateLimit> {
    enabled_peers
        .iter()
        .filter_map(|p| {
            let down_kbps = p
                .rate_limit_down_kbps
                .and_then(|v| u32::try_from(v).ok())
                .filter(|&v| v > 0);
            let up_kbps = p
                .rate_limit_up_kbps
                .and_then(|v| u32::try_from(v).ok())
                .filter(|&v| v > 0);
            if down_kbps.is_none() && up_kbps.is_none() {
                return None;
            }
            Some(WgPeerRateLimit {
                tunnel_ip: p.tunnel_ip.clone(),
                down_kbps,
                up_kbps,
            })
        })
        .collect()
}

fn validate_quota_bytes(raw: Option<i64>) -> Result<Option<i64>, AppError> {
    match raw {
        None | Some(0) => Ok(None),
        Some(v) if v > 0 => Ok(Some(v)),
        Some(_) => Err(AppError::validation(
            "quota_bytes must be positive or 0/null for unlimited",
        )),
    }
}

fn validate_rate_limit_kbps(raw: Option<u32>, label: &str) -> Result<Option<i64>, AppError> {
    match raw {
        None | Some(0) => Ok(None),
        Some(v) if (64..=10_000_000).contains(&v) => Ok(Some(i64::from(v))),
        Some(_) => Err(AppError::validation(format!(
            "{label} must be 0 (unlimited) or between 64 and 10000000 Kbps"
        ))),
    }
}

pub fn compute_quota_used_bytes(peer: &db::PeerRow, lifetime_rx: u64, lifetime_tx: u64) -> u64 {
    let total = lifetime_rx.saturating_add(lifetime_tx);
    let base = u64::try_from(peer.quota_base_bytes.max(0)).unwrap_or(0);
    total.saturating_sub(base)
}

#[derive(Serialize)]
pub struct ProvisioningDto {
    pub one_time_warning: &'static str,
    pub client_config: String,
}

#[derive(Serialize)]
pub struct PeerProvisioningResponse {
    pub peer: PeerWithRuntime,
    pub provisioning: ProvisioningDto,
}

pub fn build_peer_with_runtime(
    peer: &db::PeerRow,
    stats: Option<&PeerRuntimeStats>,
    now_epoch: i64,
) -> PeerWithRuntime {
    build_peer_with_runtime_and_groups(peer, stats, now_epoch, Vec::new())
}

pub fn build_peer_with_runtime_and_groups(
    peer: &db::PeerRow,
    stats: Option<&PeerRuntimeStats>,
    now_epoch: i64,
    groups: Vec<PeerGroupSummary>,
) -> PeerWithRuntime {
    let runtime = match stats {
        Some(s) if peer.enabled => {
            let handshake_secs = s.last_handshake_epoch_secs.filter(|&t| t > 0);
            let online = handshake_secs
                .map(|t| now_epoch.saturating_sub(t) <= HANDSHAKE_ONLINE_WINDOW_SECS && t <= now_epoch + 5)
                .unwrap_or(false);
            let last_handshake_at = handshake_secs
                .and_then(|t| DateTime::from_timestamp(t, 0))
                .map(db::format_utc);
            PeerRuntimeDto {
                online,
                endpoint: s.endpoint.clone(),
                last_handshake_at,
                rx_bytes: s.rx_bytes,
                tx_bytes: s.tx_bytes,
            }
        }
        Some(s) => PeerRuntimeDto {
            online: false,
            endpoint: s.endpoint.clone(),
            last_handshake_at: s
                .last_handshake_epoch_secs
                .filter(|&t| t > 0)
                .and_then(|t| DateTime::from_timestamp(t, 0))
                .map(db::format_utc),
            rx_bytes: s.rx_bytes,
            tx_bytes: s.tx_bytes,
        },
        None => PeerRuntimeDto {
            online: false,
            endpoint: None,
            last_handshake_at: None,
            rx_bytes: 0,
            tx_bytes: 0,
        },
    };

    let now_dt = DateTime::from_timestamp(now_epoch, 0).unwrap_or_else(db::now_utc);
    let expired = peer_expiry::is_peer_expired(peer.expires_at.as_deref(), now_dt);
    let (lifetime_rx_bytes, lifetime_tx_bytes) = peer_traffic::compute_lifetime_bytes(peer, stats);
    let quota_used_bytes = compute_quota_used_bytes(peer, lifetime_rx_bytes, lifetime_tx_bytes);
    let quota_exceeded = peer.quota_exceeded_at.is_some()
        || peer
            .quota_bytes
            .filter(|&q| q > 0)
            .is_some_and(|q| quota_used_bytes >= q as u64);

    PeerWithRuntime {
        id: peer.id.clone(),
        alias: peer.alias.clone(),
        remark: peer.remark.clone(),
        tunnel_ip: peer.tunnel_ip.clone(),
        public_key: peer.public_key.clone(),
        has_preshared_key: peer.preshared_key.as_ref().is_some_and(|p| !p.is_empty()),
        client_allowed_ips: peer.client_allowed_ips.clone(),
        routed_subnets: ipam::parse_routed_subnets_csv(&peer.routed_subnets),
        groups,
        persistent_keepalive: peer.persistent_keepalive,
        enabled: peer.enabled,
        expires_at: peer.expires_at.clone(),
        expired,
        lifetime_rx_bytes,
        lifetime_tx_bytes,
        quota_bytes: peer.quota_bytes.filter(|&q| q > 0),
        quota_used_bytes,
        quota_exceeded,
        quota_exceeded_at: peer.quota_exceeded_at.clone(),
        rate_limit_down_kbps: peer
            .rate_limit_down_kbps
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v > 0),
        rate_limit_up_kbps: peer
            .rate_limit_up_kbps
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v > 0),
        created_at: peer.created_at.clone(),
        updated_at: peer.updated_at.clone(),
        runtime,
    }
}

async fn build_peer_groups_map(
    pool: &sqlx::SqlitePool,
) -> Result<HashMap<String, Vec<PeerGroupSummary>>, AppError> {
    let memberships = db::list_peer_group_memberships(pool).await?;
    let mut map: HashMap<String, Vec<PeerGroupSummary>> = HashMap::new();
    for m in memberships {
        map.entry(m.peer_id).or_default().push(PeerGroupSummary {
            id: m.group_id,
            name: m.group_name,
        });
    }
    Ok(map)
}

async fn validate_group_ids(
    pool: &sqlx::SqlitePool,
    raw_ids: &[String],
) -> Result<Vec<String>, AppError> {
    let unique: Vec<String> = raw_ids
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if unique.is_empty() {
        return Ok(Vec::new());
    }
    let existing: BTreeSet<String> = db::list_peer_groups(pool)
        .await?
        .into_iter()
        .map(|g| g.id)
        .collect();
    for id in &unique {
        if !existing.contains(id) {
            return Err(AppError::validation(format!("Unknown group_id: {id}")));
        }
    }
    Ok(unique)
}

#[derive(Deserialize)]
pub struct ListPeersQuery {
    pub q: Option<String>,
    pub status: Option<String>,
    pub group_id: Option<String>,
}

#[derive(Serialize)]
pub struct ListPeersResponse {
    pub items: Vec<PeerWithRuntime>,
}

pub async fn list_peers(
    State(state): State<AppState>,
    _auth: AuthUser,
    Query(query): Query<ListPeersQuery>,
) -> Result<Json<ListPeersResponse>, AppError> {
    let iface = db::get_interface(&state.db).await?;
    let peers = db::list_peers(&state.db).await?;
    let mut groups_map = build_peer_groups_map(&state.db).await?;
    let runtime_map = if iface.configured {
        state.wg.peer_stats(&iface.name).await?
    } else {
        Default::default()
    };

    let q_lower = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);
    let status_filter = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("all");
    let group_filter = query
        .group_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all");

    let now_epoch = db::now_utc().timestamp();
    let mut items = Vec::with_capacity(peers.len());

    for peer in &peers {
        let peer_groups = groups_map.remove(&peer.id).unwrap_or_default();
        if let Some(gid) = group_filter {
            if !peer_groups.iter().any(|g| g.id == gid) {
                continue;
            }
        }

        let dto = build_peer_with_runtime_and_groups(
            peer,
            runtime_map.get(&peer.public_key),
            now_epoch,
            peer_groups,
        );

        if let Some(ref q) = q_lower {
            let matches_q = dto.alias.to_lowercase().contains(q)
                || dto.tunnel_ip.to_lowercase().contains(q)
                || dto.remark.to_lowercase().contains(q)
                || dto
                    .routed_subnets
                    .iter()
                    .any(|s| s.to_lowercase().contains(q))
                || dto.groups.iter().any(|g| g.name.to_lowercase().contains(q));
            if !matches_q {
                continue;
            }
        }

        let matches_status = match status_filter {
            "all" => true,
            "online" => dto.enabled && dto.runtime.online,
            "offline" => dto.enabled && !dto.runtime.online,
            "disabled" => !dto.enabled,
            "expired" => dto.expired,
            other => {
                return Err(AppError::validation(format!(
                    "Invalid status filter: {other}"
                )));
            }
        };

        if matches_status {
            items.push(dto);
        }
    }

    Ok(Json(ListPeersResponse { items }))
}

fn default_client_allowed_ips(
    wg_address_cidr: &str,
    existing_peers: &[db::PeerRow],
    self_routed_subnets: &[String],
) -> Result<String, AppError> {
    let wg_subnet = ipam::network_cidr_string(wg_address_cidr)?;
    let self_set: BTreeSet<&str> = self_routed_subnets.iter().map(String::as_str).collect();
    let mut advertised = BTreeSet::new();
    for peer in existing_peers {
        if !peer.enabled {
            continue;
        }
        for subnet in ipam::parse_routed_subnets_csv(&peer.routed_subnets) {
            if subnet != wg_subnet && !self_set.contains(subnet.as_str()) {
                advertised.insert(subnet);
            }
        }
    }
    let mut allowed = Vec::with_capacity(1 + advertised.len());
    allowed.push(wg_subnet);
    allowed.extend(advertised);
    Ok(allowed.join(", "))
}

#[derive(Deserialize)]
pub struct CreatePeerRequest {
    pub alias: String,
    pub remark: Option<String>,
    pub tunnel_ip: Option<String>,
    pub client_allowed_ips: Option<String>,
    pub routed_subnets: Option<Vec<String>>,
    pub group_ids: Option<Vec<String>>,
    pub persistent_keepalive: Option<i64>,
    pub enable_preshared_key: Option<bool>,
    pub expires_at: Option<String>,
    pub quota_bytes: Option<i64>,
    pub rate_limit_down_kbps: Option<u32>,
    pub rate_limit_up_kbps: Option<u32>,
}

pub async fn create_peer(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<CreatePeerRequest>,
) -> Result<(StatusCode, Json<PeerProvisioningResponse>), AppError> {
    let iface = db::get_interface(&state.db).await?;
    if !iface.configured {
        return Err(AppError::interface_not_configured(StatusCode::CONFLICT));
    }
    let server_pub = iface
        .public_key
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::interface_not_configured(StatusCode::CONFLICT))?;

    let alias = req.alias.trim().to_string();
    if alias.is_empty() || alias.chars().count() > 64 {
        return Err(AppError::validation(
            "Peer alias must be between 1 and 64 characters",
        ));
    }
    let remark = req.remark.unwrap_or_default().trim().to_string();

    let existing_peers = db::list_peers(&state.db).await?;
    let existing_ips: Vec<String> = existing_peers
        .iter()
        .map(|p| p.tunnel_ip.clone())
        .collect();

    let tunnel_ip = match req.tunnel_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(requested) => {
            ipam::validate_requested_tunnel_ip(&iface.address_cidr, requested, &existing_ips)?
        }
        None => ipam::allocate_next_tunnel_ip(&iface.address_cidr, &existing_ips)?,
    };

    let other_subnets: Vec<String> = existing_peers
        .iter()
        .flat_map(|p| ipam::parse_routed_subnets_csv(&p.routed_subnets))
        .collect();
    let routed_subnets_vec = match req.routed_subnets.as_deref() {
        Some(raw) => ipam::validate_routed_subnets(&iface.address_cidr, raw, &other_subnets)?,
        None => Vec::new(),
    };
    let routed_subnets_csv = routed_subnets_vec.join(", ");

    let client_allowed_ips = match req
        .client_allowed_ips
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => ipam::validate_allowed_ips(raw)?,
        None => default_client_allowed_ips(
            &iface.address_cidr,
            &existing_peers,
            &routed_subnets_vec,
        )?,
    };

    let group_ids = match req.group_ids.as_deref() {
        Some(raw) => validate_group_ids(&state.db, raw).await?,
        None => Vec::new(),
    };

    let persistent_keepalive = req.persistent_keepalive.unwrap_or(25);
    if !(0..=65535).contains(&persistent_keepalive) {
        return Err(AppError::validation(
            "persistent_keepalive must be between 0 and 65535",
        ));
    }

    let enable_psk = req.enable_preshared_key.unwrap_or(true);
    let now_dt = db::now_utc();
    let expires_at = match req.expires_at {
        Some(raw) => Some(peer_expiry::parse_future_expires_at(&raw, now_dt)?),
        None => None,
    };
    let quota_bytes = validate_quota_bytes(req.quota_bytes)?;
    let rate_limit_down_kbps =
        validate_rate_limit_kbps(req.rate_limit_down_kbps, "rate_limit_down_kbps")?;
    let rate_limit_up_kbps =
        validate_rate_limit_kbps(req.rate_limit_up_kbps, "rate_limit_up_kbps")?;

    // Generated in memory ONLY; client_kp.private_key is NEVER persisted or logged.
    let client_kp = crypto::generate_x25519_keypair();
    let preshared_key = if enable_psk {
        Some(crypto::generate_preshared_key())
    } else {
        None
    };

    let id = Uuid::new_v4().to_string();
    let now = db::format_utc(now_dt);

    sqlx::query(
        "INSERT INTO peers (id, alias, remark, tunnel_ip, public_key, preshared_key, client_allowed_ips, routed_subnets, persistent_keepalive, enabled, expires_at, quota_bytes, quota_base_bytes, quota_exceeded_at, rate_limit_down_kbps, rate_limit_up_kbps, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, 0, NULL, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&alias)
    .bind(&remark)
    .bind(&tunnel_ip)
    .bind(&client_kp.public_key)
    .bind(&preshared_key)
    .bind(&client_allowed_ips)
    .bind(&routed_subnets_csv)
    .bind(persistent_keepalive)
    .bind(&expires_at)
    .bind(quota_bytes)
    .bind(rate_limit_down_kbps)
    .bind(rate_limit_up_kbps)
    .bind(&now)
    .bind(&now)
    .execute(&state.db)
    .await?;

    if !group_ids.is_empty() {
        db::set_peer_groups(&state.db, &id, &group_ids).await?;
    }

    let created = db::get_peer_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::internal("Created peer not found"))?;

    let enabled_peers = db::list_enabled_peers(&state.db).await?;
    let rendered = config_render::render_server_config(&iface, &enabled_peers, false);
    let wg_spec = WgPeerSpec {
        public_key: created.public_key.clone(),
        preshared_key: created.preshared_key.clone(),
        tunnel_ip: created.tunnel_ip.clone(),
        routed_subnets: routed_subnets_vec.clone(),
        persistent_keepalive: created.persistent_keepalive as u16,
    };
    state.wg.upsert_peer(&iface.name, &wg_spec, &rendered).await?;
    let active_subnets = db::collect_active_routed_subnets(&enabled_peers);
    state.wg.sync_routes(&iface.name, &active_subnets).await?;
    let active_limits = collect_active_rate_limits(&enabled_peers);
    state.wg.sync_rate_limits(&iface.name, &active_limits).await?;
    firewall::sync_firewall_from_db(&state.db, state.firewall.as_ref()).await?;

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "peer.create",
        &format!("{alias} ({tunnel_ip})"),
        serde_json::json!({
            "has_preshared_key": enable_psk,
            "expires_at": created.expires_at,
            "routed_subnets": routed_subnets_vec,
            "group_ids": group_ids,
            "quota_bytes": created.quota_bytes,
            "rate_limit_down_kbps": created.rate_limit_down_kbps,
            "rate_limit_up_kbps": created.rate_limit_up_kbps,
        }),
    )
    .await?;

    let client_config = config_render::render_client_config(&ClientConfigParams {
        client_private_key: &client_kp.private_key,
        tunnel_ip: &created.tunnel_ip,
        dns: &iface.dns,
        mtu: iface.mtu,
        server_public_key: server_pub,
        preshared_key: created.preshared_key.as_deref(),
        endpoint: &iface.endpoint,
        listen_port: iface.listen_port,
        client_allowed_ips: &created.client_allowed_ips,
        persistent_keepalive: created.persistent_keepalive,
    });

    let groups_map = build_peer_groups_map(&state.db).await?;
    let dto = build_peer_with_runtime_and_groups(
        &created,
        None,
        db::now_utc().timestamp(),
        groups_map.get(&created.id).cloned().unwrap_or_default(),
    );
    Ok((
        StatusCode::CREATED,
        Json(PeerProvisioningResponse {
            peer: dto,
            provisioning: ProvisioningDto {
                one_time_warning: ONE_TIME_WARNING,
                client_config,
            },
        }),
    ))
}

fn deserialize_double_option<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
pub struct UpdatePeerRequest {
    pub alias: Option<String>,
    pub remark: Option<String>,
    pub client_allowed_ips: Option<String>,
    pub routed_subnets: Option<Vec<String>>,
    pub group_ids: Option<Vec<String>>,
    pub persistent_keepalive: Option<i64>,
    pub enabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub expires_at: Option<Option<String>>,
    pub quota_bytes: Option<i64>,
    pub reset_quota: Option<bool>,
    pub rate_limit_down_kbps: Option<u32>,
    pub rate_limit_up_kbps: Option<u32>,
}

pub async fn update_peer(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    Json(req): Json<UpdatePeerRequest>,
) -> Result<Json<PeerWithRuntime>, AppError> {
    let existing = db::get_peer_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("Peer not found"))?;

    let alias = match req.alias {
        Some(a) => {
            let trimmed = a.trim().to_string();
            if trimmed.is_empty() || trimmed.chars().count() > 64 {
                return Err(AppError::validation(
                    "Peer alias must be between 1 and 64 characters",
                ));
            }
            trimmed
        }
        None => existing.alias.clone(),
    };

    let remark = match req.remark {
        Some(r) => r.trim().to_string(),
        None => existing.remark.clone(),
    };

    let client_allowed_ips = match req.client_allowed_ips {
        Some(raw) => ipam::validate_allowed_ips(&raw)?,
        None => existing.client_allowed_ips.clone(),
    };

    let persistent_keepalive = match req.persistent_keepalive {
        Some(k) => {
            if !(0..=65535).contains(&k) {
                return Err(AppError::validation(
                    "persistent_keepalive must be between 0 and 65535",
                ));
            }
            k
        }
        None => existing.persistent_keepalive,
    };

    let now_dt = db::now_utc();
    let expires_at = match req.expires_at {
        None => existing.expires_at.clone(),
        Some(None) => None,
        Some(Some(raw)) => Some(peer_expiry::parse_future_expires_at(&raw, now_dt)?),
    };

    let enabled = req.enabled.unwrap_or(existing.enabled);
    if req.enabled == Some(true) && peer_expiry::is_peer_expired(expires_at.as_deref(), now_dt) {
        return Err(AppError::validation(
            "Cannot enable an expired peer unless expires_at is cleared or extended into the future",
        ));
    }

    let rate_limit_down_kbps = match req.rate_limit_down_kbps {
        Some(raw) => validate_rate_limit_kbps(Some(raw), "rate_limit_down_kbps")?,
        None => existing.rate_limit_down_kbps,
    };
    let rate_limit_up_kbps = match req.rate_limit_up_kbps {
        Some(raw) => validate_rate_limit_kbps(Some(raw), "rate_limit_up_kbps")?,
        None => existing.rate_limit_up_kbps,
    };

    let next_quota_bytes = match req.quota_bytes {
        Some(raw) => validate_quota_bytes(Some(raw))?,
        None => existing.quota_bytes.filter(|&q| q > 0),
    };
    let reset_quota = req.reset_quota.unwrap_or(false);

    let iface = db::get_interface(&state.db).await?;
    let disabling = existing.enabled && !enabled;
    if (disabling || reset_quota) && iface.configured {
        if let Err(err) = peer_traffic::sync_peer_traffic_counters(
            &state.db,
            state.wg.as_ref(),
            &iface.name,
        )
        .await
        {
            tracing::warn!(
                error = %err,
                interface = %iface.name,
                "Failed to snapshot peer traffic counters during peer update"
            );
        }
    }

    let fresh_peer = db::get_peer_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("Peer not found"))?;
    let total_lifetime = fresh_peer
        .total_rx_bytes
        .saturating_add(fresh_peer.total_tx_bytes)
        .max(0);
    let quota_base_bytes = if reset_quota {
        total_lifetime
    } else {
        fresh_peer.quota_base_bytes
    };
    let current_used = total_lifetime.saturating_sub(quota_base_bytes);
    let quota_exceeded_at = if reset_quota {
        None
    } else {
        match next_quota_bytes {
            None => None,
            Some(limit) if current_used < limit => None,
            Some(_) => fresh_peer.quota_exceeded_at.clone(),
        }
    };

    if req.enabled == Some(true) && quota_exceeded_at.is_some() {
        return Err(AppError::validation(
            "Cannot enable a peer whose traffic quota is exceeded unless quota is reset or increased",
        ));
    }

    let routed_subnets_csv = match req.routed_subnets {
        Some(raw) => {
            let all_peers = db::list_peers(&state.db).await?;
            let other_subnets: Vec<String> = all_peers
                .iter()
                .filter(|p| p.id != id)
                .flat_map(|p| ipam::parse_routed_subnets_csv(&p.routed_subnets))
                .collect();
            let validated =
                ipam::validate_routed_subnets(&iface.address_cidr, &raw, &other_subnets)?;
            validated.join(", ")
        }
        None => existing.routed_subnets.clone(),
    };

    let group_ids_opt = match req.group_ids {
        Some(raw) => Some(validate_group_ids(&state.db, &raw).await?),
        None => None,
    };

    let now = db::format_utc(now_dt);
    if enabled {
        sqlx::query(
            "UPDATE peers SET alias = ?, remark = ?, client_allowed_ips = ?, routed_subnets = ?, persistent_keepalive = ?, enabled = ?, expires_at = ?, quota_bytes = ?, quota_base_bytes = ?, quota_exceeded_at = ?, rate_limit_down_kbps = ?, rate_limit_up_kbps = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&alias)
        .bind(&remark)
        .bind(&client_allowed_ips)
        .bind(&routed_subnets_csv)
        .bind(persistent_keepalive)
        .bind(enabled)
        .bind(&expires_at)
        .bind(next_quota_bytes)
        .bind(quota_base_bytes)
        .bind(&quota_exceeded_at)
        .bind(rate_limit_down_kbps)
        .bind(rate_limit_up_kbps)
        .bind(&now)
        .bind(&id)
        .execute(&state.db)
        .await?;
    } else {
        sqlx::query(
            "UPDATE peers SET alias = ?, remark = ?, client_allowed_ips = ?, routed_subnets = ?, persistent_keepalive = ?, enabled = ?, expires_at = ?, quota_bytes = ?, quota_base_bytes = ?, quota_exceeded_at = ?, rate_limit_down_kbps = ?, rate_limit_up_kbps = ?, last_kernel_rx_bytes = 0, last_kernel_tx_bytes = 0, updated_at = ? WHERE id = ?",
        )
        .bind(&alias)
        .bind(&remark)
        .bind(&client_allowed_ips)
        .bind(&routed_subnets_csv)
        .bind(persistent_keepalive)
        .bind(enabled)
        .bind(&expires_at)
        .bind(next_quota_bytes)
        .bind(quota_base_bytes)
        .bind(&quota_exceeded_at)
        .bind(rate_limit_down_kbps)
        .bind(rate_limit_up_kbps)
        .bind(&now)
        .bind(&id)
        .execute(&state.db)
        .await?;
    }

    if let Some(ref gids) = group_ids_opt {
        db::set_peer_groups(&state.db, &id, gids).await?;
    }

    let updated = db::get_peer_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("Peer not found"))?;

    if iface.configured {
        let enabled_peers = db::list_enabled_peers(&state.db).await?;
        let rendered = config_render::render_server_config(&iface, &enabled_peers, false);
        if updated.enabled {
            let spec = WgPeerSpec {
                public_key: updated.public_key.clone(),
                preshared_key: updated.preshared_key.clone(),
                tunnel_ip: updated.tunnel_ip.clone(),
                routed_subnets: ipam::parse_routed_subnets_csv(&updated.routed_subnets),
                persistent_keepalive: updated.persistent_keepalive as u16,
            };
            state.wg.upsert_peer(&iface.name, &spec, &rendered).await?;
        } else {
            state
                .wg
                .remove_peer(&iface.name, &updated.public_key, &rendered)
                .await?;
        }
        let active_subnets = db::collect_active_routed_subnets(&enabled_peers);
        state.wg.sync_routes(&iface.name, &active_subnets).await?;
        let active_limits = collect_active_rate_limits(&enabled_peers);
        state.wg.sync_rate_limits(&iface.name, &active_limits).await?;
        let _ = peers_to_wg_specs(&enabled_peers);
    }
    firewall::sync_firewall_from_db(&state.db, state.firewall.as_ref()).await?;

    if reset_quota {
        db::insert_audit_log(
            &state.db,
            &auth.username,
            "peer.quota_reset",
            &format!("{} ({})", updated.alias, updated.tunnel_ip),
            serde_json::json!({
                "quota_bytes": updated.quota_bytes,
                "quota_base_bytes": updated.quota_base_bytes,
            }),
        )
        .await?;
    }

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "peer.update",
        &format!("{} ({})", updated.alias, updated.tunnel_ip),
        serde_json::json!({
            "enabled": updated.enabled,
            "persistent_keepalive": updated.persistent_keepalive,
            "client_allowed_ips": updated.client_allowed_ips,
            "routed_subnets": ipam::parse_routed_subnets_csv(&updated.routed_subnets),
            "expires_at": updated.expires_at,
            "quota_bytes": updated.quota_bytes,
            "rate_limit_down_kbps": updated.rate_limit_down_kbps,
            "rate_limit_up_kbps": updated.rate_limit_up_kbps,
        }),
    )
    .await?;

    let runtime_map = if iface.configured {
        state.wg.peer_stats(&iface.name).await?
    } else {
        Default::default()
    };
    let groups_map = build_peer_groups_map(&state.db).await?;
    let dto = build_peer_with_runtime_and_groups(
        &updated,
        runtime_map.get(&updated.public_key),
        db::now_utc().timestamp(),
        groups_map.get(&updated.id).cloned().unwrap_or_default(),
    );
    Ok(Json(dto))
}

fn merge_advertised_subnets_into_allowed_ips(
    current_allowed_ips: &str,
    wg_address_cidr: &str,
    all_peers: &[db::PeerRow],
    self_peer_id: &str,
    self_routed_subnets: &[String],
) -> Result<String, AppError> {
    let mut parts: Vec<String> = current_allowed_ips
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();

    // Full-tunnel peers already route all destinations via wg0.
    if parts.iter().any(|p| p == "0.0.0.0/0" || p == "::/0") {
        return Ok(parts.join(", "));
    }

    let wg_subnet = ipam::network_cidr_string(wg_address_cidr)?;
    if parts.is_empty() {
        parts.push(wg_subnet.clone());
    }

    let self_set: BTreeSet<&str> = self_routed_subnets.iter().map(String::as_str).collect();
    let existing_set: BTreeSet<&str> = parts.iter().map(String::as_str).collect();
    let mut to_add = BTreeSet::new();
    for peer in all_peers {
        if !peer.enabled || peer.id == self_peer_id {
            continue;
        }
        for subnet in ipam::parse_routed_subnets_csv(&peer.routed_subnets) {
            if subnet != wg_subnet
                && !self_set.contains(subnet.as_str())
                && !existing_set.contains(subnet.as_str())
            {
                to_add.insert(subnet);
            }
        }
    }
    parts.extend(to_add);
    Ok(parts.join(", "))
}

#[derive(Deserialize, Default)]
pub struct RotateKeysRequest {
    pub enable_preshared_key: Option<bool>,
    pub client_allowed_ips: Option<String>,
    pub sync_advertised_subnets: Option<bool>,
}

pub async fn rotate_keys(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<PeerProvisioningResponse>, AppError> {
    let req: RotateKeysRequest = if body.is_empty() {
        RotateKeysRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| AppError::validation("Invalid JSON body for rotate-keys"))?
    };

    let iface = db::get_interface(&state.db).await?;
    if !iface.configured {
        return Err(AppError::interface_not_configured(StatusCode::CONFLICT));
    }
    let server_pub = iface
        .public_key
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::interface_not_configured(StatusCode::CONFLICT))?;

    let existing = db::get_peer_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("Peer not found"))?;

    let use_psk = req
        .enable_preshared_key
        .unwrap_or_else(|| existing.preshared_key.as_ref().is_some_and(|p| !p.is_empty()));

    let next_client_allowed_ips = match req
        .client_allowed_ips
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => ipam::validate_allowed_ips(raw)?,
        None if req.sync_advertised_subnets.unwrap_or(true) => {
            let all_peers = db::list_peers(&state.db).await?;
            let self_routed_subnets = ipam::parse_routed_subnets_csv(&existing.routed_subnets);
            merge_advertised_subnets_into_allowed_ips(
                &existing.client_allowed_ips,
                &iface.address_cidr,
                &all_peers,
                &existing.id,
                &self_routed_subnets,
            )?
        }
        None => existing.client_allowed_ips.clone(),
    };

    if let Err(err) = peer_traffic::sync_peer_traffic_counters(
        &state.db,
        state.wg.as_ref(),
        &iface.name,
    )
    .await
    {
        tracing::warn!(
            error = %err,
            interface = %iface.name,
            "Failed to snapshot peer traffic counters prior to key rotation"
        );
    }

    // Generated in memory ONLY; private_key is NEVER persisted or logged.
    let new_kp = crypto::generate_x25519_keypair();
    let new_psk = if use_psk {
        Some(crypto::generate_preshared_key())
    } else {
        None
    };

    let now = db::now_utc_iso();
    sqlx::query(
        "UPDATE peers SET public_key = ?, preshared_key = ?, client_allowed_ips = ?, last_kernel_rx_bytes = 0, last_kernel_tx_bytes = 0, updated_at = ? WHERE id = ?",
    )
    .bind(&new_kp.public_key)
    .bind(&new_psk)
    .bind(&next_client_allowed_ips)
    .bind(&now)
    .bind(&id)
    .execute(&state.db)
    .await?;

    let updated = db::get_peer_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("Peer not found"))?;

    let enabled_peers = db::list_enabled_peers(&state.db).await?;
    let rendered = config_render::render_server_config(&iface, &enabled_peers, false);

    // Hot-swap peer: remove old public key, add new if enabled
    state
        .wg
        .remove_peer(&iface.name, &existing.public_key, &rendered)
        .await?;
    if updated.enabled {
        let spec = WgPeerSpec {
            public_key: updated.public_key.clone(),
            preshared_key: updated.preshared_key.clone(),
            tunnel_ip: updated.tunnel_ip.clone(),
            routed_subnets: ipam::parse_routed_subnets_csv(&updated.routed_subnets),
            persistent_keepalive: updated.persistent_keepalive as u16,
        };
        state.wg.upsert_peer(&iface.name, &spec, &rendered).await?;
    }

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "peer.rotate_keys",
        &format!("{} ({})", updated.alias, updated.tunnel_ip),
        serde_json::json!({
            "has_preshared_key": use_psk,
            "client_allowed_ips": updated.client_allowed_ips,
        }),
    )
    .await?;

    let client_config = config_render::render_client_config(&ClientConfigParams {
        client_private_key: &new_kp.private_key,
        tunnel_ip: &updated.tunnel_ip,
        dns: &iface.dns,
        mtu: iface.mtu,
        server_public_key: server_pub,
        preshared_key: updated.preshared_key.as_deref(),
        endpoint: &iface.endpoint,
        listen_port: iface.listen_port,
        client_allowed_ips: &updated.client_allowed_ips,
        persistent_keepalive: updated.persistent_keepalive,
    });

    let groups_map = build_peer_groups_map(&state.db).await?;
    let dto = build_peer_with_runtime_and_groups(
        &updated,
        None,
        db::now_utc().timestamp(),
        groups_map.get(&updated.id).cloned().unwrap_or_default(),
    );
    Ok(Json(PeerProvisioningResponse {
        peer: dto,
        provisioning: ProvisioningDto {
            one_time_warning: ONE_TIME_WARNING,
            client_config,
        },
    }))
}

pub async fn delete_peer(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> Result<StatusCode, AppError> {
    let existing = db::get_peer_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("Peer not found"))?;

    sqlx::query("DELETE FROM peers WHERE id = ?")
        .bind(&id)
        .execute(&state.db)
        .await?;

    let iface = db::get_interface(&state.db).await?;
    if iface.configured {
        let enabled_peers = db::list_enabled_peers(&state.db).await?;
        let rendered = config_render::render_server_config(&iface, &enabled_peers, false);
        state
            .wg
            .remove_peer(&iface.name, &existing.public_key, &rendered)
            .await?;
        let active_subnets = db::collect_active_routed_subnets(&enabled_peers);
        state.wg.sync_routes(&iface.name, &active_subnets).await?;
        let active_limits = collect_active_rate_limits(&enabled_peers);
        state.wg.sync_rate_limits(&iface.name, &active_limits).await?;
    }
    firewall::sync_firewall_from_db(&state.db, state.firewall.as_ref()).await?;

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "peer.delete",
        &format!("{} ({})", existing.alias, existing.tunnel_ip),
        serde_json::json!({}),
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}
