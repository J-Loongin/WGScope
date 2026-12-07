use chrono::{DateTime, Utc};
use std::time::Duration;

use crate::{config_render, db, error::AppError, firewall, peer_traffic, state::AppState};

pub fn is_peer_expired(expires_at: Option<&str>, now: DateTime<Utc>) -> bool {
    let Some(raw) = expires_at else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    DateTime::parse_from_rfc3339(trimmed)
        .map(|dt| dt.with_timezone(&Utc) <= now)
        .unwrap_or(false)
}

pub fn parse_future_expires_at(raw: &str, now: DateTime<Utc>) -> Result<String, AppError> {
    let trimmed = raw.trim();
    let dt = DateTime::parse_from_rfc3339(trimmed)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| AppError::validation("expires_at must be a valid ISO-8601 UTC timestamp"))?;
    if dt <= now {
        return Err(AppError::validation(
            "expires_at must be strictly in the future",
        ));
    }
    Ok(db::format_utc(dt))
}

pub async fn sweep_expired_peers(state: &AppState) -> Result<usize, AppError> {
    let candidates = db::list_enabled_peers_with_expiry(&state.db).await?;
    let now = db::now_utc();
    let expired_peers: Vec<db::PeerRow> = candidates
        .into_iter()
        .filter(|p| is_peer_expired(p.expires_at.as_deref(), now))
        .collect();

    if expired_peers.is_empty() {
        return Ok(0);
    }

    let iface = db::get_interface(&state.db).await?;
    if iface.configured {
        if let Err(err) =
            peer_traffic::sync_peer_traffic_counters(&state.db, state.wg.as_ref(), &iface.name)
                .await
        {
            tracing::warn!(
                error = %err,
                interface = %iface.name,
                "Failed to snapshot peer traffic counters prior to expiry revocation"
            );
        }
    }

    let now_iso = db::format_utc(now);
    let mut tx = state.db.begin().await?;
    for peer in &expired_peers {
        sqlx::query(
            "UPDATE peers
             SET enabled = 0, last_kernel_rx_bytes = 0, last_kernel_tx_bytes = 0, updated_at = ?
             WHERE id = ?",
        )
        .bind(&now_iso)
        .bind(&peer.id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    if iface.configured {
        let enabled_peers = db::list_enabled_peers(&state.db).await?;
        let rendered = config_render::render_server_config(&iface, &enabled_peers, false);
        for peer in &expired_peers {
            state
                .wg
                .remove_peer(&iface.name, &peer.public_key, &rendered)
                .await?;
        }
        let active_subnets = db::collect_active_routed_subnets(&enabled_peers);
        state.wg.sync_routes(&iface.name, &active_subnets).await?;
        let active_limits = crate::routes::peers::collect_active_rate_limits(&enabled_peers);
        state.wg.sync_rate_limits(&iface.name, &active_limits).await?;
    }

    firewall::sync_firewall_from_db(&state.db, state.firewall.as_ref()).await?;

    for peer in &expired_peers {
        db::insert_audit_log(
            &state.db,
            "system",
            "peer.expire",
            &format!("{} ({})", peer.alias, peer.tunnel_ip),
            serde_json::json!({
                "peer_id": peer.id,
                "expires_at": peer.expires_at,
            }),
        )
        .await?;
    }

    Ok(expired_peers.len())
}

pub async fn sweep_quota_exceeded_peers(state: &AppState) -> Result<usize, AppError> {
    let candidates = db::list_enabled_peers_with_quota(&state.db).await?;
    if candidates.is_empty() {
        return Ok(0);
    }

    let iface = db::get_interface(&state.db).await?;
    if iface.configured {
        if let Err(err) =
            peer_traffic::sync_peer_traffic_counters(&state.db, state.wg.as_ref(), &iface.name)
                .await
        {
            tracing::warn!(
                error = %err,
                interface = %iface.name,
                "Failed to sync peer traffic counters during quota sweep"
            );
        }
    }

    let refreshed = db::list_enabled_peers_with_quota(&state.db).await?;
    let exceeded_peers: Vec<db::PeerRow> = refreshed
        .into_iter()
        .filter(|p| {
            let Some(limit) = p.quota_bytes.filter(|&q| q > 0) else {
                return false;
            };
            let total = p.total_rx_bytes.saturating_add(p.total_tx_bytes).max(0);
            let used = total.saturating_sub(p.quota_base_bytes.max(0));
            used >= limit
        })
        .collect();

    if exceeded_peers.is_empty() {
        return Ok(0);
    }

    let now_iso = db::format_utc(db::now_utc());
    let mut tx = state.db.begin().await?;
    for peer in &exceeded_peers {
        sqlx::query(
            "UPDATE peers
             SET enabled = 0, quota_exceeded_at = ?, last_kernel_rx_bytes = 0, last_kernel_tx_bytes = 0, updated_at = ?
             WHERE id = ?",
        )
        .bind(&now_iso)
        .bind(&now_iso)
        .bind(&peer.id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    if iface.configured {
        let enabled_peers = db::list_enabled_peers(&state.db).await?;
        let rendered = config_render::render_server_config(&iface, &enabled_peers, false);
        for peer in &exceeded_peers {
            state
                .wg
                .remove_peer(&iface.name, &peer.public_key, &rendered)
                .await?;
        }
        let active_subnets = db::collect_active_routed_subnets(&enabled_peers);
        state.wg.sync_routes(&iface.name, &active_subnets).await?;
        let active_limits = crate::routes::peers::collect_active_rate_limits(&enabled_peers);
        state.wg.sync_rate_limits(&iface.name, &active_limits).await?;
    }

    firewall::sync_firewall_from_db(&state.db, state.firewall.as_ref()).await?;

    for peer in &exceeded_peers {
        let total = peer.total_rx_bytes.saturating_add(peer.total_tx_bytes).max(0);
        let used = total.saturating_sub(peer.quota_base_bytes.max(0));
        db::insert_audit_log(
            &state.db,
            "system",
            "peer.quota_exceeded",
            &format!("{} ({})", peer.alias, peer.tunnel_ip),
            serde_json::json!({
                "peer_id": peer.id,
                "quota_bytes": peer.quota_bytes,
                "used_bytes": used,
            }),
        )
        .await?;
    }

    Ok(exceeded_peers.len())
}

pub async fn run_peer_expiry_loop(state: AppState) {
    let interval_secs = state.peer_expiry_check_secs.max(1);
    let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
    // Skip the immediate first tick since boot reconciliation runs an initial sweep
    ticker.tick().await;

    loop {
        ticker.tick().await;
        match sweep_expired_peers(&state).await {
            Ok(count) if count > 0 => {
                tracing::info!(revoked_count = count, "Revoked expired WireGuard peers");
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(error = %err, "Peer expiry sweep failed");
            }
        }
        match sweep_quota_exceeded_peers(&state).await {
            Ok(count) if count > 0 => {
                tracing::info!(
                    revoked_count = count,
                    "Revoked quota-exceeded WireGuard peers"
                );
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(error = %err, "Peer quota sweep failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        firewall::mock::MockFirewall,
        flow::mock::MockFlowCollector,
        wg::{PeerRuntimeStats, WgInterfaceSpec, WgPeerSpec, WireGuardDriver, mock::MockWireGuardDriver},
    };
    use chrono::Duration as ChronoDuration;
    use std::path::PathBuf;
    use std::sync::Arc;

    #[test]
    fn validates_future_expires_at() {
        let now = DateTime::parse_from_rfc3339("2026-12-07T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert!(parse_future_expires_at("not-a-timestamp", now).is_err());
        assert!(parse_future_expires_at("2026-12-07T11:59:59Z", now).is_err());
        assert!(parse_future_expires_at("2026-12-07T12:00:00Z", now).is_err());
        assert!(parse_future_expires_at("2026-12-07T20:00:00+08:00", now).is_err());
        let ok = parse_future_expires_at("2026-12-07T21:00:00+08:00", now).unwrap();
        assert_eq!(ok, "2026-12-07T13:00:00Z");
    }

    #[tokio::test]
    async fn sweep_expired_peers_snapshots_traffic_revokes_and_audits() {
        let pool = db::init_in_memory_db().await.unwrap();
        let wg = Arc::new(MockWireGuardDriver::new());
        let fw = Arc::new(MockFirewall::new());
        let flows = Arc::new(MockFlowCollector::new());
        let state = AppState {
            db: pool.clone(),
            wg: wg.clone(),
            firewall: fw.clone(),
            flows,
            share_links: Arc::new(crate::share_links::ShareLinkStore::new()),
            driver_mode: "mock",
            secure_cookie: false,
            wg_conf_path: PathBuf::from("/tmp/wgscope-test-wg0.conf"),
            flow_retention_days: 30,
            flow_flush_interval_secs: 10,
            peer_expiry_check_secs: 30,
        };

        let now = db::now_utc();
        let past_iso = db::format_utc(now - ChronoDuration::minutes(5));
        let future_iso = db::format_utc(now + ChronoDuration::hours(2));
        let now_iso = db::format_utc(now);

        sqlx::query(
            "UPDATE wg_interface SET configured = 1, private_key = 'SRV_PRIV', public_key = 'SRV_PUB', updated_at = ? WHERE id = 1",
        )
        .bind(&now_iso)
        .execute(&pool)
        .await
        .unwrap();

        for (id, alias, ip, pubkey, exp) in [
            ("p-exp", "expired-peer", "10.88.0.2/32", "PUB_EXP", Some(past_iso.as_str())),
            ("p-ok", "active-peer", "10.88.0.3/32", "PUB_OK", Some(future_iso.as_str())),
            ("p-perm", "perm-peer", "10.88.0.4/32", "PUB_PERM", None),
        ] {
            sqlx::query(
                "INSERT INTO peers (id, alias, remark, tunnel_ip, public_key, preshared_key, client_allowed_ips, persistent_keepalive, enabled, expires_at, created_at, updated_at)
                 VALUES (?, ?, '', ?, ?, NULL, '10.88.0.0/24', 25, 1, ?, ?, ?)",
            )
            .bind(id)
            .bind(alias)
            .bind(ip)
            .bind(pubkey)
            .bind(exp)
            .bind(&now_iso)
            .bind(&now_iso)
            .execute(&pool)
            .await
            .unwrap();
        }

        // Add ACL involving expired peer
        sqlx::query(
            "INSERT INTO peer_acls (id, src_peer_id, dst_peer_id, proto, dst_port, bidirectional, enabled, remark, created_at, updated_at)
             VALUES ('acl-1', 'p-exp', 'p-ok', 'any', NULL, 1, 1, '', ?, ?)",
        )
        .bind(&now_iso)
        .bind(&now_iso)
        .execute(&pool)
        .await
        .unwrap();

        wg.rebuild_interface(
            &WgInterfaceSpec {
                name: "wg0".into(),
                address_cidr: "10.88.0.1/24".into(),
                listen_port: 51820,
                private_key: "SRV_PRIV".into(),
                mtu: 1420,
            },
            &[
                WgPeerSpec {
                    public_key: "PUB_EXP".into(),
                    preshared_key: None,
                    tunnel_ip: "10.88.0.2/32".into(),
                    routed_subnets: Vec::new(),
                    persistent_keepalive: 25,
                },
                WgPeerSpec {
                    public_key: "PUB_OK".into(),
                    preshared_key: None,
                    tunnel_ip: "10.88.0.3/32".into(),
                    routed_subnets: Vec::new(),
                    persistent_keepalive: 25,
                },
                WgPeerSpec {
                    public_key: "PUB_PERM".into(),
                    preshared_key: None,
                    tunnel_ip: "10.88.0.4/32".into(),
                    routed_subnets: Vec::new(),
                    persistent_keepalive: 25,
                },
            ],
            "",
        )
        .await
        .unwrap();

        wg.set_mock_peer_stats(
            "PUB_EXP",
            PeerRuntimeStats {
                rx_bytes: 4096,
                tx_bytes: 8192,
                ..Default::default()
            },
        );
        firewall::sync_firewall_from_db(&pool, fw.as_ref()).await.unwrap();
        assert!(!fw.allowed_pairs().is_empty());

        let revoked = sweep_expired_peers(&state).await.unwrap();
        assert_eq!(revoked, 1);

        // Second sweep is a no-op
        assert_eq!(sweep_expired_peers(&state).await.unwrap(), 0);

        let exp_row = db::get_peer_by_id(&pool, "p-exp").await.unwrap().unwrap();
        assert!(!exp_row.enabled);
        assert_eq!(exp_row.total_rx_bytes, 4096);
        assert_eq!(exp_row.total_tx_bytes, 8192);
        assert_eq!(exp_row.last_kernel_rx_bytes, 0);
        assert_eq!(exp_row.last_kernel_tx_bytes, 0);

        let ok_row = db::get_peer_by_id(&pool, "p-ok").await.unwrap().unwrap();
        assert!(ok_row.enabled);

        assert!(!wg.active_peer_keys().contains(&"PUB_EXP".to_string()));
        assert!(wg.active_peer_keys().contains(&"PUB_OK".to_string()));
        assert!(wg.active_peer_keys().contains(&"PUB_PERM".to_string()));
        assert!(fw.allowed_pairs().is_empty());

        let audit: db::AuditLogRow = sqlx::query_as(
            "SELECT id, actor, action, target, details, created_at FROM audit_logs ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audit.actor, "system");
        assert_eq!(audit.action, "peer.expire");
        assert!(audit.target.contains("expired-peer"));
    }
}
