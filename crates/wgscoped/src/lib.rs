pub mod auth;
pub mod cli;
pub mod config_render;
pub mod crypto;
pub mod db;
pub mod error;
pub mod firewall;
pub mod firewall_drops;
pub mod flow;
pub mod ipam;
pub mod peer_expiry;
pub mod peer_traffic;
pub mod routes;
pub mod share_links;
pub mod state;
pub mod totp;
pub mod wg;

pub use routes::build_router;

use crate::{
    state::AppState,
    wg::{InterfaceLinkState, WgInterfaceSpec},
};

pub async fn boot_reconcile(state: &AppState) {
    // 1. Sweep any already-expired or quota-exceeded peers before bringing up wg0 / syncing nftables
    if let Err(err) = peer_expiry::sweep_expired_peers(state).await {
        tracing::warn!(error = %err, "Initial peer expiry sweep failed");
    }
    if let Err(err) = peer_expiry::sweep_quota_exceeded_peers(state).await {
        tracing::warn!(error = %err, "Initial peer quota sweep failed");
    }

    // 2. Reconcile wg0 interface if configured in SQLite and currently down
    match db::get_interface(&state.db).await {
        Ok(iface) if iface.configured && !iface.private_key.is_empty() => {
            match state.wg.interface_state(&iface.name).await {
                Ok(InterfaceLinkState::Up) => {
                    tracing::info!(
                        interface = %iface.name,
                        "WireGuard interface already up; syncing kernel subnet routes"
                    );
                    if let Ok(enabled_peers) = db::list_enabled_peers(&state.db).await {
                        let subnets = db::collect_active_routed_subnets(&enabled_peers);
                        if let Err(err) = state.wg.sync_routes(&iface.name, &subnets).await {
                            tracing::warn!(error = %err, "Failed to sync subnet routes on boot");
                        }
                        let limits = routes::peers::collect_active_rate_limits(&enabled_peers);
                        if let Err(err) = state.wg.sync_rate_limits(&iface.name, &limits).await {
                            tracing::warn!(error = %err, "Failed to sync tc rate limits on boot");
                        }
                    }
                }
                Ok(InterfaceLinkState::Down | InterfaceLinkState::Unconfigured) => {
                    if let Err(err) = sqlx::query(
                        "UPDATE peers SET last_kernel_rx_bytes = 0, last_kernel_tx_bytes = 0",
                    )
                    .execute(&state.db)
                    .await
                    {
                        tracing::warn!(
                            error = %err,
                            "Failed to reset last_kernel byte counters during boot reconciliation"
                        );
                    } else {
                        match db::list_enabled_peers(&state.db).await {
                            Ok(enabled_peers) => {
                                let rendered_conf = config_render::render_server_config(
                                    &iface,
                                    &enabled_peers,
                                    false,
                                );
                                let iface_spec = WgInterfaceSpec {
                                    name: iface.name.clone(),
                                    address_cidr: iface.address_cidr.clone(),
                                    listen_port: iface.listen_port.clamp(1, 65535) as u16,
                                    private_key: iface.private_key.clone(),
                                    mtu: iface.mtu.clamp(576, 9000) as u16,
                                };
                                let peer_specs = routes::interface::peers_to_wg_specs(&enabled_peers);
                                if let Err(err) = state
                                    .wg
                                    .update_interface(&iface_spec, &peer_specs, &rendered_conf)
                                    .await
                                {
                                    tracing::warn!(
                                        error = %err,
                                        interface = %iface.name,
                                        "Boot reconciliation of WireGuard interface failed"
                                    );
                                } else {
                                    let subnets = db::collect_active_routed_subnets(&enabled_peers);
                                    if let Err(err) = state.wg.sync_routes(&iface.name, &subnets).await {
                                        tracing::warn!(
                                            error = %err,
                                            interface = %iface.name,
                                            "Failed to sync subnet routes during boot reconciliation"
                                        );
                                    }
                                    let limits = routes::peers::collect_active_rate_limits(&enabled_peers);
                                    if let Err(err) = state.wg.sync_rate_limits(&iface.name, &limits).await {
                                        tracing::warn!(
                                            error = %err,
                                            interface = %iface.name,
                                            "Failed to sync tc rate limits during boot reconciliation"
                                        );
                                    }
                                    tracing::info!(
                                        interface = %iface.name,
                                        enabled_peers = peer_specs.len(),
                                        routed_subnets = subnets.len(),
                                        "Reconciled WireGuard interface on boot"
                                    );
                                    if let Err(err) = db::insert_audit_log(
                                        &state.db,
                                        "system",
                                        "interface.boot_reconcile",
                                        &iface.name,
                                        serde_json::json!({
                                            "enabled_peers": peer_specs.len(),
                                        }),
                                    )
                                    .await
                                    {
                                        tracing::warn!(
                                            error = %err,
                                            "Failed to insert interface.boot_reconcile audit log"
                                        );
                                    }
                                }
                            }
                            Err(err) => {
                                tracing::warn!(
                                    error = %err,
                                    "Failed to list enabled peers during boot reconciliation"
                                );
                            }
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        interface = %iface.name,
                        "Failed to query WireGuard interface state on boot"
                    );
                }
            }
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(error = %err, "Failed to read interface config during boot reconciliation");
        }
    }

    // 3. Sync nftables policy
    if let Err(err) = firewall::sync_firewall_from_db(&state.db, state.firewall.as_ref()).await {
        tracing::warn!(error = %err, "Initial firewall policy sync failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        firewall::{FirewallDriver, mock::MockFirewall},
        flow::mock::MockFlowCollector,
        wg::{PeerRuntimeStats, WireGuardDriver, mock::MockWireGuardDriver},
    };
    use chrono::Duration as ChronoDuration;
    use std::path::PathBuf;
    use std::sync::Arc;

    #[tokio::test]
    async fn boot_reconcile_brings_down_interface_up_sweeps_expired_and_resets_kernel_offsets() {
        let pool = db::init_in_memory_db().await.unwrap();
        let wg = Arc::new(MockWireGuardDriver::new());
        let fw = Arc::new(MockFirewall::new());
        let flows = Arc::new(MockFlowCollector::new());
        let state = AppState {
            db: pool.clone(),
            wg: wg.clone(),
            firewall: fw.clone(),
            flows,
            share_links: Arc::new(share_links::ShareLinkStore::new()),
            driver_mode: "mock",
            secure_cookie: false,
            wg_conf_path: PathBuf::from("/tmp/wgscope-boot-test.conf"),
            flow_retention_days: 30,
            flow_flush_interval_secs: 10,
            peer_expiry_check_secs: 30,
        };

        let now = db::now_utc();
        let now_iso = db::format_utc(now);
        let past_iso = db::format_utc(now - ChronoDuration::minutes(10));

        sqlx::query(
            "UPDATE wg_interface
             SET configured = 1, listen_port = 51820, address_cidr = '10.88.0.1/24',
                 private_key = 'SRV_PRIV', public_key = 'SRV_PUB', nft_isolate_clients = 1, updated_at = ?
             WHERE id = 1",
        )
        .bind(&now_iso)
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO peers (id, alias, remark, tunnel_ip, public_key, preshared_key, client_allowed_ips, persistent_keepalive, enabled, expires_at, total_rx_bytes, total_tx_bytes, last_kernel_rx_bytes, last_kernel_tx_bytes, created_at, updated_at)
             VALUES
             ('p-live', 'alice', '', '10.88.0.2/32', 'PUB_LIVE', NULL, '10.88.0.0/24', 25, 1, NULL, 5000, 6000, 1200, 1300, ?, ?),
             ('p-exp', 'bob', '', '10.88.0.3/32', 'PUB_EXP', NULL, '10.88.0.0/24', 25, 1, ?, 100, 200, 50, 60, ?, ?)",
        )
        .bind(&now_iso)
        .bind(&now_iso)
        .bind(&past_iso)
        .bind(&now_iso)
        .bind(&now_iso)
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO peer_acls (id, src_peer_id, dst_peer_id, proto, dst_port, bidirectional, enabled, remark, created_at, updated_at)
             VALUES ('acl-live', 'p-live', 'p-exp', 'any', NULL, 1, 1, '', ?, ?)",
        )
        .bind(&now_iso)
        .bind(&now_iso)
        .execute(&pool)
        .await
        .unwrap();

        // Simulate cold boot where kernel interface is missing/unconfigured
        wg.set_interface_down();
        assert_eq!(
            wg.interface_state("wg0").await.unwrap(),
            InterfaceLinkState::Unconfigured
        );

        boot_reconcile(&state).await;

        assert_eq!(
            wg.interface_state("wg0").await.unwrap(),
            InterfaceLinkState::Up
        );
        assert_eq!(wg.active_peer_keys(), vec!["PUB_LIVE".to_string()]);
        assert!(fw.is_isolation_active().await.unwrap());
        assert!(fw.allowed_pairs().is_empty());

        let live_peer = db::get_peer_by_id(&pool, "p-live").await.unwrap().unwrap();
        assert!(live_peer.enabled);
        assert_eq!(live_peer.total_rx_bytes, 5000);
        assert_eq!(live_peer.total_tx_bytes, 6000);
        assert_eq!(live_peer.last_kernel_rx_bytes, 0);
        assert_eq!(live_peer.last_kernel_tx_bytes, 0);

        let exp_peer = db::get_peer_by_id(&pool, "p-exp").await.unwrap().unwrap();
        assert!(!exp_peer.enabled);

        let actions: Vec<(String, String)> =
            sqlx::query_as("SELECT actor, action FROM audit_logs ORDER BY id ASC")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert!(actions.contains(&("system".into(), "peer.expire".into())));
        assert!(actions.contains(&("system".into(), "interface.boot_reconcile".into())));

        // Now wg0 is already Up with live peer stats: second boot_reconcile MUST NOT disturb it
        wg.set_mock_peer_stats(
            "PUB_LIVE",
            PeerRuntimeStats {
                rx_bytes: 999,
                tx_bytes: 888,
                ..Default::default()
            },
        );
        sqlx::query(
            "UPDATE peers SET last_kernel_rx_bytes = 999, last_kernel_tx_bytes = 888 WHERE id = 'p-live'",
        )
        .execute(&pool)
        .await
        .unwrap();

        boot_reconcile(&state).await;

        let live_after = db::get_peer_by_id(&pool, "p-live").await.unwrap().unwrap();
        assert_eq!(live_after.last_kernel_rx_bytes, 999);
        assert_eq!(live_after.last_kernel_tx_bytes, 888);
        let reconcile_count: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM audit_logs WHERE action = 'interface.boot_reconcile'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(reconcile_count.0, 1);
    }
}
