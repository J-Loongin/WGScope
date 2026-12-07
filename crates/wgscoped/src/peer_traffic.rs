use sqlx::SqlitePool;

use crate::{
    db,
    error::AppError,
    wg::{PeerRuntimeStats, WireGuardDriver},
};

pub fn compute_monotonic_delta(kernel: u64, last_kernel: i64) -> u64 {
    let last = last_kernel.max(0) as u64;
    if kernel >= last {
        kernel - last
    } else {
        kernel
    }
}

pub fn compute_lifetime_bytes(peer: &db::PeerRow, stats: Option<&PeerRuntimeStats>) -> (u64, u64) {
    let base_rx = peer.total_rx_bytes.max(0) as u64;
    let base_tx = peer.total_tx_bytes.max(0) as u64;
    match stats {
        Some(s) => {
            let delta_rx = compute_monotonic_delta(s.rx_bytes, peer.last_kernel_rx_bytes);
            let delta_tx = compute_monotonic_delta(s.tx_bytes, peer.last_kernel_tx_bytes);
            (
                base_rx.saturating_add(delta_rx),
                base_tx.saturating_add(delta_tx),
            )
        }
        None => (base_rx, base_tx),
    }
}

fn saturating_u64_to_i64(val: u64) -> i64 {
    i64::try_from(val).unwrap_or(i64::MAX)
}

pub async fn sync_peer_traffic_counters(
    pool: &SqlitePool,
    wg: &dyn WireGuardDriver,
    ifname: &str,
) -> Result<(), AppError> {
    let stats_map = wg.peer_stats(ifname).await?;
    if stats_map.is_empty() {
        return Ok(());
    }

    let peers = db::list_peers(pool).await?;
    if peers.is_empty() {
        return Ok(());
    }

    let mut tx = pool.begin().await?;
    let mut updated_any = false;

    for peer in peers {
        let Some(s) = stats_map.get(&peer.public_key) else {
            continue;
        };

        let last_rx = peer.last_kernel_rx_bytes.max(0) as u64;
        let last_tx = peer.last_kernel_tx_bytes.max(0) as u64;
        let delta_rx = compute_monotonic_delta(s.rx_bytes, peer.last_kernel_rx_bytes);
        let delta_tx = compute_monotonic_delta(s.tx_bytes, peer.last_kernel_tx_bytes);

        if delta_rx == 0
            && delta_tx == 0
            && s.rx_bytes == last_rx
            && s.tx_bytes == last_tx
        {
            continue;
        }

        let new_total_rx = (peer.total_rx_bytes.max(0) as u64).saturating_add(delta_rx);
        let new_total_tx = (peer.total_tx_bytes.max(0) as u64).saturating_add(delta_tx);

        sqlx::query(
            "UPDATE peers
             SET total_rx_bytes = ?, total_tx_bytes = ?, last_kernel_rx_bytes = ?, last_kernel_tx_bytes = ?
             WHERE id = ?",
        )
        .bind(saturating_u64_to_i64(new_total_rx))
        .bind(saturating_u64_to_i64(new_total_tx))
        .bind(saturating_u64_to_i64(s.rx_bytes))
        .bind(saturating_u64_to_i64(s.tx_bytes))
        .bind(&peer.id)
        .execute(&mut *tx)
        .await?;

        updated_any = true;
    }

    if updated_any {
        tx.commit().await?;
    } else {
        tx.rollback().await?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wg::mock::MockWireGuardDriver;

    fn sample_peer(total_rx: i64, total_tx: i64, last_rx: i64, last_tx: i64) -> db::PeerRow {
        db::PeerRow {
            id: "peer-1".into(),
            alias: "alice".into(),
            remark: "".into(),
            tunnel_ip: "10.88.0.2/32".into(),
            public_key: "PUBKEY1".into(),
            preshared_key: None,
            client_allowed_ips: "10.88.0.0/24".into(),
            routed_subnets: "".into(),
            persistent_keepalive: 25,
            enabled: true,
            expires_at: None,
            total_rx_bytes: total_rx,
            total_tx_bytes: total_tx,
            last_kernel_rx_bytes: last_rx,
            last_kernel_tx_bytes: last_tx,
            quota_bytes: None,
            quota_base_bytes: 0,
            quota_exceeded_at: None,
            rate_limit_down_kbps: None,
            rate_limit_up_kbps: None,
            created_at: "2026-12-07T00:00:00Z".into(),
            updated_at: "2026-12-07T00:00:00Z".into(),
        }
    }

    #[test]
    fn monotonic_delta_handles_growth_and_kernel_reset() {
        let peer = sample_peer(1000, 2000, 400, 500);
        // No runtime stats -> returns persisted totals
        assert_eq!(compute_lifetime_bytes(&peer, None), (1000, 2000));

        // Kernel counters grew from (400, 500) -> (650, 900)
        let grown = PeerRuntimeStats {
            rx_bytes: 650,
            tx_bytes: 900,
            ..Default::default()
        };
        assert_eq!(compute_lifetime_bytes(&peer, Some(&grown)), (1250, 2400));

        // Kernel reset: new counters (120, 80) < last_kernel (400, 500)
        let reset = PeerRuntimeStats {
            rx_bytes: 120,
            tx_bytes: 80,
            ..Default::default()
        };
        assert_eq!(compute_lifetime_bytes(&peer, Some(&reset)), (1120, 2080));
    }

    #[tokio::test]
    async fn sync_peer_traffic_counters_accumulates_across_kernel_resets() {
        let pool = db::init_in_memory_db().await.unwrap();
        let now = db::now_utc_iso();
        sqlx::query(
            "INSERT INTO peers (id, alias, remark, tunnel_ip, public_key, preshared_key, client_allowed_ips, persistent_keepalive, enabled, created_at, updated_at)
             VALUES ('p1', 'alice', '', '10.88.0.2/32', 'PUB_ALICE', NULL, '10.88.0.0/24', 25, 1, ?, ?)",
        )
        .bind(&now)
        .bind(&now)
        .execute(&pool)
        .await
        .unwrap();

        let wg = MockWireGuardDriver::new();

        // First sample: 1000 / 2000
        wg.set_mock_peer_stats(
            "PUB_ALICE",
            PeerRuntimeStats {
                rx_bytes: 1000,
                tx_bytes: 2000,
                ..Default::default()
            },
        );
        sync_peer_traffic_counters(&pool, &wg, "wg0").await.unwrap();
        let row = db::get_peer_by_id(&pool, "p1").await.unwrap().unwrap();
        assert_eq!(row.total_rx_bytes, 1000);
        assert_eq!(row.total_tx_bytes, 2000);
        assert_eq!(row.last_kernel_rx_bytes, 1000);
        assert_eq!(row.last_kernel_tx_bytes, 2000);

        // Second sample: monotonic increase to 1500 / 2600
        wg.set_mock_peer_stats(
            "PUB_ALICE",
            PeerRuntimeStats {
                rx_bytes: 1500,
                tx_bytes: 2600,
                ..Default::default()
            },
        );
        sync_peer_traffic_counters(&pool, &wg, "wg0").await.unwrap();
        let row = db::get_peer_by_id(&pool, "p1").await.unwrap().unwrap();
        assert_eq!(row.total_rx_bytes, 1500);
        assert_eq!(row.total_tx_bytes, 2600);
        assert_eq!(row.last_kernel_rx_bytes, 1500);
        assert_eq!(row.last_kernel_tx_bytes, 2600);

        // Third sample: kernel counters reset (e.g. reboot / module reload) -> 300 / 400
        wg.set_mock_peer_stats(
            "PUB_ALICE",
            PeerRuntimeStats {
                rx_bytes: 300,
                tx_bytes: 400,
                ..Default::default()
            },
        );
        sync_peer_traffic_counters(&pool, &wg, "wg0").await.unwrap();
        let row = db::get_peer_by_id(&pool, "p1").await.unwrap().unwrap();
        assert_eq!(row.total_rx_bytes, 1800);
        assert_eq!(row.total_tx_bytes, 3000);
        assert_eq!(row.last_kernel_rx_bytes, 300);
        assert_eq!(row.last_kernel_tx_bytes, 400);
    }
}
