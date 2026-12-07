use std::net::Ipv4Addr;
use std::time::Duration;

use crate::{
    db,
    flow::aggregator::{flush_deltas_to_db, purge_expired_flows},
    peer_traffic,
    state::AppState,
    wg::InterfaceLinkState,
};

pub async fn attach_if_interface_up(state: &AppState) {
    let Ok(iface) = db::get_interface(&state.db).await else {
        return;
    };
    if !iface.configured {
        return;
    }
    match state.wg.interface_state(&iface.name).await {
        Ok(InterfaceLinkState::Up) => {
            if let Err(err) = state.flows.attach(&iface.name) {
                tracing::warn!(error = %err, interface = %iface.name, "Failed to attach flow collector");
            }
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(error = %err, interface = %iface.name, "Failed to check interface state for flow collector");
        }
    }
}

pub async fn run_flow_collector_loop(state: AppState) {
    attach_if_interface_up(&state).await;

    let flush_secs = state.flow_flush_interval_secs.max(1);
    let mut flush_ticker = tokio::time::interval(Duration::from_secs(flush_secs));
    // Run retention purge periodically (every 60 ticks or ~10 minutes minimum)
    let purge_every_ticks = (600 / flush_secs).max(1);
    let mut tick_count: u64 = 0;

    loop {
        flush_ticker.tick().await;
        tick_count = tick_count.wrapping_add(1);

        if let Ok(iface) = db::get_interface(&state.db).await {
            if iface.configured {
                if let Err(err) = peer_traffic::sync_peer_traffic_counters(
                    &state.db,
                    state.wg.as_ref(),
                    &iface.name,
                )
                .await
                {
                    tracing::warn!(error = %err, interface = %iface.name, "Failed to sync peer traffic counters");
                }

                if let Ok(InterfaceLinkState::Up) = state.wg.interface_state(&iface.name).await {
                    if !state.flows.status().attached {
                        if let Err(err) = state.flows.attach(&iface.name) {
                            tracing::warn!(error = %err, interface = %iface.name, "Flow collector auto-attach failed");
                        }
                    }

                    if state.flows.status().mode == "mock" {
                        let server_ip = db::strip_cidr_prefix(&iface.address_cidr)
                            .parse::<Ipv4Addr>()
                            .ok()
                            .map(u32::from);
                        if let Ok(peers) = db::list_enabled_peers(&state.db).await {
                            let peer_ips: Vec<u32> = peers
                                .iter()
                                .filter_map(|p| {
                                    db::strip_cidr_prefix(&p.tunnel_ip)
                                        .parse::<Ipv4Addr>()
                                        .ok()
                                        .map(u32::from)
                                })
                                .collect();
                            state.flows.sync_mock_peers(server_ip, &peer_ips);
                        }
                    }
                }
            }
        }

        match state.flows.drain_deltas() {
            Ok(deltas) => {
                if !deltas.is_empty() {
                    if let Err(err) =
                        flush_deltas_to_db(&state.db, deltas, db::now_utc()).await
                    {
                        tracing::error!(error = %err, "Failed to flush flow deltas to SQLite");
                    }
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "Failed to drain flow deltas");
            }
        }

        if tick_count % purge_every_ticks == 0 {
            if let Err(err) =
                purge_expired_flows(&state.db, state.flow_retention_days, db::now_utc()).await
            {
                tracing::error!(error = %err, "Failed to purge expired flow records");
            }
        }
    }
}
