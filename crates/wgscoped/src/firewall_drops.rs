use ipnet::Ipv4Net;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use crate::{db, error::AppError, ipam, state::AppState};

fn resolve_drop_alias(
    ip_str: &str,
    tunnel_map: &HashMap<String, String>,
    custom_map: &HashMap<String, String>,
    subnet_owners: &[(Ipv4Net, String)],
) -> String {
    if let Some(alias) = tunnel_map.get(ip_str) {
        return alias.clone();
    }
    if let Some(alias) = custom_map.get(ip_str) {
        return alias.clone();
    }
    if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
        for (net, owner_alias) in subnet_owners {
            if net.contains(&ip) {
                return format!("{owner_alias} ({net})");
            }
        }
    }
    String::new()
}

pub async fn poll_and_persist_drops(
    state: &AppState,
    last_cursor: &mut Option<String>,
) -> Result<usize, AppError> {
    let iface = db::get_interface(&state.db).await?;
    if !iface.configured || !iface.nft_isolate_clients {
        return Ok(0);
    }

    let (events, next_cursor) = state
        .firewall
        .poll_drop_events(last_cursor.as_deref())
        .await?;
    if next_cursor.is_some() {
        *last_cursor = next_cursor;
    }

    if events.is_empty() {
        return Ok(0);
    }

    let peers = db::list_peers(&state.db).await?;
    let aliases = db::list_ip_aliases(&state.db).await?;

    let mut tunnel_map = HashMap::new();
    let mut subnet_owners = Vec::new();
    for peer in &peers {
        let ip = db::strip_cidr_prefix(&peer.tunnel_ip);
        tunnel_map.insert(ip.to_string(), peer.alias.clone());
        for cidr in ipam::parse_routed_subnets_csv(&peer.routed_subnets) {
            if let Ok(net) = cidr.parse::<Ipv4Net>() {
                subnet_owners.push((net, peer.alias.clone()));
            }
        }
    }

    let custom_map: HashMap<String, String> =
        aliases.into_iter().map(|a| (a.ip, a.alias)).collect();

    let rows: Vec<db::NewFirewallDrop> = events
        .into_iter()
        .map(|ev| {
            let src_alias = resolve_drop_alias(&ev.src_ip, &tunnel_map, &custom_map, &subnet_owners);
            let dst_alias = resolve_drop_alias(&ev.dst_ip, &tunnel_map, &custom_map, &subnet_owners);
            db::NewFirewallDrop {
                occurred_at: ev.occurred_at,
                src_ip: ev.src_ip,
                src_port: i64::from(ev.src_port),
                src_alias_snapshot: src_alias,
                dst_ip: ev.dst_ip,
                dst_port: i64::from(ev.dst_port),
                dst_alias_snapshot: dst_alias,
                proto: ev.proto,
                packet_len: i64::from(ev.packet_len),
                in_iface: ev.in_iface,
                out_iface: ev.out_iface,
                reason: "acl_isolation_drop".to_string(),
                journal_cursor: ev.journal_cursor,
            }
        })
        .collect();

    let inserted = db::insert_firewall_drops(&state.db, &rows).await?;
    Ok(inserted)
}

pub async fn run_drop_collector_loop(state: AppState) {
    let mut ticker = tokio::time::interval(Duration::from_secs(10));
    let mut last_cursor: Option<String> = sqlx::query_scalar::<_, Option<String>>(
        "SELECT journal_cursor FROM firewall_drops WHERE journal_cursor IS NOT NULL ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .flatten();

    let mut tick_count: u64 = 0;

    loop {
        ticker.tick().await;
        tick_count = tick_count.wrapping_add(1);

        if let Err(err) = poll_and_persist_drops(&state, &mut last_cursor).await {
            tracing::debug!(error = %err, "Firewall drop log poll failed");
        }

        // Prune expired drop logs roughly every hour (360 * 10s)
        if tick_count.is_multiple_of(360) {
            if let Err(err) =
                db::prune_old_firewall_drops(&state.db, state.flow_retention_days).await
            {
                tracing::warn!(error = %err, "Failed to prune old firewall drop logs");
            }
        }
    }
}
