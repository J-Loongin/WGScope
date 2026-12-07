use ipnet::{IpNet, Ipv4Net};
use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;

use crate::error::AppError;

/// Parse and validate an interface `address_cidr` (e.g. `10.88.0.1/24`).
/// Rejects network and broadcast addresses for IPv4 subnets with prefix < 31.
pub fn parse_interface_cidr(address_cidr: &str) -> Result<IpNet, AppError> {
    let net: IpNet = address_cidr
        .trim()
        .parse()
        .map_err(|_| AppError::validation("Invalid address_cidr format"))?;

    match net {
        IpNet::V4(v4) => {
            if v4.prefix_len() >= 31 {
                return Err(AppError::validation(
                    "IPv4 interface CIDR prefix must be /30 or larger (e.g. /24)",
                ));
            }
            let addr = v4.addr();
            if addr == v4.network() || addr == v4.broadcast() {
                return Err(AppError::validation(
                    "Interface address cannot be the network or broadcast address",
                ));
            }
        }
        IpNet::V6(v6) => {
            if v6.prefix_len() >= 127 {
                return Err(AppError::validation(
                    "IPv6 interface CIDR prefix must be /126 or larger",
                ));
            }
            if v6.addr() == v6.network() {
                return Err(AppError::validation(
                    "Interface address cannot be the network address",
                ));
            }
        }
    }

    Ok(net)
}

/// Normalize the interface CIDR to its network CIDR string (e.g. `10.88.0.1/24` -> `10.88.0.0/24`).
pub fn network_cidr_string(address_cidr: &str) -> Result<String, AppError> {
    let net = parse_interface_cidr(address_cidr)?;
    Ok(net.trunc().to_string())
}

/// Validate a comma-separated list of AllowedIPs CIDRs.
pub fn validate_allowed_ips(allowed_ips: &str) -> Result<String, AppError> {
    let parts: Vec<&str> = allowed_ips
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return Err(AppError::validation(
            "client_allowed_ips must contain at least one CIDR",
        ));
    }

    let mut normalized = Vec::with_capacity(parts.len());
    for part in parts {
        let net: IpNet = part.parse().map_err(|_| {
            AppError::validation(format!("Invalid CIDR in client_allowed_ips: {part}"))
        })?;
        normalized.push(net.to_string());
    }
    Ok(normalized.join(", "))
}

/// Format a host IP as a `/32` (IPv4) or `/128` (IPv6) CIDR string.
pub fn host_cidr(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => format!("{v6}/128"),
    }
}

/// Parse a peer `tunnel_ip` (either `10.88.0.2` or `10.88.0.2/32`) and verify it is a valid
/// host IP inside `interface_cidr`, not the server/network/broadcast IP, and not already used.
pub fn validate_requested_tunnel_ip(
    interface_cidr: &str,
    requested: &str,
    existing_tunnel_ips: &[String],
) -> Result<String, AppError> {
    let iface_net = parse_interface_cidr(interface_cidr)?;
    let trimmed = requested.trim();

    let ip: IpAddr = if let Ok(net) = trimmed.parse::<IpNet>() {
        let expected_prefix = match net {
            IpNet::V4(_) => 32,
            IpNet::V6(_) => 128,
        };
        if net.prefix_len() != expected_prefix {
            return Err(AppError::validation(format!(
                "Peer tunnel_ip must be a host /{expected_prefix} address"
            )));
        }
        net.addr()
    } else {
        trimmed
            .parse::<IpAddr>()
            .map_err(|_| AppError::validation("Invalid tunnel_ip address"))?
    };

    if !iface_net.contains(&ip) {
        return Err(AppError::validation(
            "Requested tunnel_ip is outside interface address_cidr",
        ));
    }

    if ip == iface_net.addr() {
        return Err(AppError::validation(
            "Requested tunnel_ip cannot be the server interface IP",
        ));
    }

    match (iface_net, ip) {
        (IpNet::V4(v4), IpAddr::V4(v4_ip)) => {
            if v4_ip == v4.network() || v4_ip == v4.broadcast() {
                return Err(AppError::validation(
                    "Requested tunnel_ip cannot be the network or broadcast address",
                ));
            }
        }
        (IpNet::V6(v6), IpAddr::V6(v6_ip)) => {
            if v6_ip == v6.network() {
                return Err(AppError::validation(
                    "Requested tunnel_ip cannot be the network address",
                ));
            }
        }
        _ => {
            return Err(AppError::validation(
                "tunnel_ip address family does not match interface address_cidr",
            ));
        }
    }

    let normalized = host_cidr(ip);
    let used = collect_used_ips(existing_tunnel_ips);
    if used.contains(&ip) {
        return Err(AppError::conflict(format!(
            "Tunnel IP {normalized} is already assigned to another peer"
        )));
    }

    Ok(normalized)
}

/// Allocate the next unused host `/32` (or `/128`) IP inside `interface_cidr`,
/// skipping the network, broadcast, server IP, and any already-assigned peer IPs.
pub fn allocate_next_tunnel_ip(
    interface_cidr: &str,
    existing_tunnel_ips: &[String],
) -> Result<String, AppError> {
    let iface_net = parse_interface_cidr(interface_cidr)?;
    let server_ip = iface_net.addr();
    let used = collect_used_ips(existing_tunnel_ips);

    match iface_net {
        IpNet::V4(v4) => {
            let network = v4.network();
            let broadcast = v4.broadcast();
            for host in v4.hosts() {
                let candidate = IpAddr::V4(host);
                if host != network
                    && host != broadcast
                    && candidate != server_ip
                    && !used.contains(&candidate)
                {
                    return Ok(host_cidr(candidate));
                }
            }
            Err(AppError::ip_pool_exhausted())
        }
        IpNet::V6(v6) => {
            let network = v6.network();
            for host in v6.hosts().take(used.len() + 1024) {
                let candidate = IpAddr::V6(host);
                if host != network && candidate != server_ip && !used.contains(&candidate) {
                    return Ok(host_cidr(candidate));
                }
            }
            Err(AppError::ip_pool_exhausted())
        }
    }
}

/// Parse comma-separated routed subnets stored in SQLite into a clean `Vec<String>`.
pub fn parse_routed_subnets_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn ipv4_nets_overlap(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b) || b.contains(&a)
}

/// Validate and normalize peer `routed_subnets` (IPv4 CIDRs behind a subnet-router peer).
/// Rejects IPv6, `0.0.0.0/0`, overlaps with `interface_cidr`, self-overlaps, and overlaps
/// with subnets already advertised by other peers.
pub fn validate_routed_subnets(
    interface_cidr: &str,
    requested: &[String],
    other_peer_subnets: &[String],
) -> Result<Vec<String>, AppError> {
    let iface_net = match parse_interface_cidr(interface_cidr)? {
        IpNet::V4(v4) => v4.trunc(),
        IpNet::V6(_) => {
            return Err(AppError::validation(
                "Routed subnets are only supported on IPv4 wg0 interfaces",
            ));
        }
    };

    let other_nets: Vec<Ipv4Net> = other_peer_subnets
        .iter()
        .filter_map(|s| s.trim().parse::<Ipv4Net>().ok().map(|n| n.trunc()))
        .collect();

    let mut normalized = BTreeSet::new();
    let mut parsed_list: Vec<Ipv4Net> = Vec::new();

    for raw in requested {
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let net: Ipv4Net = part.parse::<Ipv4Net>().map_err(|_| {
                AppError::validation(format!(
                    "Invalid IPv4 CIDR in routed_subnets: {part} (IPv6 not supported)"
                ))
            })?;
            let trunc = net.trunc();
            if trunc.prefix_len() == 0 {
                return Err(AppError::validation(
                    "routed_subnets cannot contain default route 0.0.0.0/0",
                ));
            }
            if ipv4_nets_overlap(trunc, iface_net) {
                return Err(AppError::validation(format!(
                    "Routed subnet {trunc} overlaps with wg0 interface subnet {iface_net}"
                )));
            }
            for existing in &parsed_list {
                if *existing != trunc && ipv4_nets_overlap(trunc, *existing) {
                    return Err(AppError::validation(format!(
                        "Routed subnet {trunc} overlaps with {existing} in the same peer"
                    )));
                }
            }
            for other in &other_nets {
                if ipv4_nets_overlap(trunc, *other) {
                    return Err(AppError::validation(format!(
                        "Routed subnet {trunc} conflicts with {other} assigned to another peer"
                    )));
                }
            }
            if normalized.insert(trunc.to_string()) {
                parsed_list.push(trunc);
            }
        }
    }

    Ok(normalized.into_iter().collect())
}

/// Validate an optional Linux egress interface name (empty string selects auto-detect).
pub fn validate_linux_ifname(name: &str) -> Result<String, AppError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 15 {
        return Err(AppError::validation(
            "nat_egress_interface must be at most 15 characters",
        ));
    }
    if trimmed == "wg0" || trimmed == "lo" {
        return Err(AppError::validation(format!(
            "nat_egress_interface cannot be {trimmed}"
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(AppError::validation(
            "nat_egress_interface contains invalid characters",
        ));
    }
    Ok(trimmed.to_string())
}

fn collect_used_ips(existing_tunnel_ips: &[String]) -> HashSet<IpAddr> {
    existing_tunnel_ips
        .iter()
        .filter_map(|s| {
            s.trim()
                .parse::<IpNet>()
                .map(|n| n.addr())
                .or_else(|_| s.trim().parse::<IpAddr>())
                .ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocate_skips_network_broadcast_server_and_used() {
        let existing = vec!["10.88.0.2/32".to_string()];
        let next = allocate_next_tunnel_ip("10.88.0.1/24", &existing).unwrap();
        assert_eq!(next, "10.88.0.3/32");
    }

    #[test]
    fn allocate_skips_server_ip_even_when_server_is_dot_2() {
        let next = allocate_next_tunnel_ip("10.88.0.2/24", &[]).unwrap();
        assert_eq!(next, "10.88.0.1/32");
    }

    #[test]
    fn allocate_exhausted_slash_30() {
        // 10.88.0.0/30 -> .0 network, .1 server, .2 host, .3 broadcast
        let first = allocate_next_tunnel_ip("10.88.0.1/30", &[]).unwrap();
        assert_eq!(first, "10.88.0.2/32");
        let err = allocate_next_tunnel_ip("10.88.0.1/30", &[first]).unwrap_err();
        assert_eq!(err.code.as_str(), "IP_POOL_EXHAUSTED");
    }

    #[test]
    fn validate_requested_ip_rules() {
        let existing = vec!["10.88.0.2/32".to_string()];
        assert_eq!(
            validate_requested_tunnel_ip("10.88.0.1/24", "10.88.0.10", &existing).unwrap(),
            "10.88.0.10/32"
        );
        assert!(
            validate_requested_tunnel_ip("10.88.0.1/24", "10.88.0.1/32", &existing).is_err()
        );
        assert!(
            validate_requested_tunnel_ip("10.88.0.1/24", "10.88.0.0/32", &existing).is_err()
        );
        assert!(
            validate_requested_tunnel_ip("10.88.0.1/24", "10.88.0.255/32", &existing).is_err()
        );
        assert!(
            validate_requested_tunnel_ip("10.88.0.1/24", "10.88.0.2/32", &existing).is_err()
        );
        assert!(
            validate_requested_tunnel_ip("10.88.0.1/24", "10.99.0.5/32", &existing).is_err()
        );
    }

    #[test]
    fn network_cidr_normalization() {
        assert_eq!(
            network_cidr_string("10.88.0.1/24").unwrap(),
            "10.88.0.0/24"
        );
    }

    #[test]
    fn validates_routed_subnets_and_rejects_conflicts() {
        let valid = validate_routed_subnets(
            "10.88.0.1/24",
            &["192.168.10.5/24".into(), "172.16.20.0/24".into()],
            &["10.20.0.0/16".into()],
        )
        .unwrap();
        assert_eq!(
            valid,
            vec!["172.16.20.0/24".to_string(), "192.168.10.0/24".to_string()]
        );

        assert!(validate_routed_subnets("10.88.0.1/24", &["0.0.0.0/0".into()], &[]).is_err());
        assert!(validate_routed_subnets("10.88.0.1/24", &["10.88.0.0/25".into()], &[]).is_err());
        assert!(
            validate_routed_subnets("10.88.0.1/24", &["10.20.1.0/24".into()], &["10.20.0.0/16".into()])
                .is_err()
        );
        assert!(
            validate_routed_subnets(
                "10.88.0.1/24",
                &["192.168.0.0/16".into(), "192.168.1.0/24".into()],
                &[],
            )
            .is_err()
        );
    }

    #[test]
    fn validates_linux_ifname() {
        assert_eq!(validate_linux_ifname("").unwrap(), "");
        assert_eq!(validate_linux_ifname(" eth0 ").unwrap(), "eth0");
        assert_eq!(validate_linux_ifname("enp1s0f0").unwrap(), "enp1s0f0");
        assert!(validate_linux_ifname("wg0").is_err());
        assert!(validate_linux_ifname("lo").is_err());
        assert!(validate_linux_ifname("eth0;rm").is_err());
        assert!(validate_linux_ifname("abcdefghijklmnop").is_err());
    }
}
