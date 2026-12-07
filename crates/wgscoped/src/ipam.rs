use ipnet::IpNet;
use std::collections::HashSet;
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
}
