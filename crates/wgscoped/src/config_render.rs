use crate::{
    db::{PeerRow, WgInterfaceRow},
    ipam,
};

pub struct ClientConfigParams<'a> {
    pub client_private_key: &'a str,
    pub tunnel_ip: &'a str,
    pub dns: &'a str,
    pub mtu: i64,
    pub server_public_key: &'a str,
    pub preshared_key: Option<&'a str>,
    pub endpoint: &'a str,
    pub listen_port: i64,
    pub client_allowed_ips: &'a str,
    pub persistent_keepalive: i64,
}

pub fn render_client_config(params: &ClientConfigParams<'_>) -> String {
    let mut out = String::new();
    out.push_str("[Interface]\n");
    out.push_str(&format!("PrivateKey = {}\n", params.client_private_key));
    out.push_str(&format!("Address = {}\n", params.tunnel_ip));
    let dns = params.dns.trim();
    if !dns.is_empty() {
        out.push_str(&format!("DNS = {dns}\n"));
    }
    if params.mtu > 0 {
        out.push_str(&format!("MTU = {}\n", params.mtu));
    }

    out.push_str("\n[Peer]\n");
    out.push_str(&format!("PublicKey = {}\n", params.server_public_key));
    if let Some(psk) = params.preshared_key {
        let psk = psk.trim();
        if !psk.is_empty() {
            out.push_str(&format!("PresharedKey = {psk}\n"));
        }
    }
    let endpoint = params.endpoint.trim();
    if !endpoint.is_empty() {
        if endpoint.contains(':') && !endpoint.starts_with('[') {
            // IPv6 literal without brackets or host:port
            if endpoint.parse::<std::net::Ipv6Addr>().is_ok() {
                out.push_str(&format!("Endpoint = [{endpoint}]:{}\n", params.listen_port));
            } else {
                out.push_str(&format!("Endpoint = {endpoint}\n"));
            }
        } else {
            out.push_str(&format!("Endpoint = {endpoint}:{}\n", params.listen_port));
        }
    }
    out.push_str(&format!("AllowedIPs = {}\n", params.client_allowed_ips));
    if params.persistent_keepalive > 0 {
        out.push_str(&format!(
            "PersistentKeepalive = {}\n",
            params.persistent_keepalive
        ));
    }
    out
}

pub fn render_server_config(iface: &WgInterfaceRow, peers: &[PeerRow], redact: bool) -> String {
    let mut out = String::new();
    out.push_str("[Interface]\n");
    out.push_str(&format!("Address = {}\n", iface.address_cidr));
    out.push_str(&format!("ListenPort = {}\n", iface.listen_port));
    if redact {
        out.push_str("PrivateKey = <REDACTED>\n");
    } else {
        out.push_str(&format!("PrivateKey = {}\n", iface.private_key));
    }
    if iface.mtu > 0 {
        out.push_str(&format!("MTU = {}\n", iface.mtu));
    }

    for peer in peers {
        if !peer.enabled {
            continue;
        }
        out.push_str(&format!("\n# {} ({})\n", peer.alias, peer.id));
        out.push_str("[Peer]\n");
        out.push_str(&format!("PublicKey = {}\n", peer.public_key));
        if let Some(psk) = &peer.preshared_key {
            if !psk.is_empty() {
                if redact {
                    out.push_str("PresharedKey = <REDACTED>\n");
                } else {
                    out.push_str(&format!("PresharedKey = {psk}\n"));
                }
            }
        }
        let mut allowed = vec![peer.tunnel_ip.clone()];
        allowed.extend(ipam::parse_routed_subnets_csv(&peer.routed_subnets));
        out.push_str(&format!("AllowedIPs = {}\n", allowed.join(", ")));
        if peer.persistent_keepalive > 0 {
            out.push_str(&format!(
                "PersistentKeepalive = {}\n",
                peer.persistent_keepalive
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_config_rendering_includes_psk_and_endpoint() {
        let cfg = render_client_config(&ClientConfigParams {
            client_private_key: "CLIENT_PRIV",
            tunnel_ip: "10.88.0.2/32",
            dns: "1.1.1.1, 8.8.8.8",
            mtu: 1420,
            server_public_key: "SERVER_PUB",
            preshared_key: Some("PSK_VAL"),
            endpoint: "47.122.104.92",
            listen_port: 51820,
            client_allowed_ips: "10.88.0.0/24",
            persistent_keepalive: 25,
        });
        assert!(cfg.contains("PrivateKey = CLIENT_PRIV\n"));
        assert!(cfg.contains("Address = 10.88.0.2/32\n"));
        assert!(cfg.contains("DNS = 1.1.1.1, 8.8.8.8\n"));
        assert!(cfg.contains("MTU = 1420\n"));
        assert!(cfg.contains("PublicKey = SERVER_PUB\n"));
        assert!(cfg.contains("PresharedKey = PSK_VAL\n"));
        assert!(cfg.contains("Endpoint = 47.122.104.92:51820\n"));
        assert!(cfg.contains("AllowedIPs = 10.88.0.0/24\n"));
        assert!(cfg.contains("PersistentKeepalive = 25\n"));
    }

    #[test]
    fn server_config_redaction() {
        let iface = WgInterfaceRow {
            id: 1,
            name: "wg0".into(),
            configured: true,
            listen_port: 51820,
            endpoint: "1.2.3.4".into(),
            address_cidr: "10.88.0.1/24".into(),
            dns: "1.1.1.1".into(),
            mtu: 1420,
            private_key: "SUPER_SECRET_SERVER_KEY".into(),
            public_key: Some("SERVER_PUB".into()),
            nft_isolate_clients: true,
            nat_enabled: false,
            nat_egress_interface: "".into(),
            updated_at: None,
        };
        let peer = PeerRow {
            id: "p1".into(),
            alias: "alice".into(),
            remark: "".into(),
            tunnel_ip: "10.88.0.2/32".into(),
            public_key: "PEER_PUB".into(),
            preshared_key: Some("SECRET_PSK".into()),
            client_allowed_ips: "10.88.0.0/24".into(),
            routed_subnets: "192.168.10.0/24".into(),
            persistent_keepalive: 25,
            enabled: true,
            expires_at: None,
            total_rx_bytes: 0,
            total_tx_bytes: 0,
            last_kernel_rx_bytes: 0,
            last_kernel_tx_bytes: 0,
            quota_bytes: None,
            quota_base_bytes: 0,
            quota_exceeded_at: None,
            rate_limit_down_kbps: None,
            rate_limit_up_kbps: None,
            created_at: "2026-12-07T00:00:00Z".into(),
            updated_at: "2026-12-07T00:00:00Z".into(),
        };
        let redacted = render_server_config(&iface, &[peer.clone()], true);
        assert!(redacted.contains("PrivateKey = <REDACTED>"));
        assert!(redacted.contains("PresharedKey = <REDACTED>"));
        assert!(redacted.contains("AllowedIPs = 10.88.0.2/32, 192.168.10.0/24"));
        assert!(!redacted.contains("SUPER_SECRET_SERVER_KEY"));
        assert!(!redacted.contains("SECRET_PSK"));

        let full = render_server_config(&iface, &[peer], false);
        assert!(full.contains("PrivateKey = SUPER_SECRET_SERVER_KEY"));
        assert!(full.contains("PresharedKey = SECRET_PSK"));
    }
}
