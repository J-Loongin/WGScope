use async_trait::async_trait;
use chrono::Utc;
use defguard_wireguard_rs::{
    InterfaceConfiguration, Kernel, WGApi, WireguardInterfaceApi, key::Key, net::IpAddrMask,
    peer::Peer,
};
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use tokio::process::Command;

use crate::error::AppError;
use crate::wg::{
    InterfaceLinkState, PeerRuntimeStats, WgInterfaceSpec, WgPeerRateLimit, WgPeerSpec,
    WireGuardDriver,
};

pub struct LinuxWireGuardDriver {
    wg_conf_path: PathBuf,
}

impl LinuxWireGuardDriver {
    pub fn new(wg_conf_path: PathBuf) -> Self {
        Self { wg_conf_path }
    }

    fn map_wg_err(context: &str, err: impl std::fmt::Display) -> AppError {
        AppError::internal(format!("{context}: {err}"))
    }

    fn spec_to_peer(spec: &WgPeerSpec) -> Result<Peer, AppError> {
        let pub_key: Key = spec
            .public_key
            .as_str()
            .try_into()
            .map_err(|e| Self::map_wg_err("Invalid peer public key", e))?;
        let mut peer = Peer::new(pub_key);
        if let Some(psk_str) = &spec.preshared_key {
            if !psk_str.is_empty() {
                let psk: Key = psk_str
                    .as_str()
                    .try_into()
                    .map_err(|e| Self::map_wg_err("Invalid peer preshared key", e))?;
                peer.preshared_key = Some(psk);
            }
        }
        let allowed_ip: IpAddrMask = spec
            .tunnel_ip
            .parse()
            .map_err(|e| Self::map_wg_err("Invalid peer tunnel_ip", e))?;
        let mut allowed_ips = vec![allowed_ip];
        for subnet in &spec.routed_subnets {
            let trimmed = subnet.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mask: IpAddrMask = trimmed
                .parse()
                .map_err(|e| Self::map_wg_err("Invalid peer routed_subnet", e))?;
            allowed_ips.push(mask);
        }
        peer.set_allowed_ips(allowed_ips);
        if spec.persistent_keepalive > 0 {
            peer.persistent_keepalive_interval = Some(spec.persistent_keepalive);
        }
        Ok(peer)
    }

    async fn backup_existing_conf(&self) -> Result<(), AppError> {
        if tokio::fs::try_exists(&self.wg_conf_path).await.unwrap_or(false) {
            let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
            let file_name = self
                .wg_conf_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("wg0.conf");
            let backup_name = format!("{file_name}.bak.{ts}");
            let backup_path = self.wg_conf_path.with_file_name(backup_name);
            tokio::fs::copy(&self.wg_conf_path, &backup_path)
                .await
                .map_err(|e| {
                    AppError::internal(format!(
                        "Failed to backup {} to {}: {e}",
                        self.wg_conf_path.display(),
                        backup_path.display()
                    ))
                })?;
            let _ = tokio::fs::set_permissions(
                &backup_path,
                std::fs::Permissions::from_mode(0o600),
            )
            .await;
        }
        Ok(())
    }

    async fn write_conf_0600(&self, content: &str) -> Result<(), AppError> {
        write_file_0600(&self.wg_conf_path, content).await
    }

    async fn ensure_link_exists_and_up(&self, ifname: &str) -> Result<(), AppError> {
        let check = Command::new("ip")
            .args(["link", "show", "dev", ifname])
            .output()
            .await
            .map_err(|e| AppError::internal(format!("Failed to execute ip link show: {e}")))?;

        if !check.status.success() {
            let mut wgapi = WGApi::<Kernel>::new(ifname)
                .map_err(|e| Self::map_wg_err("Failed to initialize WGApi", e))?;
            if let Err(err) = wgapi.create_interface() {
                tracing::warn!(error = %err, "WGApi create_interface failed, trying ip link add");
                let add = Command::new("ip")
                    .args(["link", "add", "dev", ifname, "type", "wireguard"])
                    .output()
                    .await
                    .map_err(|e| {
                        AppError::internal(format!("Failed to execute ip link add: {e}"))
                    })?;
                if !add.status.success() {
                    let stderr = String::from_utf8_lossy(&add.stderr);
                    return Err(AppError::internal(format!(
                        "Failed to create interface {ifname}: {}",
                        stderr.trim()
                    )));
                }
            }
        }

        let up = Command::new("ip")
            .args(["link", "set", "up", "dev", ifname])
            .output()
            .await
            .map_err(|e| AppError::internal(format!("Failed to execute ip link set up: {e}")))?;
        if !up.status.success() {
            let stderr = String::from_utf8_lossy(&up.stderr);
            return Err(AppError::internal(format!(
                "Failed to bring up {ifname}: {}",
                stderr.trim()
            )));
        }
        Ok(())
    }

    async fn sync_interface_addr(&self, ifname: &str, address_cidr: &str) -> Result<(), AppError> {
        let flush = Command::new("ip")
            .args(["addr", "flush", "dev", ifname])
            .output()
            .await
            .map_err(|e| AppError::internal(format!("Failed to execute ip addr flush: {e}")))?;
        if !flush.status.success() {
            let stderr = String::from_utf8_lossy(&flush.stderr);
            tracing::warn!(stderr = %stderr.trim(), "ip addr flush warning");
        }

        let add = Command::new("ip")
            .args(["addr", "add", address_cidr, "dev", ifname])
            .output()
            .await
            .map_err(|e| AppError::internal(format!("Failed to execute ip addr add: {e}")))?;
        if !add.status.success() {
            let stderr = String::from_utf8_lossy(&add.stderr);
            return Err(AppError::internal(format!(
                "Failed to assign {address_cidr} to {ifname}: {}",
                stderr.trim()
            )));
        }
        Ok(())
    }

    async fn apply_netlink_host_and_peers(
        &self,
        iface: &WgInterfaceSpec,
        enabled_peers: &[WgPeerSpec],
    ) -> Result<(), AppError> {
        let addr_mask: IpAddrMask = iface
            .address_cidr
            .parse()
            .map_err(|e| Self::map_wg_err("Invalid interface address_cidr", e))?;

        let wg_peers: Vec<Peer> = enabled_peers
            .iter()
            .map(Self::spec_to_peer)
            .collect::<Result<Vec<_>, _>>()?;

        let ifname = iface.name.clone();
        let config = InterfaceConfiguration {
            name: ifname.clone(),
            prvkey: iface.private_key.clone(),
            addresses: vec![addr_mask],
            port: iface.listen_port,
            peers: Vec::new(),
            mtu: Some(u32::from(iface.mtu)),
            fwmark: None,
        };

        tokio::task::spawn_blocking(move || -> Result<(), AppError> {
            let wgapi = WGApi::<Kernel>::new(&ifname)
                .map_err(|e| Self::map_wg_err("Failed to initialize WGApi", e))?;
            wgapi
                .configure_interface(&config)
                .map_err(|e| Self::map_wg_err("Failed to configure WireGuard interface", e))?;
            for peer in &wg_peers {
                wgapi
                    .configure_peer(peer)
                    .map_err(|e| Self::map_wg_err("Failed to configure WireGuard peer", e))?;
            }
            Ok(())
        })
        .await
        .map_err(|e| AppError::internal(format!("Blocking WireGuard task panicked: {e}")))?
    }
}

async fn write_file_0600(path: &Path, content: &str) -> Result<(), AppError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await.map_err(|e| {
                AppError::internal(format!(
                    "Failed to create directory {}: {e}",
                    parent.display()
                ))
            })?;
        }
    }
    tokio::fs::write(path, content.as_bytes())
        .await
        .map_err(|e| AppError::internal(format!("Failed to write {}: {e}", path.display())))?;
    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .await
        .map_err(|e| {
            AppError::internal(format!(
                "Failed to set 0600 permissions on {}: {e}",
                path.display()
            ))
        })?;
    Ok(())
}

#[async_trait]
impl WireGuardDriver for LinuxWireGuardDriver {
    async fn interface_state(&self, ifname: &str) -> Result<InterfaceLinkState, AppError> {
        let out = Command::new("ip")
            .args(["-o", "link", "show", "dev", ifname])
            .output()
            .await
            .map_err(|e| AppError::internal(format!("Failed to run ip link show: {e}")))?;

        if !out.status.success() {
            return Ok(InterfaceLinkState::Down);
        }

        let stdout = String::from_utf8_lossy(&out.stdout);
        // Check interface flags in angle brackets e.g. <POINTOPOINT,NOARP,UP,LOWER_UP>
        if let (Some(start), Some(end)) = (stdout.find('<'), stdout.find('>')) {
            let flags = &stdout[start + 1..end];
            if flags.split(',').any(|f| f == "UP") {
                return Ok(InterfaceLinkState::Up);
            }
        }
        Ok(InterfaceLinkState::Down)
    }

    async fn rebuild_interface(
        &self,
        iface: &WgInterfaceSpec,
        enabled_peers: &[WgPeerSpec],
        rendered_conf: &str,
    ) -> Result<(), AppError> {
        self.backup_existing_conf().await?;
        self.ensure_link_exists_and_up(&iface.name).await?;
        self.sync_interface_addr(&iface.name, &iface.address_cidr)
            .await?;
        self.apply_netlink_host_and_peers(iface, enabled_peers)
            .await?;
        // Ensure link remains UP after configure_interface
        let _ = Command::new("ip")
            .args(["link", "set", "up", "dev", &iface.name])
            .output()
            .await;
        self.write_conf_0600(rendered_conf).await?;
        Ok(())
    }

    async fn update_interface(
        &self,
        iface: &WgInterfaceSpec,
        enabled_peers: &[WgPeerSpec],
        rendered_conf: &str,
    ) -> Result<(), AppError> {
        self.ensure_link_exists_and_up(&iface.name).await?;
        self.apply_netlink_host_and_peers(iface, enabled_peers)
            .await?;
        let _ = Command::new("ip")
            .args(["link", "set", "up", "dev", &iface.name])
            .output()
            .await;
        self.write_conf_0600(rendered_conf).await?;
        Ok(())
    }

    async fn upsert_peer(
        &self,
        ifname: &str,
        peer: &WgPeerSpec,
        rendered_conf: &str,
    ) -> Result<(), AppError> {
        let wg_peer = Self::spec_to_peer(peer)?;
        let ifname = ifname.to_string();
        tokio::task::spawn_blocking(move || -> Result<(), AppError> {
            let wgapi = WGApi::<Kernel>::new(&ifname)
                .map_err(|e| Self::map_wg_err("Failed to initialize WGApi", e))?;
            wgapi
                .configure_peer(&wg_peer)
                .map_err(|e| Self::map_wg_err("Failed to upsert WireGuard peer", e))?;
            Ok(())
        })
        .await
        .map_err(|e| AppError::internal(format!("Blocking WireGuard task panicked: {e}")))??;

        self.write_conf_0600(rendered_conf).await?;
        Ok(())
    }

    async fn remove_peer(
        &self,
        ifname: &str,
        public_key: &str,
        rendered_conf: &str,
    ) -> Result<(), AppError> {
        let check = Command::new("ip")
            .args(["link", "show", "dev", ifname])
            .output()
            .await
            .map_err(|e| AppError::internal(format!("Failed to check interface {ifname}: {e}")))?;

        if check.status.success() {
            let key: Key = public_key
                .try_into()
                .map_err(|e| Self::map_wg_err("Invalid peer public key", e))?;
            let ifname = ifname.to_string();
            tokio::task::spawn_blocking(move || -> Result<(), AppError> {
                let wgapi = WGApi::<Kernel>::new(&ifname)
                    .map_err(|e| Self::map_wg_err("Failed to initialize WGApi", e))?;
                wgapi
                    .remove_peer(&key)
                    .map_err(|e| Self::map_wg_err("Failed to remove WireGuard peer", e))?;
                Ok(())
            })
            .await
            .map_err(|e| AppError::internal(format!("Blocking WireGuard task panicked: {e}")))??;
        } else {
            tracing::warn!(interface = %ifname, "Interface not present during peer removal; updating wg0.conf only");
        }

        self.write_conf_0600(rendered_conf).await?;
        Ok(())
    }

    async fn sync_routes(&self, ifname: &str, subnets: &[String]) -> Result<(), AppError> {
        use std::collections::BTreeSet;

        let link_check = Command::new("ip")
            .args(["link", "show", "dev", ifname])
            .output()
            .await
            .map_err(|e| AppError::internal(format!("Failed to check interface {ifname}: {e}")))?;
        if !link_check.status.success() {
            tracing::warn!(interface = %ifname, "Interface not present; skipping kernel route sync");
            return Ok(());
        }

        let desired: BTreeSet<String> = subnets
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let existing_out = Command::new("ip")
            .args(["-4", "route", "show", "dev", ifname, "proto", "199"])
            .output()
            .await
            .map_err(|e| AppError::internal(format!("Failed to list kernel routes: {e}")))?;

        let existing_stdout = String::from_utf8_lossy(&existing_out.stdout);
        for line in existing_stdout.lines() {
            if let Some(cidr) = line.split_whitespace().next() {
                if !desired.contains(cidr) {
                    let del = Command::new("ip")
                        .args(["-4", "route", "del", cidr, "dev", ifname, "proto", "199"])
                        .output()
                        .await
                        .map_err(|e| {
                            AppError::internal(format!("Failed to delete route {cidr}: {e}"))
                        })?;
                    if !del.status.success() {
                        let stderr = String::from_utf8_lossy(&del.stderr);
                        tracing::warn!(route = %cidr, stderr = %stderr.trim(), "Failed to remove stale subnet route");
                    }
                }
            }
        }

        for cidr in &desired {
            let add = Command::new("ip")
                .args(["-4", "route", "replace", cidr, "dev", ifname, "proto", "199"])
                .output()
                .await
                .map_err(|e| AppError::internal(format!("Failed to add route {cidr}: {e}")))?;
            if !add.status.success() {
                let stderr = String::from_utf8_lossy(&add.stderr);
                return Err(AppError::internal(format!(
                    "Failed to install route {cidr} dev {ifname}: {}",
                    stderr.trim()
                )));
            }
        }

        Ok(())
    }

    async fn sync_rate_limits(
        &self,
        ifname: &str,
        limits: &[WgPeerRateLimit],
    ) -> Result<(), AppError> {
        let link_check = Command::new("ip")
            .args(["link", "show", "dev", ifname])
            .output()
            .await
            .map_err(|e| AppError::internal(format!("Failed to check interface {ifname}: {e}")))?;
        if !link_check.status.success() {
            tracing::warn!(interface = %ifname, "Interface not present; skipping tc rate limit sync");
            return Ok(());
        }

        // 1. Egress shaping (server -> peer, root HTB)
        let del_root = Command::new("tc")
            .args(["qdisc", "del", "dev", ifname, "root"])
            .output()
            .await
            .map_err(|e| AppError::internal(format!("Failed to clear root tc qdisc: {e}")))?;
        if !del_root.status.success() {
            let stderr = String::from_utf8_lossy(&del_root.stderr);
            if !stderr.contains("No such file or directory")
                && !stderr.contains("Cannot delete qdisc with handle of zero")
                && !stderr.contains("No such device")
                && !stderr.contains("Invalid handle")
            {
                return Err(AppError::internal(format!(
                    "Failed to reset root qdisc on {ifname}: {}",
                    stderr.trim()
                )));
            }
        }

        let down_limits: Vec<(&str, u32)> = limits
            .iter()
            .filter_map(|lim| {
                let kbps = lim.down_kbps.filter(|&v| v > 0)?;
                let host = lim
                    .tunnel_ip
                    .split('/')
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())?;
                Some((host, kbps))
            })
            .collect();

        if !down_limits.is_empty() {
            let out = Command::new("tc")
                .args([
                    "qdisc", "replace", "dev", ifname, "root", "handle", "1:", "htb", "default",
                    "9999",
                ])
                .output()
                .await
                .map_err(|e| AppError::internal(format!("Failed to install root HTB qdisc: {e}")))?;
            if !out.status.success() {
                return Err(AppError::internal(format!(
                    "tc root HTB qdisc failed on {ifname}: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }

            let def_class = Command::new("tc")
                .args([
                    "class", "replace", "dev", ifname, "parent", "1:", "classid", "1:9999", "htb",
                    "rate", "10gbit", "ceil", "10gbit",
                ])
                .output()
                .await
                .map_err(|e| AppError::internal(format!("Failed to create default HTB class: {e}")))?;
            if !def_class.status.success() {
                return Err(AppError::internal(format!(
                    "tc default HTB class failed on {ifname}: {}",
                    String::from_utf8_lossy(&def_class.stderr).trim()
                )));
            }

            for (idx, (host, kbps)) in down_limits.iter().enumerate() {
                let minor = format!("{:x}", 0x10 + idx);
                let classid = format!("1:{minor}");
                let rate = format!("{kbps}kbit");
                let dst_cidr = format!("{host}/32");

                let cls = Command::new("tc")
                    .args([
                        "class", "replace", "dev", ifname, "parent", "1:", "classid", &classid,
                        "htb", "rate", &rate, "ceil", &rate,
                    ])
                    .output()
                    .await
                    .map_err(|e| AppError::internal(format!("Failed to add HTB class: {e}")))?;
                if !cls.status.success() {
                    return Err(AppError::internal(format!(
                        "tc HTB class {classid} failed on {ifname}: {}",
                        String::from_utf8_lossy(&cls.stderr).trim()
                    )));
                }

                let flt = Command::new("tc")
                    .args([
                        "filter", "add", "dev", ifname, "protocol", "ip", "parent", "1:", "prio",
                        "1", "u32", "match", "ip", "dst", &dst_cidr, "flowid", &classid,
                    ])
                    .output()
                    .await
                    .map_err(|e| AppError::internal(format!("Failed to add HTB u32 filter: {e}")))?;
                if !flt.status.success() {
                    return Err(AppError::internal(format!(
                        "tc HTB filter failed on {ifname} for {dst_cidr}: {}",
                        String::from_utf8_lossy(&flt.stderr).trim()
                    )));
                }
            }
        }

        // 2. Ingress policing (peer -> server, clsact ingress pref 500 only; NEVER delete clsact)
        let del_ing = Command::new("tc")
            .args(["filter", "del", "dev", ifname, "ingress", "pref", "500"])
            .output()
            .await
            .map_err(|e| AppError::internal(format!("Failed to clear ingress tc filters: {e}")))?;
        if !del_ing.status.success() {
            let stderr = String::from_utf8_lossy(&del_ing.stderr);
            if !stderr.contains("No such file or directory")
                && !stderr.contains("Cannot find specified filter")
                && !stderr.contains("Invalid handle")
                && !stderr.contains("No such device")
            {
                tracing::debug!(interface = %ifname, stderr = %stderr.trim(), "Ignored ingress filter cleanup output");
            }
        }

        let up_limits: Vec<(&str, u32)> = limits
            .iter()
            .filter_map(|lim| {
                let kbps = lim.up_kbps.filter(|&v| v > 0)?;
                let host = lim
                    .tunnel_ip
                    .split('/')
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())?;
                Some((host, kbps))
            })
            .collect();

        if !up_limits.is_empty() {
            let add_clsact = Command::new("tc")
                .args(["qdisc", "add", "dev", ifname, "clsact"])
                .output()
                .await
                .map_err(|e| AppError::internal(format!("Failed to ensure clsact qdisc: {e}")))?;
            if !add_clsact.status.success() {
                let stderr = String::from_utf8_lossy(&add_clsact.stderr);
                if !stderr.contains("File exists") {
                    return Err(AppError::internal(format!(
                        "tc clsact qdisc failed on {ifname}: {}",
                        stderr.trim()
                    )));
                }
            }

            for (host, kbps) in up_limits {
                let rate = format!("{kbps}kbit");
                let burst = ((u64::from(kbps) * 125) / 8).clamp(16_384, 1_048_576);
                let burst_str = burst.to_string();
                let src_cidr = format!("{host}/32");

                let flt = Command::new("tc")
                    .args([
                        "filter", "add", "dev", ifname, "ingress", "pref", "500", "protocol", "ip",
                        "u32", "match", "ip", "src", &src_cidr, "police", "rate", &rate, "burst",
                        &burst_str, "drop", "flowid", ":1",
                    ])
                    .output()
                    .await
                    .map_err(|e| {
                        AppError::internal(format!("Failed to add ingress police filter: {e}"))
                    })?;
                if !flt.status.success() {
                    return Err(AppError::internal(format!(
                        "tc ingress police filter failed on {ifname} for {src_cidr}: {}",
                        String::from_utf8_lossy(&flt.stderr).trim()
                    )));
                }
            }
        }

        Ok(())
    }

    async fn peer_stats(
        &self,
        ifname: &str,
    ) -> Result<HashMap<String, PeerRuntimeStats>, AppError> {
        let ifname = ifname.to_string();
        tokio::task::spawn_blocking(move || -> Result<HashMap<String, PeerRuntimeStats>, AppError> {
            let wgapi = WGApi::<Kernel>::new(&ifname)
                .map_err(|e| Self::map_wg_err("Failed to initialize WGApi", e))?;
            let host = match wgapi.read_interface_data() {
                Ok(h) => h,
                Err(err) => {
                    tracing::warn!(error = %err, interface = %ifname, "Could not read WireGuard interface stats");
                    return Ok(HashMap::new());
                }
            };

            let mut out = HashMap::with_capacity(host.peers.len());
            for (key, peer) in host.peers {
                let last_handshake_epoch_secs = peer
                    .last_handshake
                    .and_then(|st| st.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .filter(|&secs| secs > 0);
                out.insert(
                    key.to_string(),
                    PeerRuntimeStats {
                        endpoint: peer.endpoint.map(|e| e.to_string()),
                        last_handshake_epoch_secs,
                        rx_bytes: peer.rx_bytes,
                        tx_bytes: peer.tx_bytes,
                    },
                );
            }
            Ok(out)
        })
        .await
        .map_err(|e| AppError::internal(format!("Blocking WireGuard task panicked: {e}")))?
    }
}
