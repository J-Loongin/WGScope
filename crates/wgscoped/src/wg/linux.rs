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
use crate::wg::{InterfaceLinkState, PeerRuntimeStats, WgInterfaceSpec, WgPeerSpec, WireGuardDriver};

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
