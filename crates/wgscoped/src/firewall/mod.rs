pub mod mock;
pub mod nftables;

use async_trait::async_trait;
use sqlx::SqlitePool;

use crate::{db, error::AppError, ipam};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewallAclPolicy {
    pub any_pairs: Vec<(String, String)>,
    pub icmp_pairs: Vec<(String, String)>,
    pub tcp_all_ports_pairs: Vec<(String, String)>,
    pub udp_all_ports_pairs: Vec<(String, String)>,
    pub tcp_port_rules: Vec<(String, String, u16)>,
    pub udp_port_rules: Vec<(String, String, u16)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewallNatConfig {
    pub enabled: bool,
    pub wg_subnet_cidr: String,
    pub egress_interface: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FirewallDropCounter {
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFirewallDropEvent {
    pub occurred_at: String,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub proto: String,
    pub packet_len: u32,
    pub in_iface: String,
    pub out_iface: String,
    pub journal_cursor: Option<String>,
}

#[async_trait]
pub trait FirewallDriver: Send + Sync {
    async fn sync_policy(
        &self,
        isolate_clients: bool,
        policy: &FirewallAclPolicy,
        nat: &FirewallNatConfig,
    ) -> Result<(), AppError>;

    async fn is_isolation_active(&self) -> Result<bool, AppError>;

    async fn is_nat_active(&self) -> Result<bool, AppError>;

    async fn is_ip_forward_enabled(&self) -> Result<bool, AppError>;

    async fn set_ip_forward(&self, enabled: bool) -> Result<(), AppError>;

    async fn detect_egress_interfaces(&self) -> Result<(Option<String>, Vec<String>), AppError>;

    async fn drop_counter(&self) -> Result<FirewallDropCounter, AppError>;

    async fn poll_drop_events(
        &self,
        after_cursor: Option<&str>,
    ) -> Result<(Vec<RawFirewallDropEvent>, Option<String>), AppError>;
}

pub async fn sync_firewall_from_db(
    pool: &SqlitePool,
    firewall: &dyn FirewallDriver,
) -> Result<(), AppError> {
    let iface = db::get_interface(pool).await?;
    if !iface.configured {
        return Ok(());
    }

    if iface.nat_enabled {
        if let Err(err) = firewall.set_ip_forward(true).await {
            tracing::warn!(error = %err, "Failed to enable ip_forward during NAT sync");
        }
    }

    let policy = db::list_active_acl_policy(pool).await?;
    let wg_subnet_cidr = ipam::network_cidr_string(&iface.address_cidr)?;
    let egress_interface = if iface.nat_egress_interface.trim().is_empty() {
        firewall.detect_egress_interfaces().await?.0
    } else {
        Some(iface.nat_egress_interface.trim().to_string())
    };
    let nat = FirewallNatConfig {
        enabled: iface.nat_enabled,
        wg_subnet_cidr,
        egress_interface,
    };

    firewall
        .sync_policy(iface.nft_isolate_clients, &policy, &nat)
        .await
}
