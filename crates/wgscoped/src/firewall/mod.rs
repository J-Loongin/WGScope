pub mod mock;
pub mod nftables;

use async_trait::async_trait;
use sqlx::SqlitePool;

use crate::{db, error::AppError};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewallAclPolicy {
    pub any_pairs: Vec<(String, String)>,
    pub icmp_pairs: Vec<(String, String)>,
    pub tcp_all_ports_pairs: Vec<(String, String)>,
    pub udp_all_ports_pairs: Vec<(String, String)>,
    pub tcp_port_rules: Vec<(String, String, u16)>,
    pub udp_port_rules: Vec<(String, String, u16)>,
}

#[async_trait]
pub trait FirewallDriver: Send + Sync {
    async fn sync_policy(
        &self,
        isolate_clients: bool,
        policy: &FirewallAclPolicy,
    ) -> Result<(), AppError>;

    async fn is_isolation_active(&self) -> Result<bool, AppError>;

    async fn is_ip_forward_enabled(&self) -> Result<bool, AppError>;
}

pub async fn sync_firewall_from_db(
    pool: &SqlitePool,
    firewall: &dyn FirewallDriver,
) -> Result<(), AppError> {
    let iface = db::get_interface(pool).await?;
    if !iface.configured {
        return Ok(());
    }
    let policy = db::list_active_acl_policy(pool).await?;
    firewall
        .sync_policy(iface.nft_isolate_clients, &policy)
        .await
}
