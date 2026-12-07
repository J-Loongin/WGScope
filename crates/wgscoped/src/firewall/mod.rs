pub mod mock;
pub mod nftables;

use async_trait::async_trait;
use sqlx::SqlitePool;

use crate::{db, error::AppError};

#[async_trait]
pub trait FirewallDriver: Send + Sync {
    async fn sync_policy(
        &self,
        isolate_clients: bool,
        allowed_pairs: &[(String, String)],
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
    let allowed_pairs = db::list_active_acl_ip_pairs(pool).await?;
    firewall
        .sync_policy(iface.nft_isolate_clients, &allowed_pairs)
        .await
}
