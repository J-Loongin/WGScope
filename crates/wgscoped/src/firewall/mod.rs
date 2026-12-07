pub mod mock;
#[cfg(target_os = "linux")]
pub mod nftables;

use async_trait::async_trait;

use crate::error::AppError;

#[async_trait]
pub trait FirewallDriver: Send + Sync {
    async fn apply_client_isolation(&self, enabled: bool) -> Result<(), AppError>;
    async fn is_isolation_active(&self) -> Result<bool, AppError>;
}
