use async_trait::async_trait;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::AppError;
use crate::firewall::FirewallDriver;

#[derive(Debug, Default)]
pub struct MockFirewall {
    active: AtomicBool,
}

impl MockFirewall {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl FirewallDriver for MockFirewall {
    async fn apply_client_isolation(&self, enabled: bool) -> Result<(), AppError> {
        self.active.store(enabled, Ordering::SeqCst);
        Ok(())
    }

    async fn is_isolation_active(&self) -> Result<bool, AppError> {
        Ok(self.active.load(Ordering::SeqCst))
    }
}
