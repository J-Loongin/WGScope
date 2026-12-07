use async_trait::async_trait;
use std::sync::Mutex;

use crate::error::AppError;
use crate::firewall::FirewallDriver;

#[derive(Debug)]
struct MockFirewallState {
    active: bool,
    allowed_pairs: Vec<(String, String)>,
    ip_forward_enabled: bool,
}

impl Default for MockFirewallState {
    fn default() -> Self {
        Self {
            active: false,
            allowed_pairs: Vec::new(),
            ip_forward_enabled: true,
        }
    }
}

#[derive(Debug, Default)]
pub struct MockFirewall {
    state: Mutex<MockFirewallState>,
}

impl MockFirewall {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn allowed_pairs(&self) -> Vec<(String, String)> {
        self.state.lock().unwrap().allowed_pairs.clone()
    }

    pub fn set_ip_forward_enabled(&self, enabled: bool) {
        self.state.lock().unwrap().ip_forward_enabled = enabled;
    }
}

#[async_trait]
impl FirewallDriver for MockFirewall {
    async fn sync_policy(
        &self,
        isolate_clients: bool,
        allowed_pairs: &[(String, String)],
    ) -> Result<(), AppError> {
        let mut state = self.state.lock().unwrap();
        state.active = isolate_clients;
        state.allowed_pairs = if isolate_clients {
            allowed_pairs.to_vec()
        } else {
            Vec::new()
        };
        Ok(())
    }

    async fn is_isolation_active(&self) -> Result<bool, AppError> {
        Ok(self.state.lock().unwrap().active)
    }

    async fn is_ip_forward_enabled(&self) -> Result<bool, AppError> {
        Ok(self.state.lock().unwrap().ip_forward_enabled)
    }
}
