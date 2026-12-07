use async_trait::async_trait;
use std::collections::VecDeque;
use std::sync::Mutex;

use crate::error::AppError;
use crate::firewall::{
    FirewallAclPolicy, FirewallDriver, FirewallDropCounter, FirewallNatConfig, RawFirewallDropEvent,
};

#[derive(Debug)]
struct MockFirewallState {
    active: bool,
    nat_active: bool,
    policy: FirewallAclPolicy,
    nat: FirewallNatConfig,
    ip_forward_enabled: bool,
    detected_egress: Option<String>,
    available_egress: Vec<String>,
    drop_counter: FirewallDropCounter,
    pending_drops: VecDeque<RawFirewallDropEvent>,
    last_cursor: Option<String>,
}

impl Default for MockFirewallState {
    fn default() -> Self {
        Self {
            active: false,
            nat_active: false,
            policy: FirewallAclPolicy::default(),
            nat: FirewallNatConfig::default(),
            ip_forward_enabled: true,
            detected_egress: Some("eth0".to_string()),
            available_egress: vec!["eth0".to_string()],
            drop_counter: FirewallDropCounter::default(),
            pending_drops: VecDeque::new(),
            last_cursor: None,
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
        self.state.lock().unwrap().policy.any_pairs.clone()
    }

    pub fn policy(&self) -> FirewallAclPolicy {
        self.state.lock().unwrap().policy.clone()
    }

    pub fn nat_config(&self) -> FirewallNatConfig {
        self.state.lock().unwrap().nat.clone()
    }

    pub fn set_ip_forward_enabled(&self, enabled: bool) {
        self.state.lock().unwrap().ip_forward_enabled = enabled;
    }

    pub fn set_drop_counter(&self, packets: u64, bytes: u64) {
        self.state.lock().unwrap().drop_counter = FirewallDropCounter { packets, bytes };
    }

    pub fn push_mock_drop_event(&self, event: RawFirewallDropEvent) {
        let mut state = self.state.lock().unwrap();
        state.drop_counter.packets += 1;
        state.drop_counter.bytes += u64::from(event.packet_len);
        state.pending_drops.push_back(event);
    }
}

#[async_trait]
impl FirewallDriver for MockFirewall {
    async fn sync_policy(
        &self,
        isolate_clients: bool,
        policy: &FirewallAclPolicy,
        nat: &FirewallNatConfig,
    ) -> Result<(), AppError> {
        let mut state = self.state.lock().unwrap();
        state.active = isolate_clients;
        state.nat_active = nat.enabled;
        state.nat = nat.clone();
        state.policy = if isolate_clients {
            policy.clone()
        } else {
            FirewallAclPolicy::default()
        };
        Ok(())
    }

    async fn is_isolation_active(&self) -> Result<bool, AppError> {
        Ok(self.state.lock().unwrap().active)
    }

    async fn is_nat_active(&self) -> Result<bool, AppError> {
        Ok(self.state.lock().unwrap().nat_active)
    }

    async fn is_ip_forward_enabled(&self) -> Result<bool, AppError> {
        Ok(self.state.lock().unwrap().ip_forward_enabled)
    }

    async fn set_ip_forward(&self, enabled: bool) -> Result<(), AppError> {
        self.state.lock().unwrap().ip_forward_enabled = enabled;
        Ok(())
    }

    async fn detect_egress_interfaces(&self) -> Result<(Option<String>, Vec<String>), AppError> {
        let state = self.state.lock().unwrap();
        Ok((state.detected_egress.clone(), state.available_egress.clone()))
    }

    async fn drop_counter(&self) -> Result<FirewallDropCounter, AppError> {
        Ok(self.state.lock().unwrap().drop_counter)
    }

    async fn poll_drop_events(
        &self,
        _after_cursor: Option<&str>,
    ) -> Result<(Vec<RawFirewallDropEvent>, Option<String>), AppError> {
        let mut state = self.state.lock().unwrap();
        let events: Vec<RawFirewallDropEvent> = state.pending_drops.drain(..).collect();
        if let Some(last) = events.last() {
            if let Some(ref cursor) = last.journal_cursor {
                state.last_cursor = Some(cursor.clone());
            }
        }
        Ok((events, state.last_cursor.clone()))
    }
}
