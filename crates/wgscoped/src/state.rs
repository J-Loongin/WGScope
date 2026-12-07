use sqlx::SqlitePool;
use std::path::PathBuf;
use std::sync::Arc;

use crate::firewall::FirewallDriver;
use crate::flow::FlowCollector;
use crate::share_links::ShareLinkStore;
use crate::wg::WireGuardDriver;

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub wg: Arc<dyn WireGuardDriver>,
    pub firewall: Arc<dyn FirewallDriver>,
    pub flows: Arc<dyn FlowCollector>,
    pub share_links: Arc<ShareLinkStore>,
    pub driver_mode: &'static str,
    pub secure_cookie: bool,
    pub wg_conf_path: PathBuf,
    pub flow_retention_days: u64,
    pub flow_flush_interval_secs: u64,
    pub peer_expiry_check_secs: u64,
}
