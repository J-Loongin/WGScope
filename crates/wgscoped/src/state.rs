use sqlx::SqlitePool;
use std::path::PathBuf;
use std::sync::Arc;

use crate::firewall::FirewallDriver;
use crate::wg::WireGuardDriver;

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub wg: Arc<dyn WireGuardDriver>,
    pub firewall: Arc<dyn FirewallDriver>,
    pub driver_mode: &'static str,
    pub secure_cookie: bool,
    pub wg_conf_path: PathBuf,
}
