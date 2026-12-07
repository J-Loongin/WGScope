use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "wgscoped", version, about = "WGScope WireGuard management daemon")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the HTTP API and embedded SPA server
    Serve(ServeArgs),
    /// Reset (or create) the admin user's password in the SQLite database
    ResetPassword(ResetPasswordArgs),
}

#[derive(Debug, clap::Args)]
pub struct ServeArgs {
    /// Socket address to bind to
    #[arg(long, default_value = "127.0.0.1:8080")]
    pub listen: String,

    /// Path to the SQLite database file
    #[arg(long, default_value = "wgscope.db")]
    pub db: PathBuf,

    /// Path to the WireGuard configuration backup file
    #[arg(long, default_value = "/etc/wireguard/wg0.conf")]
    pub wg_conf: PathBuf,

    /// Run with in-memory mock WireGuard, nftables, and flow collector drivers
    #[arg(long, default_value_t = false)]
    pub mock: bool,

    /// Mark the session cookie with the Secure attribute
    #[arg(long, default_value_t = false)]
    pub secure_cookie: bool,

    /// Number of days to retain 5-tuple flow records in SQLite (minimum 1)
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..))]
    pub flow_retention_days: u64,

    /// Interval in seconds between eBPF/mock flow flushes to SQLite (minimum 1)
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..))]
    pub flow_flush_interval_secs: u64,

    /// Interval in seconds between expired peer revocation checks (minimum 1)
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..))]
    pub peer_expiry_check_secs: u64,
}

#[derive(Debug, clap::Args)]
pub struct ResetPasswordArgs {
    /// Path to the SQLite database file
    #[arg(long, default_value = "wgscope.db")]
    pub db: PathBuf,

    /// Admin username
    #[arg(long)]
    pub username: String,

    /// New admin password (minimum 8 characters)
    #[arg(long)]
    pub password: String,
}
