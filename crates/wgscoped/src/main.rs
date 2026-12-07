use clap::Parser;
use std::sync::Arc;
use tracing_subscriber::{EnvFilter, fmt};

use wgscoped::{
    cli::{Cli, Command, ResetPasswordArgs, ServeArgs},
    crypto, db,
    firewall::{FirewallDriver, mock::MockFirewall},
    routes,
    state::AppState,
    wg::{WireGuardDriver, mock::MockWireGuardDriver},
};

#[cfg(target_os = "linux")]
use wgscoped::{
    firewall::nftables::NftablesFirewall,
    wg::linux::LinuxWireGuardDriver,
};

#[tokio::main]
async fn main() {
    fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let result = match cli.command {
        Command::Serve(args) => run_serve(args).await,
        Command::ResetPassword(args) => run_reset_password(args).await,
    };

    if let Err(err) = result {
        tracing::error!(error = %err, "wgscoped exited with error");
        std::process::exit(1);
    }
}

async fn run_serve(args: ServeArgs) -> Result<(), Box<dyn std::error::Error>> {
    let pool = db::init_db(&args.db).await?;

    let (wg, firewall, driver_mode): (
        Arc<dyn WireGuardDriver>,
        Arc<dyn FirewallDriver>,
        &'static str,
    ) = build_drivers(&args);

    let state = AppState {
        db: pool,
        wg,
        firewall,
        driver_mode,
        secure_cookie: args.secure_cookie,
        wg_conf_path: args.wg_conf,
    };

    let app = routes::build_router(state);
    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    tracing::info!(
        listen = %args.listen,
        mode = driver_mode,
        db = %args.db.display(),
        "wgscoped listening"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

#[cfg(target_os = "linux")]
fn build_drivers(
    args: &ServeArgs,
) -> (
    Arc<dyn WireGuardDriver>,
    Arc<dyn FirewallDriver>,
    &'static str,
) {
    if args.mock {
        (
            Arc::new(MockWireGuardDriver::new()),
            Arc::new(MockFirewall::new()),
            "mock",
        )
    } else {
        (
            Arc::new(LinuxWireGuardDriver::new(args.wg_conf.clone())),
            Arc::new(NftablesFirewall::new("wg0")),
            "linux",
        )
    }
}

#[cfg(not(target_os = "linux"))]
fn build_drivers(
    args: &ServeArgs,
) -> (
    Arc<dyn WireGuardDriver>,
    Arc<dyn FirewallDriver>,
    &'static str,
) {
    if !args.mock {
        tracing::warn!("Non-Linux host detected; using mock WireGuard and nftables drivers");
    }
    (
        Arc::new(MockWireGuardDriver::new()),
        Arc::new(MockFirewall::new()),
        "mock",
    )
}

async fn run_reset_password(args: ResetPasswordArgs) -> Result<(), Box<dyn std::error::Error>> {
    let username = args.username.trim().to_string();
    if username.is_empty() || username.chars().count() > 64 {
        return Err("Username must be between 1 and 64 characters".into());
    }
    if args.password.chars().count() < 8 {
        return Err("Password must be at least 8 characters".into());
    }

    let pool = db::init_db(&args.db).await?;
    let password_hash = crypto::hash_password(&args.password)?;
    let now = db::now_utc_iso();

    if db::get_admin_user(&pool).await?.is_some() {
        sqlx::query("UPDATE admin_users SET username = ?, password_hash = ?, updated_at = ? WHERE id = 1")
            .bind(&username)
            .bind(&password_hash)
            .bind(&now)
            .execute(&pool)
            .await?;
        sqlx::query("DELETE FROM sessions")
            .execute(&pool)
            .await?;
        db::insert_audit_log(
            &pool,
            "cli",
            "auth.password_reset",
            &username,
            serde_json::json!({ "action": "updated" }),
        )
        .await?;
        tracing::info!(username = %username, "Admin password updated and existing sessions revoked");
    } else {
        sqlx::query("INSERT INTO admin_users (id, username, password_hash, created_at, updated_at) VALUES (1, ?, ?, ?, ?)")
            .bind(&username)
            .bind(&password_hash)
            .bind(&now)
            .bind(&now)
            .execute(&pool)
            .await?;
        db::insert_audit_log(
            &pool,
            "cli",
            "auth.password_reset",
            &username,
            serde_json::json!({ "action": "created" }),
        )
        .await?;
        tracing::info!(username = %username, "Admin user created");
    }

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
