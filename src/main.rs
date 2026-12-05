use anyhow::Context;
use restic_backup_manager::{
    api::{AppState, build_router},
    auth::ensure_admin_user,
    config::AppConfig,
    crypto::SecretCipher,
    db::init_pool,
    restic::ResticRunner,
    scheduler::Scheduler,
};
use std::{net::SocketAddr, sync::Arc};
use tokio::net::TcpListener;
use tracing_subscriber::{EnvFilter, fmt};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("restic_backup_manager=info,tower_http=info"));
    fmt().with_env_filter(filter).with_target(false).init();

    let config = AppConfig::from_env();
    if config.webauthn_rp()?.is_none() {
        tracing::info!(
            "Passkeys are disabled. Set WEBAUTHN_RP_ID and WEBAUTHN_RP_ORIGIN to enable them"
        );
    }
    if config.backup_roots.is_empty() && !config.allow_unrestricted_paths {
        tracing::warn!(
            "BACKUP_ROOTS is unset and /sources does not exist. The path browser is empty \
             until you set BACKUP_ROOTS"
        );
    }
    std::fs::create_dir_all(&config.data_dir)
        .with_context(|| format!("failed to create DATA_DIR {}", config.data_dir.display()))?;
    std::fs::create_dir_all(&config.restic_cache_dir).with_context(|| {
        format!(
            "failed to create RESTIC_CACHE_DIR {}",
            config.restic_cache_dir.display()
        )
    })?;

    let cipher = SecretCipher::load_or_create(&config.data_dir, config.secret_key_hex.as_deref())?;
    let pool = init_pool(&config.database_url).await?;

    ensure_admin_user(&pool, &config)
        .await
        .map_err(|e| anyhow::anyhow!("failed to ensure initial admin user: {e}"))?;

    let runner = ResticRunner::new(config.restic_bin.clone(), config.restic_cache_dir.clone());
    let scheduler = Arc::new(Scheduler::new(
        pool.clone(),
        cipher.clone(),
        runner.clone(),
        config.scheduler_interval_secs,
    ));
    scheduler
        .initialize()
        .await
        .map_err(|e| anyhow::anyhow!("failed to initialize scheduler: {e}"))?;
    scheduler.clone().spawn_background_loop();

    let state = AppState {
        pool,
        config: Arc::new(config.clone()),
        cipher,
        runner,
        scheduler,
        limiter: Arc::default(),
    };

    let app = build_router(state);
    let listener = TcpListener::bind(&config.bind_addr)
        .await
        .with_context(|| format!("failed to bind to {}", config.bind_addr))?;

    tracing::info!(
        addr = %config.bind_addr,
        data_dir = %config.data_dir.display(),
        backup_roots = ?config.backup_roots,
        "Restic Backup Manager listening"
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("HTTP server error")?;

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
    tracing::info!("Shutdown signal received, stopping server");
}
