use std::path::PathBuf;

use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

use swarm_agent::run_node_from_config;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("swarm_agent=info,swarm_sandbox=info")),
        )
        .init();

    let config_path = resolve_config_path()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        shutdown_signal().await;
        tracing::info!("shutdown signal received; stopping node runtime");
        let _ = shutdown_tx.send(true);
    });

    run_node_from_config(&config_path, shutdown_rx).await?;
    Ok(())
}

fn resolve_config_path() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    if let Some(first) = args.next() {
        if first == "--config" || first == "-c" {
            let path = args
                .next()
                .ok_or("missing path argument after --config")?;
            return Ok(PathBuf::from(path));
        }
        return Ok(PathBuf::from(first));
    }

    if let Ok(env_path) = std::env::var("SWARM_HOST_CONFIG")
        && !env_path.trim().is_empty()
    {
        return Ok(PathBuf::from(env_path));
    }

    if let Ok(home) = std::env::var("HOME") {
        return Ok(PathBuf::from(home).join(".swarm/host.toml"));
    }

    Err("provide host config path as an argument or via SWARM_HOST_CONFIG".into())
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
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
