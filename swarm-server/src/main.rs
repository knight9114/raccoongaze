use std::net::SocketAddr;
use std::path::PathBuf;

use tracing_subscriber::EnvFilter;

use swarm_core::config::defaults::bootstrap_admin_policy;
use swarm_server::state::AppState;
use swarm_server::tls::{ServerMtlsPaths, build_mtls_server_config};
use swarm_server::{serve_dev_with_shutdown, serve_tls_with_shutdown};
use swarm_store::{SqliteStore, StoreError, SwarmStore, open_sqlite_pool};

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8090";
const DEFAULT_DB_PATH: &str = "./swarm.db";
const DEFAULT_UPSTREAM_URL: &str = "http://127.0.0.1:8080/v1";
const DEFAULT_BROADCAST_CAPACITY: usize = 1024;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("swarm_server=info,tower_http=info")),
        )
        .init();

    let bind_addr: SocketAddr = std::env::var("SWARM_BIND_ADDR")
        .unwrap_or_else(|_| DEFAULT_BIND_ADDR.into())
        .parse()?;
    let db_path =
        PathBuf::from(std::env::var("SWARM_DB_PATH").unwrap_or_else(|_| DEFAULT_DB_PATH.into()));
    let default_upstream =
        std::env::var("SWARM_DEFAULT_UPSTREAM_URL").unwrap_or_else(|_| DEFAULT_UPSTREAM_URL.into());
    let broadcast_capacity: usize = std::env::var("SWARM_BROADCAST_CAPACITY")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_BROADCAST_CAPACITY);

    let mtls_paths = load_mtls_paths_from_env()?;

    let pool = open_sqlite_pool(&db_path).await?;
    let store = SqliteStore::new(pool);

    match store.latest_policy().await {
        Ok(policy) => {
            tracing::info!(
                policy_version = %policy.version,
                db = %db_path.display(),
                "loaded existing AdminPolicy"
            );
        }
        Err(StoreError::NotFound(_)) => {
            let seed = bootstrap_admin_policy(default_upstream);
            let (published, _) = store.publish_policy(seed, "system-bootstrap", Some(0)).await?;
            tracing::info!(
                policy_version = %published.version,
                db = %db_path.display(),
                "seeded initial AdminPolicy into empty database"
            );
        }
        Err(err) => return Err(err.into()),
    }

    let (state, shutdown_tx) = AppState::new(store, broadcast_capacity);

    let prune_store = state.store.clone();
    let mut prune_shutdown = state.shutdown.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(600));
        loop {
            tokio::select! {
                _ = prune_shutdown.changed() => break,
                _ = interval.tick() => {
                    match prune_store.prune_outbox(10_000).await {
                        Ok(n) if n > 0 => tracing::info!(deleted = n, "pruned old outbox_events"),
                        Ok(_) => {}
                        Err(err) => tracing::warn!(error = %err, "outbox prune failed"),
                    }
                }
            }
        }
    });

    if let Some(paths) = mtls_paths {
        let tls_cfg = build_mtls_server_config(&paths)?;
        serve_tls_with_shutdown(bind_addr, state, shutdown_tx, tls_cfg).await?;
    } else {
        let dev_user = std::env::var("SWARM_INSECURE_DEV_USER")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or(
                "mTLS is required (set SWARM_TLS_CERT/KEY/CLIENT_CA), or set \
             SWARM_INSECURE_DEV_USER=admin@localhost for local loopback testing",
            )?;
        serve_dev_with_shutdown(bind_addr, state, shutdown_tx, dev_user).await?;
    }
    Ok(())
}

fn load_mtls_paths_from_env() -> Result<Option<ServerMtlsPaths>, Box<dyn std::error::Error>> {
    let cert = std::env::var("SWARM_TLS_CERT")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let key = std::env::var("SWARM_TLS_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let ca = std::env::var("SWARM_TLS_CLIENT_CA")
        .ok()
        .filter(|s| !s.trim().is_empty());

    match (cert, key, ca) {
        (None, None, None) => Ok(None),
        (Some(cert_pem), Some(key_pem), Some(client_ca_pem)) => Ok(Some(ServerMtlsPaths {
            cert_pem: PathBuf::from(cert_pem),
            key_pem: PathBuf::from(key_pem),
            client_ca_pem: PathBuf::from(client_ca_pem),
        })),
        _ => Err(
            "partial TLS config: set all of SWARM_TLS_CERT, SWARM_TLS_KEY, and SWARM_TLS_CLIENT_CA"
                .into(),
        ),
    }
}
