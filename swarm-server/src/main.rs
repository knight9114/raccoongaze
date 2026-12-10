use std::net::SocketAddr;
use std::path::PathBuf;

use tracing_subscriber::EnvFilter;

use swarm_core::config::defaults::bootstrap_admin_policy;
use swarm_server::serve_with_shutdown;
use swarm_server::state::AppState;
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
    let db_path = PathBuf::from(
        std::env::var("SWARM_DB_PATH").unwrap_or_else(|_| DEFAULT_DB_PATH.into()),
    );
    let default_upstream = std::env::var("SWARM_DEFAULT_UPSTREAM_URL")
        .unwrap_or_else(|_| DEFAULT_UPSTREAM_URL.into());
    let broadcast_capacity: usize = std::env::var("SWARM_BROADCAST_CAPACITY")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_BROADCAST_CAPACITY);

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
            let (published, _) = store.publish_policy(seed, "system-bootstrap").await?;
            tracing::info!(
                policy_version = %published.version,
                db = %db_path.display(),
                "seeded initial AdminPolicy into empty database"
            );
        }
        Err(err) => return Err(err.into()),
    }

    let (state, shutdown_tx) = AppState::new(store, broadcast_capacity);
    serve_with_shutdown(bind_addr, state, shutdown_tx).await?;
    Ok(())
}
