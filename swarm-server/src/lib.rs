pub mod api;
pub mod errors;
pub mod sse;
pub mod state;
#[cfg(feature = "topcoat-ui")]
pub mod ui;

use std::net::SocketAddr;
use axum::Router;
use tokio::net::TcpListener;
use tower_http::trace::TraceLayer;

use swarm_store::SwarmStore;
use crate::state::AppState;

pub fn build_api_app<S: SwarmStore + Clone + 'static>(state: AppState<S>) -> Router {
    Router::new()
        .nest("/api/v1", api::api_router::<S>())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

pub async fn serve_with_shutdown<S: SwarmStore + Clone + 'static>(
    addr: SocketAddr,
    state: AppState<S>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
) -> std::io::Result<()> {
    let app = build_api_app(state);
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, "swarm-server listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            // Close all open SSE streams before Axum drains connections.
            let _ = shutdown_tx.send(true);
        })
        .await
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
