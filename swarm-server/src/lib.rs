pub mod api;
pub mod errors;
pub mod sse;
pub mod state;
pub mod tls;
pub mod ui;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request};
use axum::middleware::{self, Next};
use axum::response::Redirect;
use axum::routing::get;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower_http::trace::TraceLayer;
use tower_service::Service;

use swarm_store::SwarmStore;

use crate::state::AppState;
use crate::tls::{AuthenticatedClient, extract_client_email};

/// Upper bound on JSON request payloads (accommodates large worker outputs & audit traces).
const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;

pub fn build_app<S: SwarmStore + Clone + 'static>(state: AppState<S>) -> Router {
    Router::new()
        .route("/", get(|| async { Redirect::temporary("/ui") }))
        .nest("/api/v1", api::api_router::<S>(state.clone()))
        .nest("/ui", ui::ui_router::<S>())
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

pub fn build_api_app<S: SwarmStore + Clone + 'static>(state: AppState<S>) -> Router {
    Router::new()
        .nest("/api/v1", api::api_router::<S>(state.clone()))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

pub async fn serve_with_shutdown<S: SwarmStore + Clone + 'static>(
    addr: SocketAddr,
    state: AppState<S>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
) -> std::io::Result<()> {
    let app = build_app(state);
    let listener = TcpListener::bind(addr).await?;
    let bound_addr = listener.local_addr()?;
    tracing::info!(addr = %bound_addr, tls = false, "swarm-server listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            tracing::info!("shutdown signal received; closing SSE streams");
            let _ = shutdown_tx.send(true);
        })
        .await
}

pub async fn serve_tls_with_shutdown<S: SwarmStore + Clone + 'static>(
    addr: SocketAddr,
    state: AppState<S>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    tls_config: Arc<rustls::ServerConfig>,
) -> std::io::Result<()> {
    let mut shutdown_rx = state.shutdown.clone();
    let app = build_app(state);
    let tls_acceptor = TlsAcceptor::from(tls_config);
    let listener = TcpListener::bind(addr).await?;
    let bound_addr = listener.local_addr()?;
    tracing::info!(addr = %bound_addr, tls = true, mtls = true, "swarm-server listening");

    tokio::spawn(async move {
        shutdown_signal().await;
        tracing::info!("shutdown signal received; closing mTLS connections and SSE streams");
        let _ = shutdown_tx.send(true);
    });

    loop {
        let (tcp, peer) = tokio::select! {
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow_and_update() {
                    break;
                }
                continue;
            }
            accept_res = listener.accept() => match accept_res {
                Ok(pair) => pair,
                Err(err) => {
                    tracing::warn!(error = %err, "TCP accept error");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };

        let tls_acceptor = tls_acceptor.clone();
        let tower_service = app.clone();
        let mut conn_shutdown = shutdown_rx.clone();

        tokio::spawn(async move {
            if *conn_shutdown.borrow_and_update() {
                return;
            }

            let tls_stream =
                match tokio::time::timeout(Duration::from_secs(10), tls_acceptor.accept(tcp)).await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(err)) => {
                        tracing::warn!(%peer, error = %err, "mTLS handshake rejected");
                        return;
                    }
                    Err(_) => {
                        tracing::warn!(%peer, "mTLS handshake timed out");
                        return;
                    }
                };

            let peer_certs = tls_stream.get_ref().1.peer_certificates().unwrap_or(&[]);
            let client_identity = match extract_client_email(peer_certs) {
                Ok(email) => AuthenticatedClient { email },
                Err(err) => {
                    tracing::warn!(%peer, error = %err, "client certificate identity extraction failed");
                    return;
                }
            };

            let io = TokioIo::new(tls_stream);
            let client_id = client_identity.clone();
            let hyper_service = hyper::service::service_fn(move |mut req: Request<Incoming>| {
                req.extensions_mut().insert(client_id.clone());
                tower_service.clone().call(req)
            });

            let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            let conn = builder.serve_connection_with_upgrades(io, hyper_service);
            tokio::pin!(conn);

            tokio::select! {
                res = conn.as_mut() => {
                    if let Err(err) = res {
                        tracing::debug!(%peer, error = %err, "mTLS connection ended");
                    }
                }
                _ = conn_shutdown.changed() => {
                    conn.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(Duration::from_secs(5), conn).await;
                }
            }
        });
    }

    Ok(())
}

pub async fn serve_dev_with_shutdown<S: SwarmStore + Clone + 'static>(
    addr: SocketAddr,
    state: AppState<S>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    dev_user_email: String,
) -> std::io::Result<()> {
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing to run without mTLS on non-loopback address {addr}"),
        ));
    }

    tracing::warn!(
        addr = %addr,
        dev_user = %dev_user_email,
        "RUNNING WITHOUT mTLS (single-user local dev mode)"
    );

    let dev_client = AuthenticatedClient {
        email: dev_user_email,
    };
    let app = build_app(state).layer(middleware::from_fn(
        move |mut req: Request, next: Next| {
            let dev_client = dev_client.clone();
            async move {
                req.extensions_mut().insert(dev_client);
                next.run(req).await
            }
        },
    ));

    let listener = TcpListener::bind(addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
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
