//! The pill.link relay.
//!
//! A self-hosted Pill hub keeps one WebSocket open to the relay
//! (`/v1/hub/connect`), proving it holds its Ed25519 key. Devices open
//! WebSockets to `/v1/tunnel/{hub_id}`, and the relay joins each to the
//! hub as a stream on the hub's connection. Everything on a stream is
//! end-to-end encrypted between the device and the hub (`pill-link-crypto`);
//! the relay forwards it unread and keeps nothing on disk.
//!
//! ```no_run
//! # async fn demo() -> std::io::Result<()> {
//! let config = pill_link_server::Config::default();
//! let listener = tokio::net::TcpListener::bind(config.listen).await?;
//! pill_link_server::serve(listener, config, async {
//!     let _ = tokio::signal::ctrl_c().await;
//! })
//! .await
//! # }
//! ```

mod config;
mod http;
mod hub;
mod limit;
mod metrics;
mod relay;
mod tunnel;

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

pub use config::{Config, Rate};
pub use relay::Relay;

/// The relay's routes.
pub fn router(relay: Arc<Relay>) -> Router {
    Router::new()
        .route("/", get(http::root))
        .route("/healthz", get(http::healthz))
        .route("/metrics", get(http::metrics))
        .route("/pair/{hub_id}", get(http::pair))
        .route("/v1/hub/connect", get(hub::connect))
        .route("/v1/hub/{hub_id}/status", get(http::status))
        .route("/v1/tunnel/{hub_id}", get(tunnel::tunnel))
        .layer(axum::middleware::map_response(http::security_headers))
        .with_state(relay)
}

/// Serves the relay on `listener` until `shutdown` resolves, then closes
/// every connection (hubs are told `bye`, devices get close code 1001) and
/// waits up to the configured grace for them.
pub async fn serve(
    listener: TcpListener,
    config: Config,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    serve_relay(listener, Relay::new(config), shutdown).await
}

async fn serve_relay(
    listener: TcpListener,
    relay: Arc<Relay>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let grace = relay.config.shutdown_grace;
    let signal_relay = relay.clone();
    let signal = async move {
        shutdown.await;
        tracing::info!("shutting down");
        signal_relay.begin_shutdown();
    };
    let app = router(relay.clone()).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, app).with_graceful_shutdown(signal).await?;
    relay.drain(grace).await;
    Ok(())
}

/// A relay running in the background (for tests and embedding).
pub struct RunningRelay {
    addr: SocketAddr,
    relay: Arc<Relay>,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<std::io::Result<()>>,
}

impl RunningRelay {
    /// Binds `config.listen` and starts serving.
    pub async fn start(config: Config) -> std::io::Result<Self> {
        let listener = TcpListener::bind(config.listen).await?;
        Self::start_on(listener, config)
    }

    /// Starts serving on a listener already bound.
    pub fn start_on(listener: TcpListener, config: Config) -> std::io::Result<Self> {
        config.validate().map_err(std::io::Error::other)?;
        let addr = listener.local_addr()?;
        let relay = Relay::new(config);
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(serve_relay(listener, relay.clone(), async move {
            let _ = stopped.await;
        }));
        Ok(Self {
            addr,
            relay,
            stop: Some(stop),
            task,
        })
    }

    /// Where it listens.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Its `http://` base address.
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The relay's state.
    pub fn relay(&self) -> &Arc<Relay> {
        &self.relay
    }

    /// Shuts it down and waits for it to finish.
    pub async fn shutdown(mut self) -> std::io::Result<()> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        (&mut self.task).await.map_err(std::io::Error::other)?
    }
}

impl Drop for RunningRelay {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}
