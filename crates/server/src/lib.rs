//! The pill.link relay.
//!
//! A self-hosted Pill hub keeps one WebSocket open to the relay
//! (`/v1/hub/connect/{hub_id}`, or the legacy `/v1/hub/connect`), proving
//! it holds its Ed25519 key. Devices open
//! WebSockets to `/v1/tunnel/{hub_id}`, and the relay joins each to the
//! hub as a stream on the hub's connection. Everything on a stream is
//! end-to-end encrypted between the device and the hub (`pill-link-crypto`);
//! the relay forwards it unread and keeps nothing on disk.
//!
//! A hub that dials with `?cards=1` also answers cards: plain HTTP
//! requests for `/c/{hub_id}/{token}`, which the relay passes to it over
//! its connection (not end-to-end encrypted: cards are public links), with
//! brute-force protection on card passwords (`docs/protocol.md`, "Cards").
//! A hub that dials with `?downloads=1` answers one-shot file downloads,
//! `/d/{hub_id}/{token}[/{filename}]`, on the downloads origin when one is
//! set, else the relay's own: streamed over the same card streams, always
//! as attachments nothing can run (`docs/protocol.md`, "Downloads").
//! A hub that dials with `?mcp=1` answers agents at its MCP server,
//! `/mcp/{hub_id}` with its OAuth and discovery routes, the same way
//! (`docs/protocol.md`, "MCP"). `/agent/SKILL.md` and
//! `/agent/pill-agent.mjs` are the skill for agents that dial a tunnel
//! instead.
//!
//! Hubs also post signed pushes to `POST /v1/push/send`; the relay checks
//! them and hands the opaque envelope to a [`PushDispatcher`] (APNs, FCM),
//! keeping nothing (`docs/push-protocol.md`).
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

mod agent_skill;
mod card;
mod config;
mod download;
mod http;
mod hub;
mod limit;
mod mcp;
mod metrics;
pub mod push;
mod relay;
mod tunnel;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::extract::ConnectInfo;
use axum::http::Request;
use axum::routing::{any, get, post};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::task::JoinHandle;
use tower::ServiceExt;

pub use config::{Config, Rate};
pub use push::{DiscardPushes, NotConfigured, PushDelivery, PushDispatcher, PushOutcome};
pub use relay::Relay;

/// The relay's routes.
pub fn router(relay: Arc<Relay>) -> Router {
    Router::new()
        .route("/", get(http::root))
        .route("/healthz", get(http::healthz))
        .route("/metrics", get(http::metrics))
        .route("/pair/{hub_id}", get(http::pair))
        .route("/secret/{hub_id}", get(http::secret))
        .route("/v1/hub/connect", get(hub::connect))
        .route("/v1/hub/connect/{hub_id}", get(hub::connect_as))
        .route("/v1/hub/{hub_id}/status", get(http::status))
        .route("/v1/tunnel/{hub_id}", get(tunnel::tunnel))
        .route(pill_link_protocol::push::PUSH_PATH, post(push::send))
        .route("/c/{*card}", any(card::card))
        // Downloads: on the downloads origin when one is set (the relay's own
        // host then answers a 307 there, or a 404), else the relay's own.
        .route("/d", any(download::download))
        .route("/d/", any(download::download))
        .route("/d/{*download}", any(download::download))
        .route("/mcp", any(mcp::mcp))
        .route("/mcp/", any(mcp::mcp))
        .route("/mcp/{*rest}", any(mcp::mcp))
        .route("/.well-known/oauth-authorization-server/", any(mcp::mcp))
        .route("/.well-known/oauth-authorization-server/{*rest}", any(mcp::mcp))
        .route("/.well-known/oauth-protected-resource/", any(mcp::mcp))
        .route("/.well-known/oauth-protected-resource/{*rest}", any(mcp::mcp))
        .route("/agent/SKILL.md", get(agent_skill::skill))
        .route("/agent/pill-agent.mjs", get(agent_skill::client))
        .layer(axum::middleware::from_fn_with_state(
            relay.clone(),
            card::user_content_hosts_only,
        ))
        .layer(axum::middleware::from_fn_with_state(
            relay.clone(),
            http::security_headers,
        ))
        .with_state(relay)
}

/// Serves the relay on `listener` until `shutdown` resolves, then closes
/// every connection (hubs are told `bye`, devices get close code 1001) and
/// waits up to the configured grace for them.
pub async fn serve(
    listener: TcpListener,
    config: Config,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    config.validate().map_err(io::Error::other)?;
    let bound = listener.local_addr()?;
    serve_relay(listener, Relay::bound(config, bound), shutdown).await
}

/// A TCP connection that holds one of the relay's connection permits (and
/// its peer address's, when counted) for as long as it is open, including
/// after a WebSocket upgrade.
struct Counted {
    stream: TcpStream,
    _permit: OwnedSemaphorePermit,
    _per_ip: Option<limit::ConcurrencyGuard>,
}

impl AsyncRead for Counted {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Counted {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

/// Resolves once shutdown has begun.
async fn stopped(signal: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = signal.wait_for(|s| *s).await;
}

/// Accepts connections until shutdown. Each one holds a permit of
/// `max_connections` (the relay stops accepting at the cap), and must send
/// a request's headers within `header_read_timeout`, so slow or idle
/// sockets cannot pile up.
async fn serve_relay(
    listener: TcpListener,
    relay: Arc<Relay>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let grace = relay.config.shutdown_grace;
    let signal_relay = relay.clone();
    tokio::spawn(async move {
        shutdown.await;
        tracing::info!("shutting down");
        signal_relay.begin_shutdown();
    });
    let app = router(relay.clone());
    let permits = Arc::new(Semaphore::new(relay.config.max_connections));
    let mut stopping = relay.shutdown_signal();
    loop {
        let permit = tokio::select! {
            permit = permits.clone().acquire_owned() => permit.expect("never closed"),
            _ = stopped(&mut stopping) => break,
        };
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(err) => {
                    // Out of descriptors and the like: wait a moment rather
                    // than spin.
                    tracing::warn!(error = %err, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            _ = stopped(&mut stopping) => break,
        };
        // Per peer address, before reading a byte: one address cannot hold
        // every connection slot with sockets that never send a request. Not
        // behind a proxy, where every peer is the proxy (the tunnel and hub
        // caps, which read the proxy's header, apply there).
        let per_ip = if relay.config.client_ip_header.is_none() && relay.config.max_connections_per_ip > 0 {
            match relay.connections_per_ip.acquire(peer.ip()) {
                Some(guard) => Some(guard),
                None => {
                    metrics::Metrics::inc(&relay.metrics.connections_refused_total);
                    drop(stream);
                    continue;
                }
            }
        } else {
            None
        };
        let _ = stream.set_nodelay(true);
        let io = TokioIo::new(Counted {
            stream,
            _permit: permit,
            _per_ip: per_ip,
        });
        let app = app.clone();
        let header_timeout = relay.config.header_read_timeout;
        let mut stop = relay.shutdown_signal();
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
                request.extensions_mut().insert(ConnectInfo(peer));
                app.clone().oneshot(request)
            });
            let mut builder = hyper::server::conn::http1::Builder::new();
            // A request's headers are small: cap what one connection may
            // buffer before it is upgraded or answered.
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(header_timeout)
                .max_buf_size(16 * 1024);
            let connection = builder.serve_connection(io, service).with_upgrades();
            tokio::pin!(connection);
            tokio::select! {
                _ = connection.as_mut() => return,
                _ = stopped(&mut stop) => {}
            }
            connection.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(grace, connection).await;
        });
    }
    drop(listener);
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
        let relay = Relay::bound(config, addr);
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
