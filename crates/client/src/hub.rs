//! A hub's end: one connection to the relay, carrying every stream devices
//! open to the hub.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use pill_link_crypto::{DEFAULT_MAX_MESSAGE, HubIdentity, respond};
use pill_link_protocol::auth::decode_challenge;
use pill_link_protocol::{Frame, HubId, HubMessage, Limits, PROTOCOL_VERSION, RelayMessage, close, unix_ms};
use rand_core::{OsRng, RngCore};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::stream::SecureStream;
use crate::transport::{FrameRx, FrameTx, HubStream, Incoming};
use crate::{ClientError, hub_connect_url, tls_init};

/// The largest WebSocket message a hub takes from the relay.
const MAX_WS_MESSAGE: usize = 1024 * 1024 + 64;

/// How a hub connects.
#[derive(Debug, Clone)]
pub struct HubOptions {
    /// How long connecting and proving the key may take.
    pub auth_timeout: Duration,
    /// How long a device has to send its hello once its stream opens.
    pub handshake_timeout: Duration,
    /// The largest message taken from a device.
    pub max_message: usize,
    /// Streams opened but not yet accepted; more are turned away.
    pub accept_backlog: usize,
}

impl Default for HubOptions {
    fn default() -> Self {
        Self {
            auth_timeout: Duration::from_secs(15),
            handshake_timeout: Duration::from_secs(15),
            max_message: DEFAULT_MAX_MESSAGE,
            accept_backlog: 128,
        }
    }
}

/// What the relay said when it let the hub in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Welcome {
    /// The id the relay routes the hub by.
    pub hub_id: HubId,
    /// Whether this connection replaced an older one of the same hub.
    pub replaced: bool,
    /// The relay's limits.
    pub limits: Limits,
}

/// Why a hub's connection ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disconnect {
    /// A close code (see `pill_link_protocol::close`); 1006 when the
    /// connection was just lost.
    pub code: u16,
    /// The reason given.
    pub reason: String,
}

struct Entry {
    tx: mpsc::UnboundedSender<Incoming>,
    credit: Arc<Semaphore>,
    pending: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
}

/// What the streams of one connection share.
pub(crate) struct Shared {
    out: mpsc::UnboundedSender<Frame>,
    streams: Mutex<HashMap<u32, Entry>>,
}

impl Shared {
    pub(crate) fn send(&self, frame: Frame) {
        let _ = self.out.send(frame);
    }

    pub(crate) fn forget(&self, id: u32) {
        self.streams.lock().expect("streams lock").remove(&id);
    }
}

/// A hub's connection to the relay.
pub struct HubConnection {
    welcome: Welcome,
    incoming: mpsc::Receiver<PendingStream>,
    ended: watch::Receiver<Option<Disconnect>>,
    stop: Option<oneshot::Sender<()>>,
}

impl HubConnection {
    /// Connects to `relay` (such as `https://pill.link`) as the hub with
    /// `identity`.
    pub async fn connect(relay: &str, identity: Arc<HubIdentity>) -> Result<Self, ClientError> {
        Self::connect_with(relay, identity, HubOptions::default()).await
    }

    /// [`connect`](Self::connect) with options.
    pub async fn connect_with(
        relay: &str,
        identity: Arc<HubIdentity>,
        options: HubOptions,
    ) -> Result<Self, ClientError> {
        tls_init();
        let url = hub_connect_url(relay)?;
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_WS_MESSAGE))
            .max_frame_size(Some(MAX_WS_MESSAGE));
        let timeout = options.auth_timeout;
        let (ws, _) = tokio::time::timeout(
            timeout,
            tokio_tungstenite::connect_async_with_config(url, Some(config), true),
        )
        .await
        .map_err(|_| ClientError::Timeout("connecting to the relay"))??;
        let (mut sink, mut source) = ws.split();

        let challenge = match tokio::time::timeout(timeout, next_text(&mut source)).await {
            Err(_) => return Err(ClientError::Timeout("waiting for the relay's challenge")),
            Ok(message) => message?,
        };
        let challenge = match challenge {
            RelayMessage::Challenge { v, challenge, .. } if v == PROTOCOL_VERSION => {
                decode_challenge(&challenge).map_err(|_| ClientError::Protocol("bad challenge".into()))?
            }
            RelayMessage::Challenge { v, .. } => {
                return Err(ClientError::Protocol(format!("relay speaks version {v}")));
            }
            RelayMessage::Bye { code, reason } => return Err(ClientError::Rejected { code, reason }),
            RelayMessage::Welcome { .. } => return Err(ClientError::Protocol("welcome before auth".into())),
        };
        let auth = HubMessage::Auth(identity.sign_auth(&challenge, unix_ms()));
        let auth = serde_json::to_string(&auth).map_err(|e| ClientError::Protocol(e.to_string()))?;
        sink.send(Message::Text(auth.into())).await?;

        let welcome = match tokio::time::timeout(timeout, next_text(&mut source)).await {
            Err(_) => return Err(ClientError::Timeout("waiting for the relay's welcome")),
            Ok(message) => message?,
        };
        let welcome = match welcome {
            RelayMessage::Welcome {
                hub_id,
                replaced,
                limits,
                ..
            } => {
                if hub_id != identity.hub_id() {
                    return Err(ClientError::Protocol("the relay welcomed another hub id".into()));
                }
                Welcome {
                    hub_id,
                    replaced,
                    limits,
                }
            }
            RelayMessage::Bye { code, reason } => return Err(ClientError::Rejected { code, reason }),
            RelayMessage::Challenge { .. } => return Err(ClientError::Protocol("a second challenge".into())),
        };
        tracing::debug!(
            hub = welcome.hub_id.short(),
            replaced = welcome.replaced,
            "connected to the relay"
        );

        let (out_tx, out_rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            out: out_tx,
            streams: Mutex::new(HashMap::new()),
        });
        let (incoming_tx, incoming) = mpsc::channel(options.accept_backlog.max(1));
        let (ended_tx, ended) = watch::channel(None);
        let ended_tx = Arc::new(ended_tx);
        let (stop, stop_rx) = oneshot::channel();
        let base = Instant::now();
        let last_seen = Arc::new(AtomicU64::new(0));
        let ping_every = Duration::from_millis(welcome.limits.ping_interval_ms.max(1000));

        tokio::spawn(write_loop(
            sink,
            out_rx,
            stop_rx,
            ended.clone(),
            ended_tx.clone(),
            base,
            last_seen.clone(),
            ping_every,
        ));
        let reader = Reader {
            shared,
            incoming: incoming_tx,
            identity,
            options,
            recv_window: u64::from(welcome.limits.window),
            ended: ended_tx,
            base,
            last_seen,
        };
        tokio::spawn(reader.run(source));

        Ok(Self {
            welcome,
            incoming,
            ended,
            stop: Some(stop),
        })
    }

    /// What the relay said when it let the hub in.
    pub fn welcome(&self) -> &Welcome {
        &self.welcome
    }

    /// The next stream a device opened, or `None` once the connection
    /// ended ([`disconnect`](Self::disconnect) says why).
    pub async fn accept(&mut self) -> Option<PendingStream> {
        self.incoming.recv().await
    }

    /// Why the connection ended, once it has.
    pub fn disconnect(&self) -> Option<Disconnect> {
        self.ended.borrow().clone()
    }

    /// Closes the connection and every stream on it.
    pub async fn close(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), self.ended.wait_for(Option::is_some)).await;
    }
}

fn end(ended: &watch::Sender<Option<Disconnect>>, code: u16, reason: impl Into<String>) {
    let reason = reason.into();
    ended.send_if_modified(|slot| {
        if slot.is_none() {
            *slot = Some(Disconnect { code, reason });
            true
        } else {
            false
        }
    });
}

async fn next_text<S>(source: &mut S) -> Result<RelayMessage, ClientError>
where
    S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    loop {
        match source.next().await {
            Some(Ok(Message::Text(text))) => {
                return serde_json::from_str(text.as_str()).map_err(|e| ClientError::Protocol(e.to_string()));
            }
            Some(Ok(Message::Close(frame))) => {
                let (code, reason) =
                    frame.map_or((1005, String::new()), |f| (f.code.into(), f.reason.as_str().to_owned()));
                return Err(ClientError::Rejected { code, reason });
            }
            Some(Ok(Message::Binary(_))) => return Err(ClientError::Protocol("binary frame before welcome".into())),
            Some(Ok(_)) => continue,
            Some(Err(err)) => return Err(err.into()),
            None => {
                return Err(ClientError::Closed {
                    code: 1006,
                    reason: "connection lost".into(),
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn write_loop<S>(
    mut sink: S,
    mut out: mpsc::UnboundedReceiver<Frame>,
    mut stop: oneshot::Receiver<()>,
    mut ended: watch::Receiver<Option<Disconnect>>,
    ended_tx: Arc<watch::Sender<Option<Disconnect>>>,
    base: Instant,
    last_seen: Arc<AtomicU64>,
    ping_every: Duration,
) where
    S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    let mut tick = tokio::time::interval(ping_every);
    tick.tick().await;
    loop {
        tokio::select! {
            frame = out.recv() => {
                let Some(frame) = frame else { break };
                if let Err(err) = sink.send(Message::Binary(frame.encode())).await {
                    end(&ended_tx, 1006, err.to_string());
                    break;
                }
            }
            _ = &mut stop => {
                // Send what the streams already queued (their last data and
                // end-to-end closes) before closing.
                while let Ok(frame) = out.try_recv() {
                    if sink.send(Message::Binary(frame.encode())).await.is_err() {
                        break;
                    }
                }
                end(&ended_tx, close::NORMAL, "closed by the hub");
                let _ = sink.send(Message::Close(None)).await;
                break;
            }
            _ = ended.changed() => {
                let _ = sink.send(Message::Close(None)).await;
                break;
            }
            _ = tick.tick() => {
                let silent = base.elapsed().saturating_sub(Duration::from_millis(last_seen.load(Ordering::SeqCst)));
                if silent > ping_every * 3 {
                    end(&ended_tx, close::HEARTBEAT_TIMEOUT, "the relay stopped answering");
                    break;
                }
                let frame = Frame::Ping { nonce: OsRng.next_u64() };
                if sink.send(Message::Binary(frame.encode())).await.is_err() {
                    end(&ended_tx, 1006, "connection lost");
                    break;
                }
            }
        }
    }
    let _ = sink.close().await;
}

struct Reader {
    shared: Arc<Shared>,
    incoming: mpsc::Sender<PendingStream>,
    identity: Arc<HubIdentity>,
    options: HubOptions,
    recv_window: u64,
    ended: Arc<watch::Sender<Option<Disconnect>>>,
    base: Instant,
    last_seen: Arc<AtomicU64>,
}

impl Reader {
    async fn run<S>(self, mut source: S)
    where
        S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
    {
        let mut ended = self.ended.subscribe();
        loop {
            let message = tokio::select! {
                message = source.next() => message,
                _ = ended.changed() => break,
            };
            let seen = u64::try_from(self.base.elapsed().as_millis()).unwrap_or(u64::MAX);
            self.last_seen.store(seen, Ordering::SeqCst);
            match message {
                Some(Ok(Message::Binary(bytes))) => match Frame::decode(&bytes) {
                    Ok(frame) => {
                        if let Err(why) = self.frame(frame) {
                            end(&self.ended, close::PROTOCOL, why);
                            break;
                        }
                    }
                    Err(err) => {
                        end(&self.ended, close::PROTOCOL, err.to_string());
                        break;
                    }
                },
                Some(Ok(Message::Text(text))) => {
                    match serde_json::from_str::<RelayMessage>(text.as_str()) {
                        Ok(RelayMessage::Bye { code, reason }) => end(&self.ended, code, reason),
                        _ => end(&self.ended, close::PROTOCOL, "unexpected text from the relay"),
                    }
                    break;
                }
                Some(Ok(Message::Close(frame))) => {
                    let (code, reason) =
                        frame.map_or((1005, String::new()), |f| (f.code.into(), f.reason.as_str().to_owned()));
                    end(&self.ended, code, reason);
                    break;
                }
                Some(Ok(_)) => continue,
                Some(Err(err)) => {
                    end(&self.ended, 1006, err.to_string());
                    break;
                }
                None => {
                    end(&self.ended, 1006, "connection lost");
                    break;
                }
            }
        }
        let streams: Vec<Entry> = self
            .shared
            .streams
            .lock()
            .expect("streams lock")
            .drain()
            .map(|(_, e)| e)
            .collect();
        for entry in streams {
            entry.closed.store(true, Ordering::SeqCst);
            let _ = entry.tx.send(Incoming::Closed {
                code: 1006,
                reason: "the hub's relay connection ended".into(),
            });
            entry.credit.close();
        }
    }

    fn frame(&self, frame: Frame) -> Result<(), &'static str> {
        match frame {
            Frame::Open { stream, window } => self.open(stream, window),
            Frame::Data { stream, payload } => {
                self.data(stream, payload);
                Ok(())
            }
            Frame::Close { stream, code, reason } => {
                let entry = self.shared.streams.lock().expect("streams lock").remove(&stream);
                if let Some(entry) = entry {
                    entry.closed.store(true, Ordering::SeqCst);
                    let _ = entry.tx.send(Incoming::Closed { code, reason });
                    entry.credit.close();
                }
                Ok(())
            }
            Frame::Window { stream, credit } => {
                let streams = self.shared.streams.lock().expect("streams lock");
                if let Some(entry) = streams.get(&stream) {
                    let room = Semaphore::MAX_PERMITS - entry.credit.available_permits();
                    entry.credit.add_permits((credit as usize).min(room));
                }
                Ok(())
            }
            Frame::Ping { nonce } => {
                self.shared.send(Frame::Pong { nonce });
                Ok(())
            }
            Frame::Pong { .. } => Ok(()),
        }
    }

    fn open(&self, stream: u32, window: u32) -> Result<(), &'static str> {
        let (tx, rx) = mpsc::unbounded_channel();
        let credit = Arc::new(Semaphore::new(window as usize));
        let pending = Arc::new(AtomicU64::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        {
            let mut streams = self.shared.streams.lock().expect("streams lock");
            if streams.contains_key(&stream) {
                return Err("the relay opened a stream twice");
            }
            streams.insert(
                stream,
                Entry {
                    tx,
                    credit: credit.clone(),
                    pending: pending.clone(),
                    closed: closed.clone(),
                },
            );
        }
        let handle = Arc::new(HubStream {
            id: stream,
            credit,
            pending,
            shared: self.shared.clone(),
            closed,
        });
        let pending = PendingStream {
            id: stream,
            tx: FrameTx::Hub(handle.clone()),
            rx: FrameRx::Hub { rx, stream: handle },
            identity: self.identity.clone(),
            options: self.options.clone(),
        };
        match self.incoming.try_send(pending) {
            Ok(()) => {}
            Err(TrySendError::Full(pending)) => pending.turn_away(close::LIMIT, "the hub is busy"),
            Err(TrySendError::Closed(pending)) => pending.turn_away(close::HUB_GONE, "the hub is not accepting"),
        }
        Ok(())
    }

    fn data(&self, stream: u32, payload: Bytes) {
        let mut streams = self.shared.streams.lock().expect("streams lock");
        let Some(entry) = streams.get(&stream) else { return };
        let len = payload.len() as u64;
        let pending = entry.pending.fetch_add(len, Ordering::SeqCst) + len;
        if pending > self.recv_window {
            // The relay sent more than it was granted.
            let entry = streams.remove(&stream).expect("present");
            drop(streams);
            entry.closed.store(true, Ordering::SeqCst);
            let _ = entry.tx.send(Incoming::Closed {
                code: close::PROTOCOL,
                reason: "window exceeded".into(),
            });
            entry.credit.close();
            self.shared.send(Frame::Close {
                stream,
                code: close::PROTOCOL,
                reason: "window exceeded".into(),
            });
            return;
        }
        let _ = entry.tx.send(Incoming::Frame(payload));
    }
}

/// A stream a device opened, before the end-to-end handshake.
pub struct PendingStream {
    id: u32,
    tx: FrameTx,
    rx: FrameRx,
    identity: Arc<HubIdentity>,
    options: HubOptions,
}

impl PendingStream {
    /// The stream's id on the hub's connection.
    pub fn stream_id(&self) -> u32 {
        self.id
    }

    /// Waits for the device's hello and answers it, proving the hub's key.
    pub async fn handshake(mut self) -> Result<SecureStream, ClientError> {
        let hello = tokio::time::timeout(self.options.handshake_timeout, self.rx.recv())
            .await
            .map_err(|_| ClientError::Timeout("waiting for the device's hello"))?;
        let hello = match hello {
            Some(Incoming::Frame(hello)) => hello,
            Some(Incoming::Closed { code, reason }) => return Err(ClientError::Closed { code, reason }),
            None => {
                return Err(ClientError::Closed {
                    code: 1006,
                    reason: "connection lost".into(),
                });
            }
        };
        let (session, reply) = match respond(&self.identity, &hello) {
            Ok(done) => done,
            Err(err) => {
                self.tx.close(close::PROTOCOL, "handshake failed").await;
                return Err(err.into());
            }
        };
        self.tx.send(reply).await?;
        Ok(SecureStream::new(session, self.tx, self.rx, self.options.max_message))
    }

    /// Turns the stream away without answering.
    pub async fn reject(self, code: u16, reason: &str) {
        self.tx.close(code, reason).await;
    }

    fn turn_away(self, code: u16, reason: &str) {
        if let FrameTx::Hub(stream) = &self.tx {
            stream.close_now(code, reason);
        }
    }
}

/// Why [`serve`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeEnd {
    /// The shutdown signal fired.
    Shutdown,
    /// Another connection with the same key took over at the relay. Two
    /// processes with one key would otherwise take turns forever.
    Replaced,
}

/// Keeps the hub connected to `relay`, reconnecting with backoff, and runs
/// `handler` on every stream that finishes its handshake. Returns when
/// `shutdown` turns true (or its sender is dropped), or when another
/// connection of the same hub takes over.
pub async fn serve<F, Fut>(
    relay: &str,
    identity: Arc<HubIdentity>,
    options: HubOptions,
    mut shutdown: watch::Receiver<bool>,
    handler: F,
) -> ServeEnd
where
    F: Fn(SecureStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    const MIN: Duration = Duration::from_millis(250);
    const MAX: Duration = Duration::from_secs(30);
    let handler = Arc::new(handler);
    let mut backoff = MIN;
    loop {
        if *shutdown.borrow() {
            return ServeEnd::Shutdown;
        }
        let attempt = tokio::select! {
            attempt = HubConnection::connect_with(relay, identity.clone(), options.clone()) => attempt,
            _ = shutdown.changed() => return ServeEnd::Shutdown,
        };
        match attempt {
            Ok(mut connection) => {
                let since = Instant::now();
                tracing::info!(hub = connection.welcome().hub_id.short(), "hub connected to the relay");
                loop {
                    tokio::select! {
                        pending = connection.accept() => match pending {
                            Some(pending) => {
                                let handler = handler.clone();
                                tokio::spawn(async move {
                                    match pending.handshake().await {
                                        Ok(stream) => handler(stream).await,
                                        Err(err) => tracing::debug!(error = %err, "stream handshake failed"),
                                    }
                                });
                            }
                            None => break,
                        },
                        _ = shutdown.changed() => {
                            connection.close().await;
                            return ServeEnd::Shutdown;
                        }
                    }
                }
                let why = connection.disconnect();
                tracing::info!(code = why.as_ref().map(|d| d.code), "hub's relay connection ended");
                if why.is_some_and(|d| d.code == close::REPLACED) {
                    return ServeEnd::Replaced;
                }
                if since.elapsed() > Duration::from_secs(60) {
                    backoff = MIN;
                }
            }
            Err(err) => tracing::warn!(error = %err, "could not connect to the relay"),
        }
        // Full jitter: somewhere between half the backoff and all of it.
        let half = backoff / 2;
        let jitter = Duration::from_millis(OsRng.next_u64() % (u64::try_from(half.as_millis()).unwrap_or(1).max(1)));
        tokio::select! {
            _ = tokio::time::sleep(half + jitter) => {}
            _ = shutdown.changed() => return ServeEnd::Shutdown,
        }
        backoff = (backoff * 2).min(MAX);
    }
}
