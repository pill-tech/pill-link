//! A hub's end: one connection to the relay, carrying every stream devices
//! open to the hub.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use pill_link_crypto::{
    DEFAULT_MAX_MESSAGE, EarlyKeys, HubIdentity, MAX_FRAGMENT_V2, MAX_SEALED, MIN_FRAGMENT, respond_early,
    respond_limited, sealed_len,
};
use pill_link_protocol::auth::decode_challenge;
use pill_link_protocol::card::{CARDS_QUERY, CardRequestHead};
use pill_link_protocol::download::DOWNLOADS_QUERY;
use pill_link_protocol::frame::data_cost;
use pill_link_protocol::mcp::{MCP_QUERY, mcp_opening};
use pill_link_protocol::{
    Frame, HubId, HubMessage, Limits, PROTOCOL_VERSION, RelayMessage, WelcomeExtras, close, unix_ms,
};
use rand_core::{OsRng, RngCore};
use socket2::{SockRef, TcpKeepalive};
use tokio::net::TcpStream;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::{Error as WsError, UrlError};
use tokio_tungstenite::tungstenite::handshake::client::Request;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::http::header::USER_AGENT;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use crate::card::{CardReply, CardRequest};
use crate::outbound::{Out, Scheduler, is_bulk};
use crate::stream::SecureStream;
use crate::transport::{FrameRx, FrameTx, HubStream, Incoming};
use crate::url::relay_origin;
use crate::{ClientError, hub_connect_url, tls_init};

/// The largest WebSocket message a hub takes from the relay.
const MAX_WS_MESSAGE: usize = 1024 * 1024 + 64;
/// Data frames queued for the relay at once; senders wait beyond this. The
/// only slots bulk data ([`is_bulk`]) may take.
const DATA_SLOTS: usize = 256;
/// More, for smaller data frames (handshakes among them) and card heads
/// alone, so downloads that take every slot above never keep these from the
/// queue. With these taken too, by small frames that wait behind their own
/// stream's bulk data, others still get a slot above as one frees.
const INTERACTIVE_SLOTS: usize = 64;
/// The most frames, and the most bytes, written to the relay's connection
/// before it is flushed. A larger frame goes alone.
const BATCH_FRAMES: usize = 32;
const BATCH_BYTES: usize = 256 * 1024;
/// What the WebSocket gathers before it writes on its own: a whole batch and
/// its WebSocket headers, so the batch's flush is its one write.
const WRITE_BUFFER: usize = BATCH_BYTES + 4096;
/// The most streams a hub keeps room for, whatever the relay announces.
const MAX_STREAMS: usize = 65_536;
/// MCP request bodies past what a `CardOpen` holds that a hub puts together
/// at once (up to 4 MiB each), whatever the relay sends: twice what a relay
/// keeps to ([`pill_link_protocol::mcp::MAX_MCP_UPLOADS`]), which counts one
/// as over a moment before its last frames arrive here.
const MAX_UPLOADS: usize = 2 * pill_link_protocol::mcp::MAX_MCP_UPLOADS;
/// The bytes of such bodies a hub holds at once, from their first frame until
/// the hub takes the request off its queue: a hub slow to take them turns more
/// away rather than hold every place in its queue at 4 MiB each.
const MAX_UPLOAD_BYTES: usize = 32 * 1024 * 1024;
/// How long such a body may carry nothing before the hub gives it up.
const UPLOAD_IDLE: Duration = Duration::from_secs(60);
/// How long a hub's connection may be quiet before the system probes the
/// relay's end of it (TCP keepalive), and how long it waits between probes.
/// It keeps a NAT's entry for a quiet connection alive, and finds one that
/// was dropped while quiet. It does not find a dead link sooner while data
/// is unacknowledged (Linux sends no probes then), the heartbeat's own ping
/// included: the heartbeat ends such a connection, once the relay has been
/// silent for three pings (60 s at the usual 20 s apart).
const KEEPALIVE_IDLE: Duration = Duration::from_secs(20);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
/// How much the system may hold that it has not sent yet. Beyond this,
/// frames wait here, where an urgent one can still pass them.
#[cfg(any(target_os = "android", target_os = "linux"))]
const UNSENT_MAX: u32 = 128 * 1024;
/// The largest per-stream window a hub accepts from a relay.
const MAX_WINDOW: u32 = 16 * 1024 * 1024;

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
    /// How long one write to the relay may take before the connection is
    /// given up as stalled.
    pub write_timeout: Duration,
    /// How long a stream's send waits for the relay to grant room before
    /// the stream is closed (4008).
    pub credit_timeout: Duration,
    /// [`serve`] returns [`ServeEnd::Replaced`] once this many connections
    /// in a row were taken over by another connection with the same key
    /// (1: at the first). Below that it waits
    /// [`replaced_backoff`](Self::replaced_backoff) and connects again, so
    /// a rolling upgrade where the old process briefly reconnects does not
    /// take the new one down for good. Two processes sharing a key still
    /// settle: each takeover counts against the one taken over. A
    /// connection that stayed up for
    /// [`replaced_reset_after`](Self::replaced_reset_after) before being
    /// taken over starts the count again, so takeovers months apart never
    /// add up.
    pub stop_after_replaced: u32,
    /// How long a connection must stay up for a takeover that ends it to
    /// count as the first in a row.
    pub replaced_reset_after: Duration,
    /// How long [`serve`] waits after being taken over before trying again.
    pub replaced_backoff: Duration,
    /// The `User-Agent` the hub connects to the relay with, such as
    /// `pill-hub/0.4.2` (trimmed; `None`, empty or not a valid header value:
    /// none is sent). A relay with metrics on reads only the release channel
    /// off it (`stable` or `redpill`), and counts nothing for Pill's own
    /// dev, CI and sandbox hubs.
    pub user_agent: Option<String>,
    /// Whether the hub takes card requests (`/c/{hub_id}/{token}`): it
    /// dials with `?cards=1`, and must answer each one
    /// ([`HubConnection::accept_card`], or [`serve_with_cards`]). Off by
    /// default.
    pub cards: bool,
    /// Whether the hub takes download requests
    /// (`/d/{hub_id}/{token}[/{filename}]`), apart from cards: it dials with
    /// `?downloads=1`. Downloads arrive on the same queue as cards
    /// ([`HubConnection::accept_card`], [`serve_with_cards`]), told apart by
    /// [`CardRequestHead::is_download`] and
    /// [`CardRequestHead::download_filename`]. Off by default.
    pub downloads: bool,
    /// Whether the hub takes requests for its MCP server
    /// (`/mcp/{hub_id}` and its OAuth and discovery routes), apart from
    /// cards and downloads: it dials with `?mcp=1`. They arrive on the same
    /// queue ([`HubConnection::accept_card`], [`serve_with_cards`]), told
    /// apart by [`CardRequestHead::is_mcp`], each with its whole body (up to
    /// 4 MiB) and the caller's own `authorization`, which the hub must
    /// check: the relay never does. Off by default.
    pub mcp: bool,
    /// Card (download, MCP) requests passed on but not yet accepted; more
    /// are turned away.
    pub card_backlog: usize,
    /// Reads what a device says in its hello, before the hub has answered
    /// ([`SecureStream::take_early`]), each hello once. One set of keys for the
    /// hub's key, made as the process starts and shared by every connection
    /// that takes early data. The hub hands [`EarlyKeys::current`] to a device
    /// on a stream of its own, for its next one, and calls
    /// [`EarlyKeys::turn`] every so often. `None` (the default): devices are
    /// told to say it again once the handshake is done.
    pub early: Option<Arc<EarlyKeys>>,
}

impl Default for HubOptions {
    fn default() -> Self {
        Self {
            auth_timeout: Duration::from_secs(15),
            handshake_timeout: Duration::from_secs(15),
            max_message: DEFAULT_MAX_MESSAGE,
            accept_backlog: 128,
            write_timeout: Duration::from_secs(30),
            credit_timeout: Duration::from_secs(300),
            stop_after_replaced: 3,
            replaced_reset_after: Duration::from_secs(300),
            replaced_backoff: Duration::from_secs(15),
            user_agent: None,
            cards: false,
            downloads: false,
            mcp: false,
            card_backlog: 64,
            early: None,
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
    /// Where the relay keeps this hub's connection, in the relay's own words
    /// (such as `weur`). `None` from a relay that does not say.
    pub region: Option<String>,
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

/// Credit a stream owes the relay, sent as one `Window` however many frames
/// it covers, once it comes to `at` ([`grant_at`]). At most one is queued per
/// stream.
#[derive(Default)]
pub(crate) struct Grant {
    owed: AtomicU64,
    queued: AtomicBool,
    /// How much is owed before a `Window` is queued: 0 (any credit) by default.
    at: u64,
}

/// What a stream owes the relay before it says so, for a relay that holds
/// `window` of credit a stream and sends frames of at most `max_frame`: a
/// quarter of the window, and never so much that what is left could not
/// carry the largest frame. Whenever the relay has too little credit for its
/// next frame, the hub holds (unread, or read and owed) more than
/// `window - data_cost(max_frame)`, so once it has read them it owes at
/// least this much and grants: coalescing never stalls a stream. Each
/// `Window` is an incoming message the relay is billed for (a Durable
/// Object, 20 to a request), so a 4 MiB window grants per MiB, not per frame.
pub(crate) fn grant_at(window: u64, max_frame: usize) -> u64 {
    (window / 4).min(window.saturating_sub(data_cost(max_frame)))
}

impl Grant {
    fn owing(at: u64) -> Grant {
        Grant { at, ..Grant::default() }
    }
}

/// The answer to the relay's latest ping. At most one is queued.
#[derive(Default)]
struct PongSlot {
    nonce: AtomicU64,
    queued: AtomicBool,
}

/// What the streams of one connection share.
pub(crate) struct Shared {
    /// One queue in order, which the writer sorts into lanes ([`Scheduler`])
    /// that keep each stream's order, so a stream's close never passes its
    /// data.
    /// Data frames and card heads take a slot of `data_slots` or
    /// `interactive_slots` first; the queue ([`queue_len`]) has room for the
    /// control frames on top (at most a close and a window per stream, and
    /// one pong), so they never wait. A full queue all the same means the
    /// relay stopped reading: the connection ends.
    out: mpsc::Sender<Out>,
    /// [`DATA_SLOTS`], for any data.
    data_slots: Arc<Semaphore>,
    /// [`INTERACTIVE_SLOTS`], never for bulk data.
    interactive_slots: Arc<Semaphore>,
    streams: Mutex<HashMap<u32, Entry>>,
    max_streams: usize,
    pong: Arc<PongSlot>,
    ended: Arc<watch::Sender<Option<Disconnect>>>,
}

/// How many items the queue to the writer holds.
fn queue_len(max_streams: usize) -> usize {
    DATA_SLOTS + INTERACTIVE_SLOTS + 2 * max_streams + 16
}

impl Shared {
    fn control(&self, item: Out) {
        if let Err(TrySendError::Full(_)) = self.out.try_send(item) {
            end(&self.ended, close::LIMIT, "the relay is not reading");
        }
    }

    /// Queues a control frame.
    pub(crate) fn send(&self, frame: Frame) {
        self.control(Out::Frame(frame));
    }

    /// Queues a data frame or a card's head, waiting while the slots it may
    /// take are taken: `data_slots` for bulk data, whichever frees first for
    /// the rest. A stream sends one at a time, so which slot each takes never
    /// changes their order.
    pub(crate) async fn send_data(&self, frame: Frame) -> Result<(), ()> {
        let data = self.data_slots.clone().acquire_owned();
        let slot = if is_bulk(&frame) {
            data.await
        } else {
            tokio::select! {
                // Its own first, to leave the others to bulk data.
                biased;
                slot = self.interactive_slots.clone().acquire_owned() => slot,
                slot = data => slot,
            }
        }
        .map_err(|_| ())?;
        self.out.send(Out::Data { frame, _slot: slot }).await.map_err(|_| ())
    }

    /// Owes the relay `credit` more on `stream`.
    pub(crate) fn grant(&self, stream: u32, grant: &Arc<Grant>, credit: u64) {
        let owed = grant.owed.fetch_add(credit, Ordering::SeqCst) + credit;
        if owed >= grant.at && !grant.queued.swap(true, Ordering::SeqCst) {
            self.control(Out::Window(stream, grant.clone()));
        }
    }

    fn pong(&self, nonce: u64) {
        self.pong.nonce.store(nonce, Ordering::SeqCst);
        if !self.pong.queued.swap(true, Ordering::SeqCst) {
            self.control(Out::Pong);
        }
    }

    pub(crate) fn forget(&self, id: u32) {
        self.streams.lock().expect("streams lock").remove(&id);
    }
}

/// A card request waiting for the hub to take it, with its body's share of
/// [`MAX_UPLOAD_BYTES`] (an upload's only) until then.
struct Queued {
    request: CardRequest,
    _bytes: Option<OwnedSemaphorePermit>,
}

/// A hub's connection to the relay.
pub struct HubConnection {
    welcome: Welcome,
    incoming: mpsc::Receiver<PendingStream>,
    cards: Option<mpsc::Receiver<Queued>>,
    ended: watch::Receiver<Option<Disconnect>>,
    stop: Option<oneshot::Sender<()>>,
}

/// The hub's WebSocket handshake request to `url`, with `user_agent` as its
/// `User-Agent` when it is set, not blank and a valid header value.
fn hub_request(url: String, user_agent: Option<&str>) -> Result<Request, ClientError> {
    let mut request = url.into_client_request()?;
    if let Some(value) = user_agent
        .map(str::trim)
        .filter(|ua| !ua.is_empty())
        .and_then(|ua| HeaderValue::from_str(ua).ok())
    {
        request.headers_mut().insert(USER_AGENT, value);
    }
    Ok(request)
}

/// Turns TCP keepalive on ([`KEEPALIVE_IDLE`], [`KEEPALIVE_INTERVAL`]).
fn keep_alive(socket: &TcpStream) -> std::io::Result<()> {
    let keepalive = TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL);
    SockRef::from(socket).set_tcp_keepalive(&keepalive)
}

/// Caps what the system holds unsent, where `socket2` can: at 128 KiB on
/// Linux and Android. Elsewhere nothing changes.
fn cap_unsent(socket: &TcpStream) -> std::io::Result<()> {
    #[cfg(any(target_os = "android", target_os = "linux"))]
    SockRef::from(socket).set_tcp_notsent_lowat(UNSENT_MAX)?;
    #[cfg(not(any(target_os = "android", target_os = "linux")))]
    let _ = socket;
    Ok(())
}

/// The TCP connection to `request`'s host (the port its scheme names unless
/// it has one), without Nagle's delay, with keepalive on and with little held
/// unsent.
async fn dial(request: &Request) -> Result<TcpStream, WsError> {
    let uri = request.uri();
    let host = uri.host().ok_or(UrlError::NoHostName)?;
    let port = match (uri.port_u16(), uri.scheme_str()) {
        (Some(port), _) => port,
        (None, Some("wss")) => 443,
        (None, Some("ws")) => 80,
        (None, _) => return Err(UrlError::UnsupportedUrlScheme.into()),
    };
    // An IPv6 host keeps its brackets, as an address with a port wants them.
    let socket = TcpStream::connect(format!("{host}:{port}")).await?;
    socket.set_nodelay(true)?;
    if let Err(error) = keep_alive(&socket) {
        // The connection works without it.
        tracing::debug!(%error, "no TCP keepalive on the relay connection");
    }
    if let Err(error) = cap_unsent(&socket) {
        // So it does without this: urgent frames just wait longer.
        tracing::debug!(%error, "no cap on what the relay connection holds unsent");
    }
    Ok(socket)
}

/// Dials the relay ([`dial`]) and opens the WebSocket, over TLS for `wss`.
async fn open_socket(
    request: Request,
    config: WebSocketConfig,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, WsError> {
    // Before dialing: there is no TLS to speak on the connection.
    #[cfg(not(feature = "tls"))]
    if request.uri().scheme_str() != Some("ws") {
        return Err(UrlError::TlsFeatureNotEnabled.into());
    }
    let socket = dial(&request).await?;
    #[cfg(feature = "tls")]
    let (ws, _) = tokio_tungstenite::client_async_tls_with_config(request, socket, Some(config), None).await?;
    #[cfg(not(feature = "tls"))]
    let (ws, _) =
        tokio_tungstenite::client_async_with_config(request, MaybeTlsStream::Plain(socket), Some(config)).await?;
    Ok(ws)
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
        let mut url = hub_connect_url(relay, &identity.hub_id())?;
        if let Some(query) = connect_query(&options) {
            url = format!("{url}?{query}");
        }
        let request = hub_request(url, options.user_agent.as_deref())?;
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_WS_MESSAGE))
            .max_frame_size(Some(MAX_WS_MESSAGE))
            .write_buffer_size(WRITE_BUFFER);
        let timeout = options.auth_timeout;
        let ws = tokio::time::timeout(timeout, open_socket(request, config))
            .await
            .map_err(|_| ClientError::Timeout("connecting to the relay"))??;
        let (mut sink, mut source) = ws.split();
        // The proof is bound to the relay this hub dialed, never to one the
        // relay names, so another relay cannot use it.
        let origin = relay_origin(relay)?;

        let challenge = match tokio::time::timeout(timeout, next_text(&mut source)).await {
            Err(_) => return Err(ClientError::Timeout("waiting for the relay's challenge")),
            Ok(text) => relay_message(&text?)?,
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
        let auth = HubMessage::Auth(identity.sign_auth(&origin, &challenge, unix_ms()));
        let auth = serde_json::to_string(&auth).map_err(|e| ClientError::Protocol(e.to_string()))?;
        sink.send(Message::Text(auth.into())).await?;

        let welcome = match tokio::time::timeout(timeout, next_text(&mut source)).await {
            Err(_) => return Err(ClientError::Timeout("waiting for the relay's welcome")),
            Ok(text) => text?,
        };
        let welcome = match relay_message(&welcome)? {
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
                    region: serde_json::from_str::<WelcomeExtras>(&welcome)
                        .unwrap_or_default()
                        .region,
                }
            }
            RelayMessage::Bye { code, reason } => return Err(ClientError::Rejected { code, reason }),
            RelayMessage::Challenge { .. } => return Err(ClientError::Protocol("a second challenge".into())),
        };
        // A window that cannot hold one sealed frame would stall every
        // stream for good.
        let limits = &welcome.limits;
        if (limits.max_frame as usize) < MAX_SEALED || u64::from(limits.window) < data_cost(MAX_SEALED) {
            return Err(ClientError::Protocol(format!(
                "the relay's limits are too small (max_frame {}, window {})",
                limits.max_frame, limits.window
            )));
        }
        // And one far beyond what a relay needs would let it make the hub
        // hold that much per stream.
        if limits.window > MAX_WINDOW {
            return Err(ClientError::Protocol(format!(
                "the relay's window is too large ({})",
                limits.window
            )));
        }
        tracing::debug!(
            hub = welcome.hub_id.short(),
            replaced = welcome.replaced,
            "connected to the relay"
        );

        let (ended_tx, ended) = watch::channel(None);
        let ended_tx = Arc::new(ended_tx);
        let max_streams = (welcome.limits.max_streams as usize).clamp(1, MAX_STREAMS);
        let (out_tx, out_rx) = mpsc::channel(queue_len(max_streams));
        let pong = Arc::new(PongSlot::default());
        let shared = Arc::new(Shared {
            out: out_tx,
            data_slots: Arc::new(Semaphore::new(DATA_SLOTS)),
            interactive_slots: Arc::new(Semaphore::new(INTERACTIVE_SLOTS)),
            streams: Mutex::new(HashMap::new()),
            max_streams,
            pong: pong.clone(),
            ended: ended_tx.clone(),
        });
        let (incoming_tx, incoming) = mpsc::channel(options.accept_backlog.max(1));
        let (cards_tx, cards) = if options.cards || options.downloads || options.mcp {
            let (tx, rx) = mpsc::channel(options.card_backlog.max(1));
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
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
            Heartbeat {
                base,
                last_seen: last_seen.clone(),
                ping_every,
            },
            pong,
            options.write_timeout,
        ));
        let reader = Reader {
            shared,
            incoming: incoming_tx,
            cards: cards_tx,
            identity,
            options,
            recv_window: u64::from(welcome.limits.window),
            max_frame: welcome.limits.max_frame as usize,
            uploads: Arc::new(Semaphore::new(MAX_UPLOADS)),
            upload_bytes: Arc::new(Semaphore::new(MAX_UPLOAD_BYTES)),
            ended: ended_tx,
            base,
            last_seen,
        };
        tokio::spawn(reader.run(source));

        Ok(Self {
            welcome,
            incoming,
            cards,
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

    /// The next card (download, MCP) request, or `None` once the connection
    /// ended (or at once, when the hub opted in to none of
    /// [`HubOptions::cards`], [`HubOptions::downloads`] and
    /// [`HubOptions::mcp`]).
    pub async fn accept_card(&mut self) -> Option<CardRequest> {
        self.cards.as_mut()?.recv().await.map(|queued| queued.request)
    }

    /// The next stream or card (or download) request, whichever comes first
    /// (cards and downloads only while `cards`). `None` once the connection
    /// ended.
    async fn next_any(&mut self, cards: bool) -> Option<Accepted> {
        let incoming = &mut self.incoming;
        match (self.cards.as_mut(), cards) {
            (Some(queue), true) => tokio::select! {
                pending = incoming.recv() => pending.map(Accepted::Stream),
                request = queue.recv() => Some(request.map_or(Accepted::CardsDone, |queued| Accepted::Card(queued.request))),
            },
            _ => incoming.recv().await.map(Accepted::Stream),
        }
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

fn relay_message(text: &str) -> Result<RelayMessage, ClientError> {
    serde_json::from_str(text).map_err(|e| ClientError::Protocol(e.to_string()))
}

/// The relay's next text message.
async fn next_text<S>(source: &mut S) -> Result<String, ClientError>
where
    S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    loop {
        match source.next().await {
            Some(Ok(Message::Text(text))) => return Ok(text.as_str().to_owned()),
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

struct Heartbeat {
    base: Instant,
    last_seen: Arc<AtomicU64>,
    ping_every: Duration,
}

/// The hub's heartbeat: an RFC 6455 WebSocket ping carrying an 8-byte
/// nonce, never a binary `Frame::Ping`. The relay's WebSocket layer answers
/// it with a pong on its own (tokio-tungstenite on a self-hosted relay, the
/// edge itself on Cloudflare), so a relay that keeps its hubs in hibernating
/// Durable Objects is never woken by an idle hub. The pong counts as hearing
/// from the relay (`Reader::run`).
fn heartbeat_ping() -> Message {
    Message::Ping(OsRng.next_u64().to_be_bytes().to_vec().into())
}

/// Waits for a write to the relay, giving up after `limit`.
async fn timed(limit: Duration, write: impl Future<Output = Result<(), WsError>>) -> Result<(), (u16, String)> {
    match tokio::time::timeout(limit, write).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err((1006, err.to_string())),
        Err(_) => Err((close::HEARTBEAT_TIMEOUT, "writing to the relay timed out".into())),
    }
}

/// What to send for a queued item, if anything is left to send.
fn frame_for(item: Out, pong: &PongSlot) -> Option<Frame> {
    match item {
        Out::Frame(frame) | Out::Data { frame, .. } => Some(frame),
        Out::Window(stream, grant) => {
            grant.queued.store(false, Ordering::SeqCst);
            let owed = grant.owed.swap(0, Ordering::SeqCst);
            (owed > 0).then(|| Frame::Window {
                stream,
                credit: u32::try_from(owed).unwrap_or(u32::MAX),
            })
        }
        Out::Pong => {
            pong.queued.store(false, Ordering::SeqCst);
            Some(Frame::Pong {
                nonce: pong.nonce.load(Ordering::SeqCst),
            })
        }
    }
}

/// Waits until `waiting` holds something to send; false once nothing more
/// will come.
async fn queued(out: &mut mpsc::Receiver<Out>, waiting: &mut Scheduler) -> bool {
    if waiting.is_empty() {
        let Some(item) = out.recv().await else { return false };
        waiting.push(item);
    }
    true
}

/// Sends what is ready now, up to [`BATCH_FRAMES`] and [`BATCH_BYTES`], and
/// flushes once, all within `limit`. Never waits for more to send, and never
/// leaves a frame unflushed. What is queued meanwhile takes its place before
/// each frame, so an urgent one goes next.
async fn write_batch<S>(
    sink: &mut S,
    out: &mut mpsc::Receiver<Out>,
    waiting: &mut Scheduler,
    pong: &PongSlot,
    limit: Duration,
) -> Result<(), (u16, String)>
where
    S: futures_util::Sink<Message, Error = WsError> + Unpin,
{
    let batch = async {
        let (mut frames, mut bytes) = (0, 0);
        while frames < BATCH_FRAMES {
            waiting.fill(out);
            let room = if frames == 0 {
                usize::MAX
            } else {
                BATCH_BYTES.saturating_sub(bytes)
            };
            let Some(item) = waiting.pop(room) else { break };
            let Some(frame) = frame_for(item, pong) else { continue };
            let frame = frame.encode();
            frames += 1;
            bytes += frame.len();
            sink.feed(Message::Binary(frame)).await?;
        }
        if frames > 0 {
            sink.flush().await?;
        }
        Ok(())
    };
    timed(limit, batch).await
}

#[allow(clippy::too_many_arguments)]
async fn write_loop<S>(
    mut sink: S,
    mut out: mpsc::Receiver<Out>,
    mut stop: oneshot::Receiver<()>,
    mut ended: watch::Receiver<Option<Disconnect>>,
    ended_tx: Arc<watch::Sender<Option<Disconnect>>>,
    heartbeat: Heartbeat,
    pong: Arc<PongSlot>,
    write_timeout: Duration,
) where
    S: futures_util::Sink<Message, Error = WsError> + Unpin,
{
    let mut waiting = Scheduler::default();
    let ping_every = heartbeat.ping_every;
    let mut tick = tokio::time::interval(ping_every);
    tick.tick().await;
    loop {
        tokio::select! {
            // In this order: nothing more is sent once the connection ended,
            // and the heartbeat goes out however much there is to send.
            biased;
            _ = ended.changed() => {
                let _ = tokio::time::timeout(write_timeout, sink.send(Message::Close(None))).await;
                break;
            }
            _ = &mut stop => {
                // Send what the streams already queued (their last data and
                // end-to-end closes) before closing.
                waiting.fill(&mut out);
                while !waiting.is_empty() && ended.borrow().is_none() {
                    if write_batch(&mut sink, &mut out, &mut waiting, &pong, write_timeout).await.is_err() {
                        break;
                    }
                    waiting.fill(&mut out);
                }
                end(&ended_tx, close::NORMAL, "closed by the hub");
                let _ = tokio::time::timeout(write_timeout, sink.send(Message::Close(None))).await;
                break;
            }
            _ = tick.tick() => {
                let seen = Duration::from_millis(heartbeat.last_seen.load(Ordering::SeqCst));
                let silent = heartbeat.base.elapsed().saturating_sub(seen);
                if silent > ping_every * 3 {
                    end(&ended_tx, close::HEARTBEAT_TIMEOUT, "the relay stopped answering");
                    break;
                }
                if let Err((code, reason)) = timed(write_timeout, sink.send(heartbeat_ping())).await {
                    end(&ended_tx, code, reason);
                    break;
                }
            }
            more = queued(&mut out, &mut waiting) => {
                if !more {
                    break;
                }
                if let Err((code, reason)) = write_batch(&mut sink, &mut out, &mut waiting, &pong, write_timeout).await {
                    end(&ended_tx, code, reason);
                    break;
                }
            }
        }
    }
    // Whoever waits for a slot learns now, not after the close below.
    drop((out, waiting));
    let _ = tokio::time::timeout(write_timeout, sink.close()).await;
}

struct Reader {
    shared: Arc<Shared>,
    incoming: mpsc::Sender<PendingStream>,
    /// Where card requests go; `None` when the hub takes none.
    cards: Option<mpsc::Sender<Queued>>,
    identity: Arc<HubIdentity>,
    options: HubOptions,
    recv_window: u64,
    /// The relay's largest Data payload (`welcome`'s `max_frame`).
    max_frame: usize,
    /// Room for request bodies still arriving ([`MAX_UPLOADS`]).
    uploads: Arc<Semaphore>,
    /// And for their bytes, until the hub takes them ([`MAX_UPLOAD_BYTES`]).
    upload_bytes: Arc<Semaphore>,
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
                // Pongs to the heartbeat (and the relay's own WebSocket
                // pings, which the WebSocket layer answers) only show the
                // relay is there: `last_seen` moved above.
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
                // Coalesced: however fast the relay pings, one pong waits.
                self.shared.pong(nonce);
                Ok(())
            }
            Frame::Pong { .. } => Ok(()),
            Frame::CardOpen {
                stream,
                window,
                head,
                body,
            } => self.card_open(stream, window, &head, body),
            Frame::CardHead { .. } => Err("a relay does not answer cards"),
        }
    }

    /// Registers a stream the relay opened, with `window` of credit toward
    /// it. Errors when the relay breaks its own stream rules.
    fn register(
        &self,
        stream: u32,
        window: u32,
    ) -> Result<(Arc<HubStream>, mpsc::UnboundedReceiver<Incoming>), &'static str> {
        let (tx, rx) = mpsc::unbounded_channel();
        let credit = Arc::new(Semaphore::new(window as usize));
        let pending = Arc::new(AtomicU64::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        {
            let mut streams = self.shared.streams.lock().expect("streams lock");
            if streams.contains_key(&stream) {
                return Err("the relay opened a stream twice");
            }
            if streams.len() >= self.shared.max_streams {
                return Err("the relay opened more streams than it allows");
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
            grant: Arc::new(Grant::owing(grant_at(self.recv_window, self.max_frame))),
            shared: self.shared.clone(),
            closed,
            credit_timeout: self.options.credit_timeout,
        });
        Ok((handle, rx))
    }

    /// A card request: handed to the hub's card queue, or turned away.
    fn card_open(&self, stream: u32, window: u32, head: &[u8], body: Bytes) -> Result<(), &'static str> {
        let Some(cards) = &self.cards else {
            // The relay should never have sent it: the stream goes, the
            // connection stays.
            self.shared.send(Frame::Close {
                stream,
                code: close::PROTOCOL,
                reason: "this hub takes no cards".into(),
            });
            return Ok(());
        };
        let (handle, rx) = self.register(stream, window)?;
        let reply = CardReply::new(handle.clone(), self.max_frame, window);
        let Ok(head) = serde_json::from_slice::<CardRequestHead>(head) else {
            reply.abort("bad card request head");
            return Ok(());
        };
        // Only what this hub opted in to: a relay never sends the others.
        let (wanted, refusal) = if head.is_mcp() {
            (self.options.mcp, "this hub takes no MCP requests")
        } else if head.is_download() {
            (self.options.downloads, "this hub takes no downloads")
        } else {
            (self.options.cards, "this hub takes no cards")
        };
        if !wanted {
            handle.close_now(close::PROTOCOL, refusal);
            drop(reply);
            return Ok(());
        }
        let is_mcp = head.is_mcp();
        let request = CardRequest {
            head,
            body: Bytes::copy_from_slice(&body),
            reply,
        };
        if is_mcp {
            match request.head.mcp_body_len() {
                Some(total) if total == body.len() => {}
                // `CardOpen` is full, and the rest follows as data.
                Some(total) if total > body.len() && body.len() == mcp_opening(total) => {
                    self.upload(request, total, rx, &handle, cards.clone());
                    return Ok(());
                }
                _ => {
                    request.reply.abort("bad MCP request length");
                    return Ok(());
                }
            }
        }
        match cards.try_send(Queued { request, _bytes: None }) {
            Ok(()) => {}
            // Dropping the request aborts its reply (4029 here, said first).
            Err(TrySendError::Full(queued)) => {
                handle.close_now(close::LIMIT, "the hub is busy");
                drop(queued);
            }
            Err(TrySendError::Closed(queued)) => {
                handle.close_now(close::HUB_GONE, "the hub is not accepting cards");
                drop(queued);
            }
        }
        Ok(())
    }

    /// Puts together an MCP request whose body goes on past `CardOpen`, off
    /// the reader's task, and hands it on once it is whole. Its place in the
    /// queue is taken first, so a hub at its limits says so at once.
    fn upload(
        &self,
        mut request: CardRequest,
        total: usize,
        rx: mpsc::UnboundedReceiver<Incoming>,
        handle: &Arc<HubStream>,
        cards: mpsc::Sender<Queued>,
    ) {
        // At most MAX_MCP_BODY (`mcp_body_len`).
        let bytes = u32::try_from(total).unwrap_or(u32::MAX);
        let (Ok(room), Ok(bytes), Ok(place)) = (
            self.uploads.clone().try_acquire_owned(),
            self.upload_bytes.clone().try_acquire_many_owned(bytes),
            cards.try_reserve_owned(),
        ) else {
            // Dropping the request aborts its reply (4029 here, said first).
            handle.close_now(close::LIMIT, "the hub is busy");
            return;
        };
        let mut rx = FrameRx::Hub {
            rx,
            stream: handle.clone(),
        };
        tokio::spawn(async move {
            let mut body = Vec::with_capacity(total);
            body.extend_from_slice(&request.body);
            while body.len() < total {
                match tokio::time::timeout(UPLOAD_IDLE, rx.recv()).await {
                    Ok(Some(Incoming::Frame(bytes))) if body.len() + bytes.len() <= total => {
                        body.extend_from_slice(&bytes);
                    }
                    Ok(Some(Incoming::Frame(_))) => return request.reply.abort("more body than its length"),
                    // The relay ended it (the caller left), or went away.
                    Ok(Some(Incoming::Closed { .. }) | None) => return,
                    Err(_) => return request.reply.abort("the request body stopped"),
                }
            }
            drop(room);
            request.body = Bytes::from(body);
            place.send(Queued {
                request,
                _bytes: Some(bytes),
            });
        });
    }

    fn open(&self, stream: u32, window: u32) -> Result<(), &'static str> {
        let (handle, rx) = self.register(stream, window)?;
        let pending = PendingStream {
            id: stream,
            tx: FrameTx::Hub(handle.clone()),
            rx: FrameRx::Hub { rx, stream: handle },
            identity: self.identity.clone(),
            options: self.options.clone(),
            // Both ways: the Open window (hub → device) and welcome's (device → hub).
            max_fragment: relay_fragment(
                self.max_frame,
                window.min(u32::try_from(self.recv_window).unwrap_or(u32::MAX)),
            ),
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
        let cost = data_cost(payload.len());
        let pending = entry.pending.fetch_add(cost, Ordering::SeqCst) + cost;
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
    /// The largest fragment a version 2 device may agree on this stream.
    max_fragment: usize,
}

/// The largest fragment a stream through a relay carries: a power of two
/// from [`MIN_FRAGMENT`] to [`MAX_FRAGMENT_V2`] whose sealed frame fits the
/// relay's `max_frame` and two of which fit `window` (the smaller of the
/// stream's Open window and welcome's, each way's credit),
/// so the hub never waits on one frame's worth of credit. A relay that
/// announces version 1's limits (17 KiB) gets version 1's fragments.
fn relay_fragment(max_frame: usize, window: u32) -> usize {
    let mut fragment = MAX_FRAGMENT_V2;
    while fragment > MIN_FRAGMENT
        && (sealed_len(fragment) > max_frame || 2 * data_cost(sealed_len(fragment)) > u64::from(window))
    {
        fragment /= 2;
    }
    fragment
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
        let answered = match &self.options.early {
            Some(keys) => respond_early(&self.identity, &hello, self.max_fragment, keys)
                .map(|done| (done.session, done.reply, done.early)),
            None => respond_limited(&self.identity, &hello, self.max_fragment)
                .map(|(session, reply)| (session, reply, Vec::new())),
        };
        let (session, reply, early) = match answered {
            Ok(done) => done,
            Err(err) => {
                self.tx.close(close::PROTOCOL, "handshake failed").await;
                return Err(err.into());
            }
        };
        self.tx.send(reply).await?;
        Ok(SecureStream::new(session, self.tx, self.rx, self.options.max_message).with_early(early))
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

/// The takeovers in a row after one more ended a connection that had been
/// up for `up_for`: one that stayed up `reset_after` or longer starts the
/// count again.
fn takeovers_in_a_row(before: u32, up_for: Duration, reset_after: Duration) -> u32 {
    let before = if up_for >= reset_after { 0 } else { before };
    before.saturating_add(1)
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
/// `shutdown` turns true (or its sender is dropped), or when other
/// connections of the same hub took over
/// [`HubOptions::stop_after_replaced`] times in a row. Never takes cards
/// ([`HubOptions::cards`] is ignored): use [`serve_with_cards`].
pub async fn serve<F, Fut>(
    relay: &str,
    identity: Arc<HubIdentity>,
    options: HubOptions,
    shutdown: watch::Receiver<bool>,
    handler: F,
) -> ServeEnd
where
    F: Fn(SecureStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    // No card handler here: a hub that dialed ?cards=1 (or ?downloads=1,
    // ?mcp=1) would leave every request to time out (504). Cards, downloads
    // and MCP requests take serve_with_cards.
    let options = HubOptions {
        cards: false,
        downloads: false,
        mcp: false,
        ..options
    };
    serve_inner(relay, identity, options, shutdown, Arc::new(handler), None).await
}

/// The query a hub dials its relay with: what it opts in to (`cards=1`,
/// `downloads=1`, `mcp=1`), or `None`.
fn connect_query(options: &HubOptions) -> Option<String> {
    let flags: Vec<&str> = [
        (options.cards, CARDS_QUERY),
        (options.downloads, DOWNLOADS_QUERY),
        (options.mcp, MCP_QUERY),
    ]
    .into_iter()
    .filter_map(|(on, flag)| on.then_some(flag))
    .collect();
    (!flags.is_empty()).then(|| flags.join("&"))
}

/// What [`HubConnection::next_any`] took.
enum Accepted {
    Stream(PendingStream),
    Card(CardRequest),
    /// The card queue ended (the connection is ending).
    CardsDone,
}

/// What [`serve_with_cards`] runs for each card request.
type CardHandler = Arc<dyn Fn(CardRequest) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// [`serve`], also taking card requests (`/c/{hub_id}/{token}`, with
/// [`HubOptions::cards`] turned on): `cards` runs on each, and must answer
/// it through [`CardRequest::reply`].
///
/// With [`HubOptions::downloads`] on, downloads
/// (`/d/{hub_id}/{token}[/{filename}]`) come to `cards` too
/// ([`CardRequestHead::is_download`]), and [`HubOptions::cards`] is taken as
/// given: a hub that serves downloads only leaves it off. The same goes for
/// [`HubOptions::mcp`] and requests for the hub's MCP server
/// ([`CardRequestHead::is_mcp`]). With neither, cards are always turned on.
pub async fn serve_with_cards<F, Fut, C, CFut>(
    relay: &str,
    identity: Arc<HubIdentity>,
    mut options: HubOptions,
    shutdown: watch::Receiver<bool>,
    handler: F,
    cards: C,
) -> ServeEnd
where
    F: Fn(SecureStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
    C: Fn(CardRequest) -> CFut + Send + Sync + 'static,
    CFut: Future<Output = ()> + Send + 'static,
{
    if !options.downloads && !options.mcp {
        options.cards = true;
    }
    let cards: CardHandler = Arc::new(move |request| Box::pin(cards(request)));
    serve_inner(relay, identity, options, shutdown, Arc::new(handler), Some(cards)).await
}

async fn serve_inner<F, Fut>(
    relay: &str,
    identity: Arc<HubIdentity>,
    options: HubOptions,
    mut shutdown: watch::Receiver<bool>,
    handler: Arc<F>,
    cards: Option<CardHandler>,
) -> ServeEnd
where
    F: Fn(SecureStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    const MIN: Duration = Duration::from_millis(250);
    const MAX: Duration = Duration::from_secs(30);
    let stop_after_replaced = options.stop_after_replaced.max(1);
    let mut replaced = 0u32;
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
                // Cards are waited for only while their queue may still yield.
                let mut taking_cards = cards.is_some() && (options.cards || options.downloads || options.mcp);
                loop {
                    tokio::select! {
                        next = connection.next_any(taking_cards) => match next {
                            Some(Accepted::Stream(pending)) => {
                                let handler = handler.clone();
                                tokio::spawn(async move {
                                    match pending.handshake().await {
                                        Ok(stream) => handler(stream).await,
                                        Err(err) => tracing::debug!(error = %err, "stream handshake failed"),
                                    }
                                });
                            }
                            Some(Accepted::Card(request)) => {
                                if let Some(cards) = &cards {
                                    tokio::spawn(cards(request));
                                }
                            }
                            Some(Accepted::CardsDone) => taking_cards = false,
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
                    replaced = takeovers_in_a_row(replaced, since.elapsed(), options.replaced_reset_after);
                    if replaced >= stop_after_replaced {
                        return ServeEnd::Replaced;
                    }
                    tracing::warn!(
                        replaced,
                        stop_after_replaced,
                        "another connection of this hub took over; trying again"
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(options.replaced_backoff) => {}
                        _ = shutdown.changed() => return ServeEnd::Shutdown,
                    }
                    continue;
                }
                replaced = 0;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_relay_connection_has_keepalive_no_nagle_delay_and_little_unsent() {
        for host in ["127.0.0.1", "[::1]"] {
            let Ok(listener) = tokio::net::TcpListener::bind(format!("{host}:0")).await else {
                assert_ne!(host, "127.0.0.1");
                continue; // No IPv6 here.
            };
            let port = listener.local_addr().unwrap().port();
            let request = hub_request(format!("ws://{host}:{port}/v1/hub/connect/x"), None).unwrap();
            let socket = dial(&request).await.unwrap();
            assert!(socket.nodelay().unwrap(), "{host}");
            let socket = SockRef::from(&socket);
            assert!(socket.keepalive().unwrap(), "{host}");
            #[cfg(any(target_os = "android", target_os = "linux"))]
            assert_eq!(socket.tcp_notsent_lowat().unwrap(), UNSENT_MAX, "{host}");
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                assert_eq!(socket.tcp_keepalive_time().unwrap(), KEEPALIVE_IDLE, "{host}");
                assert_eq!(socket.tcp_keepalive_interval().unwrap(), KEEPALIVE_INTERVAL, "{host}");
            }
        }
    }

    #[cfg(not(feature = "tls"))]
    #[tokio::test]
    async fn without_tls_a_wss_relay_is_refused_before_it_is_dialed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let request = hub_request(format!("wss://127.0.0.1:{port}/v1/hub/connect/x"), None).unwrap();
        let result = open_socket(request, WebSocketConfig::default()).await;
        assert!(matches!(result, Err(WsError::Url(UrlError::TlsFeatureNotEnabled))));
        let dialed = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
        assert!(dialed.is_err(), "nothing connected");
    }

    #[tokio::test]
    async fn a_relay_that_cannot_be_dialed_is_an_error_not_a_panic() {
        // A port nothing listens on.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let identity = Arc::new(HubIdentity::generate());
        let result = HubConnection::connect(&format!("http://127.0.0.1:{port}"), identity).await;
        assert!(matches!(result, Err(ClientError::Connect(_))));
    }

    #[test]
    fn the_heartbeat_is_an_rfc6455_ping_with_a_fresh_nonce() {
        let (Message::Ping(a), Message::Ping(b)) = (heartbeat_ping(), heartbeat_ping()) else {
            panic!("the heartbeat must be a WebSocket ping, not a binary frame");
        };
        assert_eq!((a.len(), b.len()), (8, 8));
        assert_ne!(a, b);
    }

    #[test]
    fn a_relays_limits_bound_the_fragment_a_device_may_agree() {
        // Version 1's limits (the Rust relay, an older Cloudflare relay): version 1's fragment.
        assert_eq!(relay_fragment(17 * 1024, 64 * 1024), MIN_FRAGMENT);
        // The Cloudflare relay's 512 KiB + 64 frames and 2 MiB Open window: the largest.
        assert_eq!(MAX_FRAGMENT_V2, 512 * 1024);
        assert_eq!(relay_fragment(512 * 1024 + 64, 2 * 1024 * 1024), MAX_FRAGMENT_V2);
        // Its 1 MiB Open window alone would not hold two 512 KiB frames (2 × 524,433 > 1 MiB): 256 KiB.
        assert!(2 * data_cost(sealed_len(512 * 1024)) > 1024 * 1024);
        assert_eq!(relay_fragment(512 * 1024 + 64, 1024 * 1024), 256 * 1024);
        // An older Cloudflare relay (256 KiB + 64 frames, 1 MiB Open window): 256 KiB, as before.
        assert_eq!(relay_fragment(256 * 1024 + 64, 1024 * 1024), 256 * 1024);
        assert_eq!(relay_fragment(256 * 1024 + 64, 2 * 1024 * 1024), 256 * 1024);
        // Large frames, a small window: two frames must fit it.
        assert_eq!(relay_fragment(256 * 1024 + 64, 64 * 1024), MIN_FRAGMENT);
        assert_eq!(relay_fragment(256 * 1024 + 64, 300 * 1024), 128 * 1024);
        // A relay with large frames whose welcome window is small (device → hub): that window bounds it too.
        let (open, welcome): (u32, u64) = (4 * 1024 * 1024, 64 * 1024);
        assert_eq!(
            relay_fragment(256 * 1024 + 64, open.min(u32::try_from(welcome).unwrap())),
            MIN_FRAGMENT
        );
        // A frame limit just under a power of two's sealed frame takes the one below.
        assert_eq!(relay_fragment(sealed_len(64 * 1024) - 1, 16 * 1024 * 1024), 32 * 1024);
    }

    #[test]
    fn a_stream_grants_per_quarter_window_but_always_before_the_relay_runs_short() {
        // The Cloudflare relay: 4 MiB windows, 256 KiB + 64 frames: a grant per MiB read.
        assert_eq!(grant_at(4 * 1024 * 1024, 256 * 1024 + 64), 1024 * 1024);
        // And its 8 MiB windows with 512 KiB + 64 frames: a grant per 2 MiB read.
        assert_eq!(grant_at(8 * 1024 * 1024, 512 * 1024 + 64), 2 * 1024 * 1024);
        // Version 1's limits: a quarter of 64 KiB still leaves room for the largest frame.
        assert_eq!(grant_at(64 * 1024, 17 * 1024), 16 * 1024);
        // A window barely over one frame: what is left must carry it, so the hub grants early.
        let (window, frame) = (40 * 1024, 32 * 1024);
        assert_eq!(grant_at(window, frame), window - data_cost(frame));
        for (window, frame) in [
            (8u64 << 20, 512 * 1024 + 64),
            (4u64 << 20, 256 * 1024 + 64),
            (64 * 1024, 17 * 1024),
            (40 * 1024, 32 * 1024),
            (1 << 20, 17 * 1024),
        ] {
            assert!(
                window - grant_at(window, frame) >= data_cost(frame),
                "{window}/{frame}: the relay keeps a frame's credit"
            );
        }
    }

    #[test]
    fn credit_owed_under_the_threshold_queues_no_window() {
        let (tx, mut rx) = mpsc::channel(8);
        let (ended, _) = watch::channel(None);
        let shared = Shared {
            out: tx,
            data_slots: Arc::new(Semaphore::new(1)),
            interactive_slots: Arc::new(Semaphore::new(1)),
            streams: Mutex::new(HashMap::new()),
            max_streams: 1,
            pong: Arc::new(PongSlot::default()),
            ended: Arc::new(ended),
        };
        let grant = Arc::new(Grant::owing(1000));
        shared.grant(7, &grant, 400);
        shared.grant(7, &grant, 500);
        assert!(rx.try_recv().is_err(), "900 owed: nothing said yet");
        shared.grant(7, &grant, 200);
        assert!(matches!(rx.try_recv(), Ok(Out::Window(7, _))), "1100 owed: one Window");
        shared.grant(7, &grant, 5000);
        assert!(
            rx.try_recv().is_err(),
            "one queued at a time: it takes what is owed when written"
        );
        assert_eq!(grant.owed.load(Ordering::SeqCst), 6100);
    }

    #[test]
    fn hubs_dial_with_what_they_opt_in_to() {
        let query = |cards, downloads, mcp| {
            connect_query(&HubOptions {
                cards,
                downloads,
                mcp,
                ..HubOptions::default()
            })
        };
        assert_eq!(query(false, false, false), None);
        assert_eq!(query(true, false, false).as_deref(), Some("cards=1"));
        assert_eq!(query(false, true, false).as_deref(), Some("downloads=1"));
        assert_eq!(query(true, true, false).as_deref(), Some("cards=1&downloads=1"));
        assert_eq!(query(false, false, true).as_deref(), Some("mcp=1"));
        assert_eq!(query(true, true, true).as_deref(), Some("cards=1&downloads=1&mcp=1"));
        assert!(!HubOptions::default().mcp);
        assert!(!HubOptions::default().downloads);
    }

    #[test]
    fn takeovers_months_apart_do_not_add_up() {
        let reset = Duration::from_secs(300);
        let quick = Duration::from_secs(5);
        // Quick takeovers in a row add up...
        let mut n = 0;
        for expected in 1..=3 {
            n = takeovers_in_a_row(n, quick, reset);
            assert_eq!(n, expected);
        }
        // ...but one after a connection that stayed up starts again.
        assert_eq!(takeovers_in_a_row(2, reset, reset), 1);
        assert_eq!(takeovers_in_a_row(2, Duration::from_secs(90 * 24 * 3600), reset), 1);
        assert_eq!(takeovers_in_a_row(2, reset - Duration::from_millis(1), reset), 3);
        assert_eq!(takeovers_in_a_row(u32::MAX, quick, reset), u32::MAX);
        assert_eq!(HubOptions::default().replaced_reset_after, reset);
    }

    #[test]
    fn hub_request_sets_the_user_agent_only_when_usable() {
        let url = "wss://relay.example/v1/hub/connect/abc".to_string();
        let ua = |options: Option<&str>| {
            hub_request(url.clone(), options)
                .unwrap()
                .headers()
                .get(USER_AGENT)
                .map(|v| v.to_str().unwrap().to_string())
        };
        assert_eq!(HubOptions::default().user_agent, None);
        assert_eq!(ua(None), None);
        assert_eq!(ua(Some("")), None);
        assert_eq!(ua(Some("   ")), None);
        assert_eq!(ua(Some("bad\nagent")), None, "not a header value: none sent");
        assert_eq!(ua(Some("pill-hub/0.4.2")).as_deref(), Some("pill-hub/0.4.2"));
        assert_eq!(
            ua(Some("  pill-hub/0.1.1-redpill.28 \t")).as_deref(),
            Some("pill-hub/0.1.1-redpill.28")
        );
        // The handshake headers are still there.
        let request = hub_request(url.clone(), Some("pill-hub/1.0.0")).unwrap();
        assert!(request.headers().contains_key("sec-websocket-key"));
        assert_eq!(request.uri().path(), "/v1/hub/connect/abc");
        assert!(hub_request("not a url".into(), None).is_err());
    }

    #[tokio::test]
    async fn connect_with_sends_the_user_agent_on_the_wire() {
        use tokio_tungstenite::tungstenite::handshake::server::{Request as ServerRequest, Response};

        // The handshake callback's error type is tungstenite's own.
        #[allow(clippy::result_large_err)]
        async fn seen(user_agent: Option<&str>) -> Option<String> {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let relay = format!("ws://{}", listener.local_addr().unwrap());
            let (tx, rx) = oneshot::channel();
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let ws = tokio_tungstenite::accept_hdr_async(tcp, move |req: &ServerRequest, res: Response| {
                    let ua = req.headers().get(USER_AGENT).map(|v| v.to_str().unwrap().to_string());
                    let _ = tx.send(ua);
                    Ok(res)
                })
                .await;
                // No challenge: the hub gives up on its own.
                drop(ws);
            });
            let options = HubOptions {
                auth_timeout: Duration::from_millis(500),
                user_agent: user_agent.map(str::to_string),
                ..HubOptions::default()
            };
            let identity = Arc::new(HubIdentity::generate());
            assert!(HubConnection::connect_with(&relay, identity, options).await.is_err());
            server.await.unwrap();
            rx.await.unwrap()
        }

        assert_eq!(seen(Some("pill-hub/0.4.2")).await.as_deref(), Some("pill-hub/0.4.2"));
        assert_eq!(seen(None).await, None);
    }

    /// What a [`Recorder`] was asked to do.
    #[derive(Debug, PartialEq)]
    enum Wire {
        Message(Message),
        Flush,
    }

    /// A sink that records what reaches it.
    #[derive(Clone, Default)]
    struct Recorder(Arc<Mutex<Vec<Wire>>>);

    impl Recorder {
        fn take(&self) -> Vec<Wire> {
            std::mem::take(&mut self.0.lock().unwrap())
        }

        fn frames(wire: &[Wire]) -> Vec<Frame> {
            wire.iter()
                .filter_map(|step| match step {
                    Wire::Message(Message::Binary(bytes)) => Some(Frame::decode(bytes).unwrap()),
                    _ => None,
                })
                .collect()
        }

        fn flushes(wire: &[Wire]) -> usize {
            wire.iter().filter(|step| **step == Wire::Flush).count()
        }
    }

    impl futures_util::Sink<Message> for Recorder {
        type Error = WsError;

        fn poll_ready(self: Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), WsError>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn start_send(self: Pin<&mut Self>, message: Message) -> Result<(), WsError> {
            self.0.lock().unwrap().push(Wire::Message(message));
            Ok(())
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), WsError>> {
            self.0.lock().unwrap().push(Wire::Flush);
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), WsError>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// A [`write_loop`] on a [`Recorder`], and what feeds and stops it.
    struct Writer {
        shared: Arc<Shared>,
        wire: Recorder,
        stop: Option<oneshot::Sender<()>>,
        ping_every: Duration,
        /// Taken when the loop starts, as is `parts`.
        ended: Option<watch::Receiver<Option<Disconnect>>>,
        parts: Option<(mpsc::Receiver<Out>, oneshot::Receiver<()>)>,
    }

    impl Writer {
        fn new() -> Self {
            let (out, rx) = mpsc::channel(queue_len(16));
            let (stop, stop_rx) = oneshot::channel();
            let shared = Arc::new(Shared {
                out,
                data_slots: Arc::new(Semaphore::new(DATA_SLOTS)),
                interactive_slots: Arc::new(Semaphore::new(INTERACTIVE_SLOTS)),
                streams: Mutex::new(HashMap::new()),
                max_streams: 16,
                pong: Arc::new(PongSlot::default()),
                ended: Arc::new(watch::channel(None).0),
            });
            Self {
                ended: Some(shared.ended.subscribe()),
                shared,
                wire: Recorder::default(),
                stop: Some(stop),
                ping_every: Duration::from_secs(20),
                parts: Some((rx, stop_rx)),
            }
        }

        fn start(&mut self) -> tokio::task::JoinHandle<()> {
            self.start_on(self.wire.clone(), Duration::from_secs(5))
        }

        fn start_on<S>(&mut self, sink: S, write_timeout: Duration) -> tokio::task::JoinHandle<()>
        where
            S: futures_util::Sink<Message, Error = WsError> + Unpin + Send + 'static,
        {
            let (rx, stop_rx) = self.parts.take().unwrap();
            tokio::spawn(write_loop(
                sink,
                rx,
                stop_rx,
                self.ended.take().unwrap(),
                self.shared.ended.clone(),
                Heartbeat {
                    base: Instant::now(),
                    // The relay is never silent here.
                    last_seen: Arc::new(AtomicU64::new(u64::MAX)),
                    ping_every: self.ping_every,
                },
                self.shared.pong.clone(),
                write_timeout,
            ))
        }

        async fn data(&self, stream: u32, len: usize) {
            let payload = Bytes::from(vec![7; len]);
            self.shared.send_data(Frame::Data { stream, payload }).await.unwrap();
        }

        /// What was written, once that is `frames` frames and a flush.
        async fn written(&self, frames: usize) -> Vec<Wire> {
            let done = async {
                loop {
                    {
                        let wire = self.wire.0.lock().unwrap();
                        if Recorder::frames(&wire).len() >= frames && wire.last() == Some(&Wire::Flush) {
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(20), done)
                .await
                .expect("written and flushed");
            self.wire.take()
        }
    }

    #[tokio::test]
    async fn a_burst_is_flushed_once_and_a_lone_frame_at_once() {
        let mut writer = Writer::new();
        for stream in 1..=20 {
            writer.data(stream, 200).await;
        }
        let _running = writer.start();
        let wire = writer.written(20).await;
        assert_eq!((Recorder::frames(&wire).len(), Recorder::flushes(&wire)), (20, 1));
        // Alone, a frame does not wait for company.
        writer.data(1, 200).await;
        let wire = writer.written(1).await;
        assert_eq!((Recorder::frames(&wire).len(), Recorder::flushes(&wire)), (1, 1));
    }

    #[tokio::test]
    async fn a_batch_ends_at_its_frame_and_byte_caps() {
        let batches = |wire: &[Wire]| -> Vec<usize> {
            wire.split(|step| *step == Wire::Flush)
                .map(<[Wire]>::len)
                .filter(|&n| n > 0)
                .collect()
        };
        let mut writer = Writer::new();
        for _ in 0..BATCH_FRAMES + 8 {
            writer.data(1, 10).await;
        }
        let _running = writer.start();
        assert_eq!(batches(&writer.written(BATCH_FRAMES + 8).await), [BATCH_FRAMES, 8]);

        let mut writer = Writer::new();
        for _ in 0..5 {
            writer.data(1, 100 * 1024).await;
        }
        let _running = writer.start();
        assert_eq!(batches(&writer.written(5).await), [2, 2, 1], "at most 256 KiB together");

        let mut writer = Writer::new();
        for _ in 0..3 {
            writer.data(1, 512 * 1024).await;
        }
        let _running = writer.start();
        assert_eq!(
            batches(&writer.written(3).await),
            [1, 1, 1],
            "a larger frame goes alone"
        );
    }

    #[tokio::test]
    async fn small_frames_behind_their_own_bulk_keep_no_other_stream_waiting() {
        let mut writer = Writer::new();
        let queue = async {
            for _ in 0..4 {
                writer.data(1, 512 * 1024).await;
            }
            // More than the slots small frames have to themselves, and none
            // can go before the bulk data ahead of them.
            for _ in 0..INTERACTIVE_SLOTS + 10 {
                writer.data(1, 100).await;
            }
            writer.data(2, 200).await;
        };
        tokio::time::timeout(Duration::from_secs(10), queue)
            .await
            .expect("the other stream's frame is queued with nothing written yet");
        assert_eq!(writer.shared.interactive_slots.available_permits(), 0);
        assert_eq!(
            writer.shared.data_slots.available_permits(),
            DATA_SLOTS - 4 - 10 - 1,
            "the rest took the others"
        );
        let _running = writer.start();
        let total = 4 + INTERACTIVE_SLOTS + 10 + 1;
        let frames = Recorder::frames(&writer.written(total).await);
        assert_eq!(frames.len(), total);
        assert_eq!(frames[0].stream(), 2, "it goes before all of the first stream's");
        let first: Vec<usize> = frames[1..]
            .iter()
            .map(|frame| match frame {
                Frame::Data { stream: 1, payload } => payload.len(),
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert!(first[..4].iter().all(|&len| len == 512 * 1024), "whose own order holds");
        assert!(first[4..].iter().all(|&len| len == 100));
        // Every slot went back where it came from.
        assert_eq!(writer.shared.interactive_slots.available_permits(), INTERACTIVE_SLOTS);
        assert_eq!(writer.shared.data_slots.available_permits(), DATA_SLOTS);
    }

    #[tokio::test]
    async fn control_and_small_frames_pass_a_bulk_backlog() {
        let mut writer = Writer::new();
        for _ in 0..8 {
            writer.data(1, 512 * 1024).await;
        }
        writer.data(2, 200).await;
        writer.shared.grant(3, &Arc::new(Grant::default()), 4096);
        writer.shared.pong(99);
        let _running = writer.start();
        let frames = Recorder::frames(&writer.written(11).await);
        assert_eq!(frames.len(), 11);
        assert_eq!(
            frames[0],
            Frame::Window {
                stream: 3,
                credit: 4096
            }
        );
        assert_eq!(frames[1], Frame::Pong { nonce: 99 });
        assert_eq!(frames[2].stream(), 2);
        assert!(frames[3..].iter().all(|frame| frame.stream() == 1));
    }

    #[tokio::test]
    async fn credit_no_longer_owed_sends_nothing() {
        let mut writer = Writer::new();
        let grant = Arc::new(Grant::default());
        writer.shared.grant(3, &grant, 10);
        grant.owed.store(0, Ordering::SeqCst);
        let _running = writer.start();
        let taken = async {
            while grant.queued.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), taken).await.unwrap();
        // A Window granting 0 would be a protocol error; nor is there anything to flush.
        assert_eq!(writer.wire.take(), []);
    }

    #[tokio::test]
    async fn a_slot_is_held_until_its_frame_is_written() {
        const BULK: usize = 16 * 1024 + 1;
        for (len, slots) in [(BULK, DATA_SLOTS), (BULK - 1, INTERACTIVE_SLOTS)] {
            let mut writer = Writer::new();
            let shared = writer.shared.clone();
            let free = || {
                let bulk = shared.data_slots.available_permits();
                let small = shared.interactive_slots.available_permits();
                // The other kind's are never touched.
                if len == BULK {
                    assert_eq!(small, INTERACTIVE_SLOTS);
                    bulk
                } else {
                    assert_eq!(bulk, DATA_SLOTS);
                    small
                }
            };
            for _ in 0..slots {
                writer.data(1, len).await;
            }
            assert_eq!(free(), 0);
            // Sorted into lanes, but not written: still held.
            let (mut rx, stop_rx) = writer.parts.take().unwrap();
            let mut waiting = Scheduler::default();
            waiting.fill(&mut rx);
            assert_eq!(free(), 0);
            for written in 1..=3 {
                let item = waiting.pop(usize::MAX).unwrap();
                assert!(frame_for(item, &shared.pong).is_some());
                assert_eq!(free(), written);
            }
            drop(waiting);
            writer.parts = Some((rx, stop_rx));
            let _running = writer.start();
            writer.data(1, len).await;
            writer.written(1).await;
            assert_eq!(free(), slots);
        }
    }

    /// How a [`Stalling`] sink holds the writer up.
    #[derive(Debug, Clone, Copy)]
    enum Stall {
        /// It takes two messages and no more.
        Feed,
        /// It never flushes.
        Flush,
        /// It takes this long over each message.
        Slow(Duration),
    }

    struct Stalling {
        stall: Stall,
        taken: usize,
        sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    }

    impl futures_util::Sink<Message> for Stalling {
        type Error = WsError;

        fn poll_ready(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), WsError>> {
            match self.stall {
                Stall::Feed if self.taken == 2 => std::task::Poll::Pending,
                Stall::Slow(each) => {
                    let sleep = self.sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep(each)));
                    std::task::ready!(sleep.as_mut().poll(cx));
                    self.sleep = None;
                    std::task::Poll::Ready(Ok(()))
                }
                _ => std::task::Poll::Ready(Ok(())),
            }
        }

        fn start_send(mut self: Pin<&mut Self>, _: Message) -> Result<(), WsError> {
            self.taken += 1;
            Ok(())
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), WsError>> {
            match self.stall {
                Stall::Flush => std::task::Poll::Pending,
                _ => std::task::Poll::Ready(Ok(())),
            }
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), WsError>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn a_batch_that_stalls_ends_the_connection_and_frees_every_slot() {
        // The slow one takes no single message for as long as the limit, but
        // its batch of 32 would take 2.5 s.
        let limit = Duration::from_millis(200);
        for stall in [Stall::Feed, Stall::Flush, Stall::Slow(Duration::from_millis(80))] {
            let mut writer = Writer::new();
            for _ in 0..INTERACTIVE_SLOTS {
                writer.data(1, 10).await;
            }
            for _ in 0..DATA_SLOTS {
                writer.data(2, 20 * 1024).await;
            }
            // And two more senders, waiting for slots until the connection is gone.
            let senders = [10, 20 * 1024].map(|len| {
                let shared = writer.shared.clone();
                tokio::spawn(async move {
                    let payload = Bytes::from(vec![7; len]);
                    let frame = Frame::Data { stream: 3, payload };
                    while shared.send_data(frame.clone()).await.is_ok() {}
                })
            });
            let sink = Stalling {
                stall,
                taken: 0,
                sleep: None,
            };
            let running = writer.start_on(sink, limit);
            for task in [running].into_iter().chain(senders) {
                tokio::time::timeout(Duration::from_secs(20), task)
                    .await
                    .expect("the writer gives up, and whoever waits for it is told")
                    .unwrap();
            }
            let ended = writer.shared.ended.borrow().clone().unwrap();
            assert_eq!(ended.code, 4014, "{stall:?}");
            let shared = &writer.shared;
            assert_eq!(shared.data_slots.available_permits(), DATA_SLOTS, "{stall:?}");
            assert_eq!(
                shared.interactive_slots.available_permits(),
                INTERACTIVE_SLOTS,
                "{stall:?}"
            );
        }
    }

    #[tokio::test]
    async fn stopping_sends_everything_queued_then_closes() {
        let mut writer = Writer::new();
        // More than a batch, with the stream's close last.
        for _ in 0..3 {
            writer.data(1, 512 * 1024).await;
        }
        for _ in 0..BATCH_FRAMES * 2 {
            writer.data(2, 10).await;
        }
        for stream in [1, 2] {
            writer.shared.send(Frame::Close {
                stream,
                code: close::NORMAL,
                reason: String::new(),
            });
        }
        writer.stop.take().unwrap().send(()).unwrap();
        writer.start().await.unwrap();
        let wire = writer.wire.take();
        let frames = Recorder::frames(&wire);
        assert_eq!(frames.len(), 3 + BATCH_FRAMES * 2 + 2);
        for stream in [1, 2] {
            let last = frames.iter().rfind(|frame| frame.stream() == stream).unwrap();
            assert!(
                matches!(last, Frame::Close { .. }),
                "{stream}: its data went before its close"
            );
        }
        assert_eq!(
            wire[wire.len() - 2..],
            [Wire::Message(Message::Close(None)), Wire::Flush]
        );
        let ended = writer.shared.ended.borrow().clone().unwrap();
        assert_eq!(ended.code, close::NORMAL);
    }

    #[tokio::test]
    async fn an_ended_connection_sends_nothing_more_and_closes() {
        let mut writer = Writer::new();
        // Queued data and a stop as well: still none of it goes out.
        writer.data(1, 10).await;
        writer.stop.take().unwrap().send(()).unwrap();
        end(&writer.shared.ended, close::PROTOCOL, "test");
        let running = writer.start();
        running.await.unwrap();
        assert_eq!(writer.wire.take(), [Wire::Message(Message::Close(None)), Wire::Flush]);
    }

    #[tokio::test]
    async fn the_heartbeat_goes_out_under_load() {
        let mut writer = Writer::new();
        writer.ping_every = Duration::from_millis(20);
        let _running = writer.start();
        let mut pings = 0;
        let started = Instant::now();
        // There is always more to send.
        while pings < 3 {
            assert!(started.elapsed() < Duration::from_secs(20), "{pings} pings");
            for _ in 0..BATCH_FRAMES * 2 {
                writer.data(1, 10).await;
            }
            tokio::task::yield_now().await;
            pings += writer
                .wire
                .take()
                .iter()
                .filter(|step| matches!(step, Wire::Message(Message::Ping(_))))
                .count();
        }
    }

    /// A relay's end of a hub's connection, let in with `welcome`'s extra
    /// fields.
    async fn relay_side(listener: tokio::net::TcpListener, hub_id: HubId, extra: String) -> WebSocketStream<TcpStream> {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let challenge = pill_link_protocol::auth::Challenge::random(unix_ms()).message();
        let challenge = serde_json::to_string(&challenge).unwrap();
        ws.send(Message::Text(challenge.into())).await.unwrap();
        assert!(matches!(ws.next().await, Some(Ok(Message::Text(_)))));
        let welcome = format!(
            r#"{{"t":"welcome","v":1,"hub_id":"{hub_id}","replaced":false,"limits":{{"max_frame":524352,"window":8388608,"max_streams":16,"ping_interval_ms":20000,"idle_timeout_ms":60000}}{extra}}}"#
        );
        ws.send(Message::Text(welcome.into())).await.unwrap();
        ws
    }

    async fn connected(extra: &str) -> (HubConnection, WebSocketStream<TcpStream>) {
        connected_with(Arc::new(HubIdentity::generate()), extra, HubOptions::default()).await
    }

    async fn connected_with(
        identity: Arc<HubIdentity>,
        extra: &str,
        options: HubOptions,
    ) -> (HubConnection, WebSocketStream<TcpStream>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = format!("http://{}", listener.local_addr().unwrap());
        let side = tokio::spawn(relay_side(listener, identity.hub_id(), extra.to_owned()));
        let hub = HubConnection::connect_with(&relay, identity, options).await.unwrap();
        (hub, side.await.unwrap())
    }

    #[tokio::test]
    async fn welcome_says_the_region_when_the_relay_does() {
        let oversized = format!(r#","region":"{}""#, "a".repeat(900_000));
        for (extra, region) in [
            ("", None),
            (oversized.as_str(), None),
            (r#","region":"me&r=weur#\r\nX-Evil: 1\u001b[31m""#, None),
            (r#","region":"weur""#, Some("weur")),
            (r#","region":null"#, None),
            // Only for information: never a reason to stay disconnected.
            (r#","region":7"#, None),
        ] {
            let (hub, _relay) = connected(extra).await;
            assert_eq!(hub.welcome().region.as_deref(), region);
            assert_eq!(hub.welcome().limits.max_streams, 16);
        }
    }

    #[tokio::test]
    async fn a_small_frame_overtakes_a_download_the_relay_is_still_reading() {
        const CHUNKS: usize = 64;
        let (mut hub, mut relay) = connected("").await;
        for stream in [1, 2] {
            let open = Frame::Open {
                stream,
                window: 64 * 1024 * 1024,
            };
            relay.send(Message::Binary(open.encode())).await.unwrap();
        }
        let bulk = hub.accept().await.unwrap();
        let small = hub.accept().await.unwrap();
        // 32 MiB: far more than the sockets hold while the relay reads nothing.
        for _ in 0..CHUNKS {
            bulk.tx.send(vec![1; 512 * 1024]).await.unwrap();
        }
        bulk.tx.send(vec![1; 5]).await.unwrap();
        small.tx.send(vec![2; 200]).await.unwrap();
        let (mut before, mut lens) = (None, Vec::new());
        while before.is_none() || lens.len() < CHUNKS + 1 {
            let Some(Ok(Message::Binary(bytes))) = relay.next().await else {
                panic!("the hub went away");
            };
            match Frame::decode(&bytes).unwrap() {
                Frame::Data { stream: 1, payload } => lens.push(payload.len()),
                Frame::Data { stream: 2, .. } => before = Some(lens.len()),
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(before.unwrap() < CHUNKS / 2, "after {before:?} of {CHUNKS} chunks");
        assert_eq!(lens.pop(), Some(5), "the download's own small tail stays last");
        assert!(lens.iter().all(|&len| len == 512 * 1024));
    }

    #[tokio::test]
    async fn downloads_that_take_every_bulk_slot_keep_nothing_small_waiting() {
        const WINDOW: u32 = 64 * 1024 * 1024;
        let identity = Arc::new(HubIdentity::generate());
        let device = pill_link_crypto::Initiator::new(identity.hub_key());
        let options = HubOptions {
            cards: true,
            ..HubOptions::default()
        };
        let (mut hub, mut relay) = connected_with(identity, "", options).await;
        // Three downloads in the 64 KiB chunks Pill's hub sends, to a relay
        // that reads nothing.
        let mut shared = None;
        for stream in 1..=3 {
            let open = Frame::Open { stream, window: WINDOW };
            relay.send(Message::Binary(open.encode())).await.unwrap();
            let tx = hub.accept().await.unwrap().tx;
            let FrameTx::Hub(handle) = &tx else {
                unreachable!("a hub's stream");
            };
            shared = Some(handle.shared.clone());
            tokio::spawn(async move { while tx.send(vec![1; 64 * 1024]).await.is_ok() {} });
        }
        let shared = shared.unwrap();
        let full = async {
            // Every slot taken, and staying so: the sockets take no more either.
            let mut checks = 0;
            while checks < 20 {
                let taken = shared.data_slots.available_permits() == 0;
                checks = if taken { checks + 1 } else { 0 };
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), full)
            .await
            .expect("the bulk slots run out");

        // A handshake, a small message and a card's head are all queued.
        let head = CardRequestHead {
            method: "GET".into(),
            token: "t".into(),
            path: "/".into(),
            query: String::new(),
            origin: "https://relay.example".into(),
            headers: Vec::new(),
        };
        for frame in [
            Frame::Open {
                stream: 4,
                window: WINDOW,
            },
            Frame::Data {
                stream: 4,
                payload: device.hello().into(),
            },
            Frame::CardOpen {
                stream: 5,
                window: WINDOW,
                head: serde_json::to_vec(&head).unwrap().into(),
                body: Bytes::new(),
            },
        ] {
            relay.send(Message::Binary(frame.encode())).await.unwrap();
        }
        let small = async {
            let mut stream = hub.accept().await.unwrap().handshake().await.unwrap();
            stream.send(b"small").await.unwrap();
            let mut card = hub.accept_card().await.unwrap();
            card.reply.head(200, &Default::default()).await.unwrap();
            (stream, card)
        };
        let _open = tokio::time::timeout(Duration::from_secs(20), small)
            .await
            .expect("none of them waits for a bulk slot");
        assert_eq!(shared.data_slots.available_permits(), 0, "which are all still taken");

        // And once the relay reads, they arrive while the downloads go on.
        let arrive = async {
            let (mut device, mut data, mut card) = (Some(device), 0, false);
            while data < 2 || !card {
                let Some(Ok(Message::Binary(bytes))) = relay.next().await else {
                    panic!("the hub went away");
                };
                match Frame::decode(&bytes).unwrap() {
                    Frame::Data { stream: 4, payload } => {
                        // The handshake's reply first, then the message.
                        if let Some(device) = device.take() {
                            assert!(device.finish(&payload).is_ok());
                        }
                        data += 1;
                    }
                    Frame::CardHead { stream: 5, status, .. } => card = status == 200,
                    Frame::Data { stream, .. } => assert!(stream <= 3),
                    other => panic!("unexpected {other:?}"),
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(20), arrive)
            .await
            .expect("they arrive");
    }
}
