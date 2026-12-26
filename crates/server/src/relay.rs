//! The relay's routing table: which hubs are connected, and the streams
//! open to each. All of it lives in memory; nothing is written down.
//!
//! # What the relay buffers
//!
//! Every byte the relay holds for a peer is in one of two queues, and both
//! are bounded:
//!
//! - **To a hub** (one queue per hub): data from devices. A frame read from
//!   a device is charged to the hub's own buffer share and the relay-wide
//!   budget first, then waits for the hub's credit on that stream and a
//!   slot ([`HUB_DATA_SLOTS`] per hub). Control frames (opens, closes,
//!   window grants, the pong) ride on top; window grants and the pong are
//!   coalesced, so there are at most a few per stream. A hub that lets that
//!   queue fill is dropped (4029).
//! - **To a device** (one queue per stream): data from the hub, which the
//!   hub may only send within the credit the relay granted it (the window),
//!   each frame charged to the hub's share and the relay-wide budget. When
//!   either is spent the stream is closed (4029) rather than the relay
//!   growing.
//!
//! Both charge each frame exactly its credit cost ([`data_cost`]: the
//! payload and a flat 128 bytes for its header, allocation and queue
//! entry), so a stream holds no more memory than its window however small
//! its frames, and one hub can never hold more than `max_buffer_per_hub`
//! of the relay's `buffer_budget`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use pill_link_protocol::frame::data_cost;
use pill_link_protocol::mcp::MAX_MCP_UPLOADS_PER_ADDRESS;
use pill_link_protocol::{AuthPolicy, Frame, HubId, close};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};

use crate::config::{Config, Rate};
use crate::limit::{CardGuard, ConcurrencyLimiter, RateLimiter};
use crate::metrics::Metrics;

/// Data frames queued to one hub at once; device readers wait beyond this.
pub(crate) const HUB_DATA_SLOTS: usize = 1024;
/// How many times the per-address stream-open rate one hub takes from all
/// addresses together.
pub(crate) const HUB_OPEN_CEILING: u32 = 10;

/// What the budget charges for a data frame with `payload_len` bytes: its
/// credit cost, so credit and budget count the same bytes.
pub(crate) fn budget_cost(payload_len: usize) -> u32 {
    u32::try_from(data_cost(payload_len)).unwrap_or(u32::MAX)
}

/// The stream-open rate one hub takes from every address together.
pub(crate) fn hub_open_ceiling(rate: Rate) -> Rate {
    Rate::new(
        rate.per_minute.saturating_mul(HUB_OPEN_CEILING),
        rate.burst.saturating_mul(HUB_OPEN_CEILING),
    )
}

/// A queued frame's share of what the relay may buffer: from its hub's own
/// share and from the relay-wide budget. Both go back when it is dropped
/// (written, or thrown away with its queue).
pub(crate) struct BudgetCharge {
    _hub: OwnedSemaphorePermit,
    _relay: OwnedSemaphorePermit,
}

/// Credit owed to a peer, sent as one `Window` however many frames it
/// covers. At most one is queued per stream.
#[derive(Default)]
pub(crate) struct Grant {
    pub owed: AtomicU64,
    pub queued: AtomicBool,
}

/// The answer to a hub's latest ping. At most one is queued.
#[derive(Default)]
pub(crate) struct PongSlot {
    pub nonce: AtomicU64,
    pub queued: AtomicBool,
}

/// What the relay queues for a hub's writer.
pub(crate) enum HubOut {
    /// A control frame: a stream opened or closed.
    Frame(Frame),
    /// An encoded data frame, holding its share of the buffer budget and a
    /// slot in the hub's queue until written.
    Data {
        frame: Bytes,
        _charge: BudgetCharge,
        _slot: OwnedSemaphorePermit,
    },
    /// A card request (`CardOpen`, encoded), holding its share of the card
    /// budget until written: it may be far larger than a data frame.
    Card { frame: Bytes, _charge: BudgetCharge },
    /// Whatever credit the stream owes the hub by the time it is written.
    Window(u32, Arc<Grant>),
    /// The answer to the hub's latest ping.
    Pong,
}

/// What the relay queues for a device's writer.
pub(crate) enum DeviceOut {
    /// Data from the hub, holding its share of the buffer budget.
    Data(Bytes, BudgetCharge),
    Close(u16, String),
    /// A card's answer head from the hub (only ever on a card stream): its
    /// status and JSON.
    CardHead(u16, Bytes),
}

/// A stream between a device and a hub, as the hub's side of the relay
/// sees it.
pub(crate) struct StreamSlot {
    pub to_device: mpsc::Sender<DeviceOut>,
    /// Credit the device side has toward the hub.
    pub credit: Arc<Semaphore>,
    /// Credit the hub used that is not yet written to the device.
    pub unacked: Arc<AtomicU64>,
    /// When the stream last carried data, in ms since the relay started.
    pub activity: Arc<AtomicU64>,
    /// A card's stream (answered with `CardHead`), not a device tunnel.
    pub card: bool,
    /// The credit each side may have in flight on it: the relay's `window`,
    /// or a download's larger one.
    pub window: u64,
}

/// A connected hub.
pub(crate) struct HubHandle {
    pub hub_id: HubId,
    pub generation: u64,
    out: mpsc::Sender<HubOut>,
    pub data_slots: Arc<Semaphore>,
    /// This hub's share of the relay's buffer budget, in both directions.
    pub budget: Arc<Semaphore>,
    pub pong: Arc<PongSlot>,
    pub streams: Mutex<HashMap<u32, StreamSlot>>,
    next_stream: AtomicU32,
    pub kill: watch::Sender<Option<(u16, String)>>,
    /// New streams to this hub from every address together (the
    /// per-address rate is [`Relay::rate_stream_open`]).
    pub open_rate: RateLimiter<()>,
    /// Set when the hub let its queue fill up.
    pub overflowed: AtomicBool,
    /// Whether the hub dialed with `?cards=1`: only then is it sent cards.
    pub cards: AtomicBool,
    /// Whether the hub dialed with `?downloads=1`: only then is it sent
    /// downloads (on card streams, apart from `cards`).
    pub downloads: AtomicBool,
    /// Whether the hub dialed with `?mcp=1`: only then is it sent MCP
    /// requests (on card streams, apart from `cards`).
    pub mcp: AtomicBool,
    /// This hub's cards' share of the card budget, apart from `budget`.
    pub card_budget: Arc<Semaphore>,
    /// Cards open to this hub now.
    pub cards_open: AtomicUsize,
    /// The windows of the downloads among them, added up
    /// ([`crate::download::WindowShare`]).
    pub download_windows: AtomicUsize,
    /// Of those, the MCP requests whose bodies are still on their way to it.
    pub mcp_uploads: AtomicUsize,
    /// And how many of those each address has.
    pub mcp_uploads_per_ip: Arc<ConcurrencyLimiter>,
}

/// Why a stream could not be opened.
pub(crate) enum OpenError {
    TooMany,
    Gone,
}

/// The parts of a new stream its tunnel task keeps.
pub(crate) struct StreamParts {
    pub id: u32,
    pub to_device_tx: mpsc::Sender<DeviceOut>,
    pub to_device_rx: mpsc::Receiver<DeviceOut>,
    pub credit: Arc<Semaphore>,
    pub unacked: Arc<AtomicU64>,
    pub activity: Arc<AtomicU64>,
    /// Credit the relay owes the hub for data written to the device.
    pub grant: Arc<Grant>,
}

impl HubHandle {
    /// A hub handle and the receiving end of its queue. `stream_rate` is
    /// the per-address stream-open rate; the hub takes
    /// [`HUB_OPEN_CEILING`] times that from all addresses together.
    pub fn new(
        hub_id: HubId,
        generation: u64,
        max_streams: u32,
        stream_rate: Rate,
        max_buffer: usize,
        max_card_buffer: usize,
    ) -> (Arc<Self>, mpsc::Receiver<HubOut>) {
        // Room for every data slot, plus an open, a close and a window for
        // each stream and the pong: control frames never have to wait.
        let control = 3 * max_streams as usize + 16;
        let (out, rx) = mpsc::channel(HUB_DATA_SLOTS + control);
        let handle = Arc::new(Self {
            hub_id,
            generation,
            out,
            data_slots: Arc::new(Semaphore::new(HUB_DATA_SLOTS)),
            budget: Arc::new(Semaphore::new(max_buffer)),
            pong: Arc::new(PongSlot::default()),
            streams: Mutex::new(HashMap::new()),
            next_stream: AtomicU32::new(1),
            kill: watch::channel(None).0,
            open_rate: RateLimiter::new(hub_open_ceiling(stream_rate), 1),
            overflowed: AtomicBool::new(false),
            cards: AtomicBool::new(false),
            downloads: AtomicBool::new(false),
            mcp: AtomicBool::new(false),
            card_budget: Arc::new(Semaphore::new(max_card_buffer)),
            cards_open: AtomicUsize::new(0),
            download_windows: AtomicUsize::new(0),
            mcp_uploads: AtomicUsize::new(0),
            mcp_uploads_per_ip: ConcurrencyLimiter::new(MAX_MCP_UPLOADS_PER_ADDRESS),
        });
        (handle, rx)
    }

    /// Queues a control item. A full queue means the hub stopped reading:
    /// it is dropped.
    fn control(&self, item: HubOut) {
        if let Err(TrySendError::Full(_)) = self.out.try_send(item) {
            self.overflowed.store(true, Ordering::SeqCst);
            self.kill(close::LIMIT, "the hub is not reading");
        }
    }

    /// Queues a control frame.
    pub fn send(&self, frame: Frame) {
        self.control(HubOut::Frame(frame));
    }

    /// Queues an encoded data frame that holds its budget and slot.
    pub async fn send_data(&self, item: HubOut) -> bool {
        self.out.send(item).await.is_ok()
    }

    /// Owes the hub `credit` more on `stream`.
    pub fn grant(&self, stream: u32, grant: &Arc<Grant>, credit: u64) {
        grant.owed.fetch_add(credit, Ordering::SeqCst);
        if !grant.queued.swap(true, Ordering::SeqCst) {
            self.control(HubOut::Window(stream, grant.clone()));
        }
    }

    /// Answers a ping; however many come, one pong waits.
    pub fn pong(&self, nonce: u64) {
        self.pong.nonce.store(nonce, Ordering::SeqCst);
        if !self.pong.queued.swap(true, Ordering::SeqCst) {
            self.control(HubOut::Pong);
        }
    }

    /// Tells the hub's connection to end.
    pub fn kill(&self, code: u16, reason: &str) {
        self.kill.send_if_modified(|slot| {
            if slot.is_none() {
                *slot = Some((code, reason.to_owned()));
                true
            } else {
                false
            }
        });
    }

    /// Opens a stream to the hub and tells it so.
    pub fn open_stream(&self, max_streams: u32, window: u32, now_ms: u64) -> Result<StreamParts, OpenError> {
        self.open_with(max_streams, window, now_ms, None)
    }

    /// Opens a card's stream to the hub, sending it the request
    /// (`CardOpen`: its JSON head and body), which holds `charge` (its
    /// share of the card budget) until written.
    pub fn open_card(
        &self,
        max_streams: u32,
        window: u32,
        now_ms: u64,
        head: Bytes,
        body: Bytes,
        charge: BudgetCharge,
    ) -> Result<StreamParts, OpenError> {
        self.open_with(max_streams, window, now_ms, Some((head, body, charge)))
    }

    fn open_with(
        &self,
        max_streams: u32,
        window: u32,
        now_ms: u64,
        card: Option<(Bytes, Bytes, BudgetCharge)>,
    ) -> Result<StreamParts, OpenError> {
        let mut streams = self.streams.lock().expect("streams lock");
        if self.kill.borrow().is_some() || self.out.is_closed() {
            return Err(OpenError::Gone);
        }
        if streams.len() >= max_streams as usize {
            return Err(OpenError::TooMany);
        }
        let id = loop {
            let id = self.next_stream.fetch_add(1, Ordering::Relaxed);
            if id != 0 && !streams.contains_key(&id) {
                break id;
            }
        };
        // Every frame the hub may have in flight costs at least
        // data_cost(1), so this many entries hold a whole window, and a
        // close (and a card's head) always fit on top.
        let capacity = (u64::from(window) / data_cost(1)) as usize + 4;
        let (to_device_tx, to_device_rx) = mpsc::channel(capacity);
        let parts = StreamParts {
            id,
            to_device_tx: to_device_tx.clone(),
            to_device_rx,
            credit: Arc::new(Semaphore::new(window as usize)),
            unacked: Arc::new(AtomicU64::new(0)),
            activity: Arc::new(AtomicU64::new(now_ms)),
            grant: Arc::new(Grant::default()),
        };
        streams.insert(
            id,
            StreamSlot {
                to_device: to_device_tx,
                credit: parts.credit.clone(),
                unacked: parts.unacked.clone(),
                activity: parts.activity.clone(),
                card: card.is_some(),
                window: u64::from(window),
            },
        );
        match card {
            None => self.send(Frame::Open { stream: id, window }),
            Some((head, body, charge)) => {
                let frame = Frame::CardOpen {
                    stream: id,
                    window,
                    head,
                    body,
                }
                .encode();
                self.control(HubOut::Card { frame, _charge: charge });
            }
        }
        Ok(parts)
    }

    /// Takes a stream out of the table, if it is still there.
    pub fn remove_stream(&self, id: u32) -> Option<StreamSlot> {
        self.streams.lock().expect("streams lock").remove(&id)
    }

    /// Closes every stream, telling each device why.
    pub fn close_all(&self, code: u16, reason: &str) {
        let streams: Vec<StreamSlot> = self
            .streams
            .lock()
            .expect("streams lock")
            .drain()
            .map(|(_, s)| s)
            .collect();
        for slot in streams {
            close_device(&slot, code, reason);
        }
    }

    pub fn stream_count(&self) -> usize {
        self.streams.lock().expect("streams lock").len()
    }
}

/// Tells a stream's device writer to close, after what is queued. The
/// queue always has room for it (see [`HubHandle::open_stream`]); the
/// credit is closed so the device's reader stops waiting either way.
pub(crate) fn close_device(slot: &StreamSlot, code: u16, reason: &str) {
    let _ = slot.to_device.try_send(DeviceOut::Close(code, reason.to_owned()));
    slot.credit.close();
}

/// Why a hub could not be registered.
pub(crate) enum RegisterError {
    Full,
}

/// The relay's shared state.
pub struct Relay {
    pub(crate) config: Config,
    pub(crate) metrics: Metrics,
    pub(crate) auth_policy: AuthPolicy,
    /// The origin hubs sign into their proof.
    pub(crate) origin: String,
    /// Bytes queued for peers, over every connection.
    pub(crate) budget: Arc<Semaphore>,
    hubs: Mutex<HashMap<HubId, Arc<HubHandle>>>,
    generation: AtomicU64,
    started: Instant,
    tunnels_open: AtomicUsize,
    pending_auth: AtomicUsize,
    pub(crate) rate_tunnel: RateLimiter<IpAddr>,
    pub(crate) rate_hub_connect: RateLimiter<IpAddr>,
    pub(crate) rate_hub_takeover: RateLimiter<HubId>,
    pub(crate) rate_status: RateLimiter<IpAddr>,
    pub(crate) rate_pair: RateLimiter<IpAddr>,
    pub(crate) rate_secret: RateLimiter<IpAddr>,
    /// Card requests from one address, before the hub id is read.
    pub(crate) rate_card: RateLimiter<IpAddr>,
    /// MCP requests from one address, before the hub id is read, and from
    /// one address to one hub.
    pub(crate) rate_mcp_address: RateLimiter<IpAddr>,
    pub(crate) rate_mcp: RateLimiter<(HubId, IpAddr)>,
    /// Card passwords: lockouts per card and address, and per card.
    pub(crate) card_guard: CardGuard,
    /// Bytes held for cards over every hub, apart from `budget`.
    pub(crate) card_budget: Arc<Semaphore>,
    /// New streams to one hub from one address (its [`ip_key`]), so a
    /// flood from one address cannot use up a hub's opens for everyone.
    ///
    /// [`ip_key`]: crate::limit::ip_key
    pub(crate) rate_stream_open: RateLimiter<(HubId, IpAddr)>,
    /// Pushes from one address, and (after the signature) from one hub.
    pub(crate) rate_push: RateLimiter<IpAddr>,
    pub(crate) rate_push_hub: RateLimiter<HubId>,
    /// Pushes from one address by hubs not connected here.
    pub(crate) rate_push_unconnected: RateLimiter<IpAddr>,
    /// Who delivers pushes: the configured dispatcher, or one that answers
    /// 503 `push_not_configured`.
    pub(crate) push: std::sync::Arc<dyn crate::push::PushDispatcher>,
    pub(crate) tunnels_per_ip: Arc<ConcurrencyLimiter>,
    pub(crate) hubs_per_ip: Arc<ConcurrencyLimiter>,
    /// TCP connections per peer address, counted at accept.
    pub(crate) connections_per_ip: Arc<ConcurrencyLimiter>,
    shutdown: watch::Sender<bool>,
    connections: AtomicUsize,
    drained: Notify,
}

/// Counts an open WebSocket until dropped, so shutdown can wait for them.
pub(crate) struct ConnectionGuard(Arc<Relay>);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        if self.0.connections.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.drained.notify_waiters();
        }
    }
}

/// Counts an open device tunnel until dropped.
pub(crate) struct TunnelGuard(Arc<Relay>);

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        self.0.tunnels_open.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Counts a hub socket that has not proved its key yet, until dropped.
pub(crate) struct PendingAuthGuard(Arc<Relay>);

impl Drop for PendingAuthGuard {
    fn drop(&mut self) {
        self.0.pending_auth.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Adds one to `counter` unless it is at `max`, in one step, so racing
/// callers can never take it past `max`.
fn take_one(counter: &AtomicUsize, max: usize) -> bool {
    let mut n = counter.load(Ordering::SeqCst);
    loop {
        if n >= max {
            return false;
        }
        match counter.compare_exchange_weak(n, n + 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(now) => n = now,
        }
    }
}

impl Relay {
    /// A relay with `config`, listening on `config.listen`.
    pub fn new(config: Config) -> Arc<Self> {
        let listen = config.listen;
        Self::bound(config, listen)
    }

    /// A relay with `config` whose listener is bound to `bound` (which
    /// names the origin of a loopback relay with no public URL).
    pub(crate) fn bound(config: Config, bound: SocketAddr) -> Arc<Self> {
        const KEYS: usize = 100_000;
        Arc::new(Self {
            auth_policy: AuthPolicy {
                max_skew: config.auth_max_skew,
                ..AuthPolicy::default()
            },
            origin: config.auth_origin(bound),
            budget: Arc::new(Semaphore::new(config.buffer_budget)),
            metrics: Metrics::default(),
            hubs: Mutex::new(HashMap::new()),
            generation: AtomicU64::new(1),
            started: Instant::now(),
            tunnels_open: AtomicUsize::new(0),
            pending_auth: AtomicUsize::new(0),
            rate_tunnel: RateLimiter::new(config.rate_tunnel, KEYS),
            rate_hub_connect: RateLimiter::new(config.rate_hub_connect, KEYS),
            rate_hub_takeover: RateLimiter::new(config.rate_hub_takeover, KEYS),
            rate_status: RateLimiter::new(config.rate_status, KEYS),
            rate_pair: RateLimiter::new(config.rate_pair, KEYS),
            rate_secret: RateLimiter::new(config.rate_secret, KEYS),
            rate_card: RateLimiter::new(config.rate_card, KEYS),
            rate_mcp_address: RateLimiter::new(config.rate_mcp_address, KEYS),
            rate_mcp: RateLimiter::new(config.rate_mcp, KEYS),
            card_guard: CardGuard::default(),
            card_budget: Arc::new(Semaphore::new(config.card_buffer_budget)),
            rate_stream_open: RateLimiter::new(config.rate_stream_open, KEYS),
            rate_push: RateLimiter::new(config.rate_push, KEYS),
            rate_push_hub: RateLimiter::new(config.rate_push, KEYS),
            rate_push_unconnected: RateLimiter::new(config.rate_push_unconnected, KEYS),
            push: config
                .push
                .clone()
                .unwrap_or_else(|| Arc::new(crate::push::NotConfigured) as Arc<dyn crate::push::PushDispatcher>),
            tunnels_per_ip: ConcurrencyLimiter::new(config.max_tunnels_per_ip),
            hubs_per_ip: ConcurrencyLimiter::new(config.max_hubs_per_ip),
            connections_per_ip: ConcurrencyLimiter::new(config.max_connections_per_ip),
            shutdown: watch::channel(false).0,
            connections: AtomicUsize::new(0),
            drained: Notify::new(),
            config,
        })
    }

    /// The origin hubs must sign into their proof of key.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Milliseconds since the relay started (a clock that never goes back).
    pub(crate) fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub(crate) fn next_generation(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::Relaxed)
    }

    /// Puts `handle` in the table, replacing (and ending) an older
    /// connection of the same hub. Answers whether it replaced one.
    pub(crate) fn register(&self, handle: Arc<HubHandle>) -> Result<bool, RegisterError> {
        let mut hubs = self.hubs.lock().expect("hubs lock");
        if !hubs.contains_key(&handle.hub_id) && hubs.len() >= self.config.max_hubs {
            return Err(RegisterError::Full);
        }
        let old = hubs.insert(handle.hub_id.clone(), handle);
        drop(hubs);
        Ok(match old {
            Some(old) => {
                old.kill(close::REPLACED, "replaced by a newer connection of this hub");
                true
            }
            None => false,
        })
    }

    /// Takes a hub out of the table, if `generation` is still the one in it.
    pub(crate) fn unregister(&self, hub_id: &HubId, generation: u64) {
        let mut hubs = self.hubs.lock().expect("hubs lock");
        if hubs.get(hub_id).is_some_and(|h| h.generation == generation) {
            hubs.remove(hub_id);
        }
    }

    pub(crate) fn hub(&self, hub_id: &HubId) -> Option<Arc<HubHandle>> {
        self.hubs.lock().expect("hubs lock").get(hub_id).cloned()
    }

    /// Hubs connected now.
    pub fn hubs_online(&self) -> usize {
        self.hubs.lock().expect("hubs lock").len()
    }

    /// Cards open now, over every hub.
    pub fn cards_open(&self) -> usize {
        let hubs = self.hubs.lock().expect("hubs lock");
        hubs.values().map(|h| h.cards_open.load(Ordering::SeqCst)).sum()
    }

    /// Bytes held for cards now, as the card budget counts them (apart from
    /// [`buffered_bytes`](Self::buffered_bytes)).
    pub fn card_buffered_bytes(&self) -> usize {
        self.config
            .card_buffer_budget
            .saturating_sub(self.card_budget.available_permits())
    }

    /// Device tunnels open now.
    pub fn tunnels_open(&self) -> usize {
        self.tunnels_open.load(Ordering::SeqCst)
    }

    /// Hub sockets waiting to prove their key now.
    pub fn pending_auth(&self) -> usize {
        self.pending_auth.load(Ordering::SeqCst)
    }

    /// Bytes queued for hubs and devices now, as the budget counts them.
    pub fn buffered_bytes(&self) -> usize {
        self.config
            .buffer_budget
            .saturating_sub(self.budget.available_permits())
    }

    /// Charges a frame of `cost` to `hub`'s share and then to the
    /// relay-wide budget, without waiting. `None` (and nothing charged)
    /// when either is spent. The hub's share is tried first, so a hub over
    /// its own share never touches the relay-wide budget.
    pub(crate) fn try_charge(&self, hub: &HubHandle, cost: u32) -> Option<BudgetCharge> {
        let hub_share = hub.budget.clone().try_acquire_many_owned(cost).ok()?;
        let relay = self.budget.clone().try_acquire_many_owned(cost).ok()?;
        Some(BudgetCharge {
            _hub: hub_share,
            _relay: relay,
        })
    }

    /// [`try_charge`](Self::try_charge) from the card budget: `hub`'s
    /// cards' share, then the one for every hub's cards. Never touches what
    /// tunnels may hold.
    pub(crate) fn try_charge_card(&self, hub: &HubHandle, cost: u32) -> Option<BudgetCharge> {
        let hub_share = hub.card_budget.clone().try_acquire_many_owned(cost).ok()?;
        let relay = self.card_budget.clone().try_acquire_many_owned(cost).ok()?;
        Some(BudgetCharge {
            _hub: hub_share,
            _relay: relay,
        })
    }

    /// Charges a frame of `cost` to `hub`'s share and then to the
    /// relay-wide budget, waiting for room. `None` when the hub has gone.
    /// Nothing that frees either waits on this, so it cannot deadlock:
    /// both are given back as queues drain, and window grants never wait.
    pub(crate) async fn charge(&self, hub: &HubHandle, cost: u32) -> Option<BudgetCharge> {
        let hub_share = hub.budget.clone().acquire_many_owned(cost).await.ok()?;
        let relay = self.budget.clone().acquire_many_owned(cost).await.ok()?;
        Some(BudgetCharge {
            _hub: hub_share,
            _relay: relay,
        })
    }

    /// [`charge`](Self::charge) from the card budget, as
    /// [`try_charge_card`](Self::try_charge_card).
    pub(crate) async fn charge_card(&self, hub: &HubHandle, cost: u32) -> Option<BudgetCharge> {
        let hub_share = hub.card_budget.clone().acquire_many_owned(cost).await.ok()?;
        let relay = self.card_budget.clone().acquire_many_owned(cost).await.ok()?;
        Some(BudgetCharge {
            _hub: hub_share,
            _relay: relay,
        })
    }

    /// Counts a new tunnel, unless `max_tunnels` are open.
    pub(crate) fn try_tunnel_guard(self: &Arc<Self>) -> Option<TunnelGuard> {
        take_one(&self.tunnels_open, self.config.max_tunnels).then(|| TunnelGuard(self.clone()))
    }

    /// Counts a hub socket waiting to authenticate, unless
    /// `max_pending_auth` are.
    pub(crate) fn try_pending_auth(self: &Arc<Self>) -> Option<PendingAuthGuard> {
        take_one(&self.pending_auth, self.config.max_pending_auth).then(|| PendingAuthGuard(self.clone()))
    }

    pub(crate) fn connection_guard(self: &Arc<Self>) -> ConnectionGuard {
        self.connections.fetch_add(1, Ordering::SeqCst);
        ConnectionGuard(self.clone())
    }

    /// A receiver that turns true when shutdown begins.
    pub(crate) fn shutdown_signal(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    pub(crate) fn shutting_down(&self) -> bool {
        *self.shutdown.borrow()
    }

    /// Tells every connection to close.
    pub fn begin_shutdown(&self) {
        self.shutdown.send_replace(true);
    }

    /// Waits until every WebSocket has closed, or `grace` passes.
    pub async fn drain(&self, grace: Duration) {
        let wait = async {
            loop {
                let notified = self.drained.notified();
                if self.connections.load(Ordering::SeqCst) == 0 {
                    return;
                }
                notified.await;
            }
        };
        if tokio::time::timeout(grace, wait).await.is_err() {
            tracing::warn!(open = self.connections.load(Ordering::SeqCst), "shutdown grace ran out");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_are_taken_atomically() {
        // Many threads racing for the last slots never take more.
        let counter = Arc::new(AtomicUsize::new(0));
        let taken = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let counter = counter.clone();
                let taken = taken.clone();
                std::thread::spawn(move || {
                    for _ in 0..1000 {
                        if take_one(&counter, 100) {
                            taken.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(counter.load(Ordering::SeqCst), 100);
        assert_eq!(taken.load(Ordering::SeqCst), 100);
    }

    #[test]
    fn tunnel_guards_respect_the_cap() {
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            max_tunnels: 2,
            ..Config::default()
        };
        let relay = Relay::new(config);
        let a = relay.try_tunnel_guard().unwrap();
        let _b = relay.try_tunnel_guard().unwrap();
        assert!(relay.try_tunnel_guard().is_none());
        drop(a);
        assert!(relay.try_tunnel_guard().is_some());
    }

    #[test]
    fn the_hub_queue_never_grows_past_its_capacity() {
        // A hub that reads nothing: control frames fill the queue, and the
        // first one that does not fit drops the hub instead of growing.
        let id = HubId::parse(&"a".repeat(32)).unwrap();
        let (hub, _rx) = HubHandle::new(id, 1, 4, Rate::UNLIMITED, 1 << 20, 1 << 20);
        let mut kill = hub.kill.subscribe();
        for n in 0..(HUB_DATA_SLOTS + 3 * 4 + 16) {
            hub.send(Frame::Close {
                stream: n as u32 + 1,
                code: 1000,
                reason: String::new(),
            });
        }
        assert!(kill.borrow_and_update().is_none());
        hub.send(Frame::Close {
            stream: 1,
            code: 1000,
            reason: String::new(),
        });
        assert_eq!(kill.borrow().as_ref().map(|k| k.0), Some(close::LIMIT));
        assert!(hub.overflowed.load(Ordering::SeqCst));
    }

    #[test]
    fn pongs_and_grants_are_coalesced() {
        let id = HubId::parse(&"b".repeat(32)).unwrap();
        let (hub, mut rx) = HubHandle::new(id, 1, 4, Rate::UNLIMITED, 1 << 20, 1 << 20);
        for nonce in 0..10_000 {
            hub.pong(nonce);
        }
        let grant = Arc::new(Grant::default());
        for _ in 0..10_000 {
            hub.grant(7, &grant, 6);
        }
        let mut queued = Vec::new();
        while let Ok(item) = rx.try_recv() {
            queued.push(item);
        }
        assert_eq!(queued.len(), 2, "one pong and one window");
        assert_eq!(hub.pong.nonce.load(Ordering::SeqCst), 9_999);
        assert_eq!(grant.owed.load(Ordering::SeqCst), 60_000);
        assert!(hub.kill.borrow().is_none());
    }

    #[test]
    fn credit_and_budget_count_the_same_bytes() {
        // No amplification: a one-byte frame costs the budget exactly what
        // it costs in credit, so a window of tiny frames holds a window of
        // budget, not twelve.
        for len in [1usize, 17, 1000, 17_408] {
            assert_eq!(u64::from(budget_cost(len)), data_cost(len));
        }
    }

    #[test]
    fn a_charge_takes_the_hubs_share_and_the_relays_and_gives_both_back() {
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            ..Config::default()
        };
        let relay = Relay::new(config);
        let id = HubId::parse(&"e".repeat(32)).unwrap();
        let (hub, _rx) = HubHandle::new(id, 1, 4, Rate::UNLIMITED, 1000, 1 << 20);
        let a = relay.try_charge(&hub, 600).unwrap();
        assert_eq!(relay.buffered_bytes(), 600);
        assert_eq!(hub.budget.available_permits(), 400);
        // Over the hub's share: refused, and the relay-wide budget is not
        // touched.
        assert!(relay.try_charge(&hub, 600).is_none());
        assert_eq!(relay.buffered_bytes(), 600);
        assert_eq!(hub.budget.available_permits(), 400);
        drop(a);
        assert_eq!(relay.buffered_bytes(), 0);
        assert_eq!(hub.budget.available_permits(), 1000);
    }

    #[test]
    fn a_hubs_opens_have_a_ceiling_over_every_address() {
        assert_eq!(hub_open_ceiling(Rate::new(600, 120)), Rate::new(6000, 1200));
        assert_eq!(hub_open_ceiling(Rate::UNLIMITED), Rate::UNLIMITED);
    }
}
