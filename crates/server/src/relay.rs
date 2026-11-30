//! The relay's routing table: which hubs are connected, and the streams
//! open to each. All of it lives in memory; nothing is written down.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use pill_link_protocol::{AuthPolicy, Frame, HubId};
use tokio::sync::{Notify, Semaphore, mpsc, watch};

use crate::config::{Config, Rate};
use crate::limit::{ConcurrencyLimiter, RateLimiter};
use crate::metrics::Metrics;

/// What the relay sends a hub's writer.
#[derive(Debug)]
pub(crate) enum HubOut {
    Frame(Frame),
    /// Say `bye` with this code and reason, then close.
    Bye(u16, String),
    /// Close without a word (the hub is gone already).
    Stop,
}

/// What the relay sends a device's writer.
#[derive(Debug)]
pub(crate) enum DeviceOut {
    Data(Bytes),
    Close(u16, String),
}

/// A stream between a device and a hub, as the hub's side of the relay
/// sees it.
pub(crate) struct StreamSlot {
    pub to_device: mpsc::UnboundedSender<DeviceOut>,
    /// Credit the device side has toward the hub.
    pub credit: Arc<Semaphore>,
    /// Bytes the hub sent that are not yet written to the device.
    pub unacked: Arc<AtomicU64>,
    /// When the stream last carried data, in ms since the relay started.
    pub activity: Arc<AtomicU64>,
}

/// A connected hub.
pub(crate) struct HubHandle {
    pub hub_id: HubId,
    pub generation: u64,
    pub out: mpsc::UnboundedSender<HubOut>,
    pub streams: Mutex<HashMap<u32, StreamSlot>>,
    next_stream: AtomicU32,
    pub kill: watch::Sender<Option<(u16, String)>>,
    pub open_rate: RateLimiter<()>,
}

/// Why a stream could not be opened.
pub(crate) enum OpenError {
    TooMany,
    Gone,
}

/// The parts of a new stream its tunnel task keeps.
pub(crate) struct StreamParts {
    pub id: u32,
    pub to_device_tx: mpsc::UnboundedSender<DeviceOut>,
    pub to_device_rx: mpsc::UnboundedReceiver<DeviceOut>,
    pub credit: Arc<Semaphore>,
    pub unacked: Arc<AtomicU64>,
    pub activity: Arc<AtomicU64>,
}

impl HubHandle {
    pub fn new(hub_id: HubId, generation: u64, out: mpsc::UnboundedSender<HubOut>, stream_rate: Rate) -> Arc<Self> {
        Arc::new(Self {
            hub_id,
            generation,
            out,
            streams: Mutex::new(HashMap::new()),
            next_stream: AtomicU32::new(1),
            kill: watch::channel(None).0,
            open_rate: RateLimiter::new(stream_rate, 1),
        })
    }

    pub fn send(&self, frame: Frame) {
        let _ = self.out.send(HubOut::Frame(frame));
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
        let (to_device_tx, to_device_rx) = mpsc::unbounded_channel();
        let parts = StreamParts {
            id,
            to_device_tx: to_device_tx.clone(),
            to_device_rx,
            credit: Arc::new(Semaphore::new(window as usize)),
            unacked: Arc::new(AtomicU64::new(0)),
            activity: Arc::new(AtomicU64::new(now_ms)),
        };
        streams.insert(
            id,
            StreamSlot {
                to_device: to_device_tx,
                credit: parts.credit.clone(),
                unacked: parts.unacked.clone(),
                activity: parts.activity.clone(),
            },
        );
        self.send(Frame::Open { stream: id, window });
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
            let _ = slot.to_device.send(DeviceOut::Close(code, reason.to_owned()));
            slot.credit.close();
        }
    }

    pub fn stream_count(&self) -> usize {
        self.streams.lock().expect("streams lock").len()
    }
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
    hubs: Mutex<HashMap<HubId, Arc<HubHandle>>>,
    generation: AtomicU64,
    started: Instant,
    tunnels_open: AtomicUsize,
    pub(crate) rate_tunnel: RateLimiter<IpAddr>,
    pub(crate) rate_hub_connect: RateLimiter<IpAddr>,
    pub(crate) rate_hub_takeover: RateLimiter<HubId>,
    pub(crate) rate_status: RateLimiter<IpAddr>,
    pub(crate) tunnels_per_ip: Arc<ConcurrencyLimiter>,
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

impl Relay {
    /// A relay with `config`.
    pub fn new(config: Config) -> Arc<Self> {
        const KEYS: usize = 100_000;
        Arc::new(Self {
            auth_policy: AuthPolicy {
                max_skew: config.auth_max_skew,
                ..AuthPolicy::default()
            },
            metrics: Metrics::default(),
            hubs: Mutex::new(HashMap::new()),
            generation: AtomicU64::new(1),
            started: Instant::now(),
            tunnels_open: AtomicUsize::new(0),
            rate_tunnel: RateLimiter::new(config.rate_tunnel, KEYS),
            rate_hub_connect: RateLimiter::new(config.rate_hub_connect, KEYS),
            rate_hub_takeover: RateLimiter::new(config.rate_hub_takeover, KEYS),
            rate_status: RateLimiter::new(config.rate_status, KEYS),
            tunnels_per_ip: ConcurrencyLimiter::new(config.max_tunnels_per_ip),
            shutdown: watch::channel(false).0,
            connections: AtomicUsize::new(0),
            drained: Notify::new(),
            config,
        })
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
                old.kill(
                    pill_link_protocol::close::REPLACED,
                    "replaced by a newer connection of this hub",
                );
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

    /// Device tunnels open now.
    pub fn tunnels_open(&self) -> usize {
        self.tunnels_open.load(Ordering::SeqCst)
    }

    pub(crate) fn tunnel_guard(self: &Arc<Self>) -> TunnelGuard {
        self.tunnels_open.fetch_add(1, Ordering::SeqCst);
        TunnelGuard(self.clone())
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
