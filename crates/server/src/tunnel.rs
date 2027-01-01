//! `/v1/tunnel/{hub_id}`: a device's end of a stream to a hub. Every
//! binary message is one opaque frame, passed on unread.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use pill_link_protocol::frame::data_cost;
use pill_link_protocol::upgrade::{CARRIED_PROTOCOL, CARRIES_HEADER, Carried, read_carried};
use pill_link_protocol::{Frame, HubId, close};
use tokio::sync::{Semaphore, mpsc, watch};

use crate::http::client_ip;
use crate::hub::{PING_BURST, PING_EVERY, tune};
use crate::limit::{ConcurrencyGuard, PingBudget};
use crate::metrics::Metrics;
use crate::relay::{DeviceOut, Grant, HubHandle, HubOut, OpenError, Relay, StreamParts, TunnelGuard, budget_cost};

/// How long a device that sent an oversized frame keeps its socket after
/// the relay's close, so the close is read before the connection resets.
const OVERSIZED_LINGER: Duration = Duration::from_secs(1);

/// Whether a socket error is the WebSocket layer refusing a message over
/// `max_frame` (it stops at the frame's header, before reading the rest).
fn is_oversized(err: &axum::Error) -> bool {
    std::error::Error::source(err)
        .and_then(|inner| inner.downcast_ref::<tungstenite::Error>())
        .is_some_and(|e| matches!(e, tungstenite::Error::Capacity(_)))
}

pub(crate) async fn tunnel(
    State(relay): State<Arc<Relay>>,
    Path(raw): Path<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let Ok(hub_id) = HubId::parse(&raw) else {
        return (StatusCode::BAD_REQUEST, "bad hub id").into_response();
    };
    let ip = client_ip(&relay.config, &headers, peer);
    if !relay.rate_tunnel.check(&ip) {
        Metrics::inc(&relay.metrics.rate_limited_total);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many tunnels opened from this address",
        )
            .into_response();
    }
    // A value that is not text is no subprotocol, nor a hello.
    let offered = headers.get_all(header::SEC_WEBSOCKET_PROTOCOL);
    let hello = match read_carried(offered.iter().map(|v| v.to_str().unwrap_or_default())) {
        Carried::Nothing => None,
        Carried::Hello(hello) => Some(Bytes::from(hello)),
        Carried::Malformed => return (StatusCode::BAD_REQUEST, "bad hello").into_response(),
    };
    if relay.shutting_down() {
        return (StatusCode::SERVICE_UNAVAILABLE, "shutting down").into_response();
    }
    // Checked and counted in one step, so racing upgrades cannot pass the
    // cap together.
    let Some(tunnel_guard) = relay.try_tunnel_guard() else {
        Metrics::inc(&relay.metrics.tunnels_refused_total);
        return (StatusCode::SERVICE_UNAVAILABLE, "relay is full").into_response();
    };
    let Some(ip_guard) = relay.tunnels_per_ip.acquire(ip) else {
        Metrics::inc(&relay.metrics.rate_limited_total);
        return (StatusCode::TOO_MANY_REQUESTS, "too many open tunnels from this address").into_response();
    };
    // No message, whole or in fragments, may be larger than max_frame: the
    // WebSocket layer refuses one at its header, and the relay answers 1009
    // (see `is_oversized`). So a device socket never buffers more than one
    // frame however many there are.
    let max = relay.config.max_frame as usize;
    let mut ws = tune(ws, relay.config.max_frame as usize, 0)
        .max_message_size(max)
        .max_frame_size(max);
    if hello.is_some() {
        ws = ws.protocols([CARRIED_PROTOCOL]);
    }
    let mut response = ws.on_upgrade(move |socket| run(relay, hub_id, ip, socket, hello, ip_guard, tunnel_guard));
    response
        .headers_mut()
        .insert(CARRIES_HEADER, HeaderValue::from_static("1"));
    response
}

fn close_message(code: u16, reason: &str) -> Message {
    Message::Close(Some(CloseFrame {
        code: close::sendable(code),
        reason: close::sanitize_reason(reason).into(),
    }))
}

async fn run(
    relay: Arc<Relay>,
    hub_id: HubId,
    ip: IpAddr,
    socket: WebSocket,
    hello: Option<Bytes>,
    _ip_guard: ConcurrencyGuard,
    _tunnel: TunnelGuard,
) {
    let _connection = relay.connection_guard();
    let limit = relay.config.write_timeout;
    let (mut sink, mut stream) = socket.split();
    let refuse = |code: u16, reason: &'static str| (code, reason);
    let opened = match relay.hub(&hub_id) {
        None => Err(refuse(close::HUB_OFFLINE, "hub offline")),
        // Per address first, so one address flooding a hub's id uses up
        // its own opens and not the hub's for everyone else; then a
        // ceiling over every address, so the hub is not churned without end.
        Some(_) if !relay.rate_stream_open.check(&(hub_id.clone(), ip)) => {
            Metrics::inc(&relay.metrics.rate_limited_total);
            Err(refuse(
                close::LIMIT,
                "too many new streams to this hub from this address",
            ))
        }
        Some(hub) if !hub.open_rate.check(&()) => {
            Metrics::inc(&relay.metrics.rate_limited_total);
            Err(refuse(close::LIMIT, "too many new streams to this hub"))
        }
        Some(hub) => match hub.open_stream(relay.config.max_streams_per_hub, relay.config.window, relay.now_ms()) {
            Ok(parts) => Ok((hub, parts)),
            Err(OpenError::TooMany) => Err(refuse(close::LIMIT, "too many streams to this hub")),
            Err(OpenError::Gone) => Err(refuse(close::HUB_OFFLINE, "hub offline")),
        },
    };
    let (hub, parts) = match opened {
        Ok(opened) => opened,
        Err((code, reason)) => {
            Metrics::inc(&relay.metrics.tunnels_refused_total);
            let _ = tokio::time::timeout(limit, sink.send(close_message(code, reason))).await;
            let _ = tokio::time::timeout(limit, sink.close()).await;
            return;
        }
    };
    Metrics::inc(&relay.metrics.tunnels_total);
    let StreamParts {
        id,
        to_device_tx,
        to_device_rx,
        credit,
        unacked,
        activity,
        grant,
    } = parts;

    let mut writer = tokio::spawn(write_loop(
        relay.clone(),
        hub.clone(),
        id,
        sink,
        to_device_rx,
        unacked,
        activity.clone(),
        grant,
    ));
    let tunnel = Tunnel {
        relay: &relay,
        hub: &hub,
        id,
        to_device: &to_device_tx,
        credit,
        activity,
    };
    let ended = tokio::select! {
        end = tunnel.read_loop(&mut stream, hello) => Ok(end),
        written = &mut writer => Err(written.unwrap_or(WriteEnd::Gone)),
    };
    match ended {
        Ok(ReadEnd::DeviceGone { code }) => {
            if hub.remove_stream(id).is_some() {
                hub.send(Frame::Close {
                    stream: id,
                    code,
                    reason: "device closed".into(),
                });
            }
            let _ = to_device_tx.try_send(DeviceOut::Close(close::NORMAL, String::new()));
            if tokio::time::timeout(Duration::from_secs(1), &mut writer).await.is_err() {
                writer.abort();
            }
        }
        Ok(ReadEnd::Closing) => {
            if tokio::time::timeout(Duration::from_secs(5), &mut writer).await.is_err() {
                writer.abort();
            }
        }
        Ok(ReadEnd::Oversized) => {
            if tokio::time::timeout(Duration::from_secs(5), &mut writer).await.is_err() {
                writer.abort();
            }
            // The rest of the oversized frame is unread, so closing now
            // would reset the connection, and a reset can lose the close the
            // device has not read yet. Hold the socket a moment, reading
            // nothing more (another read would buffer the frame after all).
            let mut shutdown = relay.shutdown_signal();
            tokio::select! {
                _ = tokio::time::sleep(OVERSIZED_LINGER) => {}
                _ = shutdown.changed() => {}
            }
        }
        // The writer ended first: it closed the device, lost it, or the
        // device stopped reading.
        Err(WriteEnd::Closed) => {}
        Err(WriteEnd::Gone) => tunnel.close_both(close::GOING_AWAY, "device gone"),
        Err(WriteEnd::Stalled) => {
            Metrics::inc(&relay.metrics.write_timeouts_total);
            tunnel.close_both(close::IDLE_TIMEOUT, "the device is not reading");
        }
    }
}

enum ReadEnd {
    /// The device closed or vanished.
    DeviceGone { code: u16 },
    /// The relay is closing the stream; the writer sends the close.
    Closing,
    /// As `Closing`, for a frame over `max_frame` the WebSocket layer
    /// stopped reading partway.
    Oversized,
}

/// Why a device's writer stopped.
enum WriteEnd {
    /// It sent a close (or had nothing left to send).
    Closed,
    /// A write failed: the device is gone.
    Gone,
    /// A write took longer than the write timeout.
    Stalled,
}

struct Tunnel<'a> {
    relay: &'a Arc<Relay>,
    hub: &'a Arc<HubHandle>,
    id: u32,
    to_device: &'a mpsc::Sender<DeviceOut>,
    credit: Arc<Semaphore>,
    activity: Arc<AtomicU64>,
}

impl Tunnel<'_> {
    /// Closes the stream on both sides.
    fn close_both(&self, code: u16, reason: &str) {
        if let Some(slot) = self.hub.remove_stream(self.id) {
            slot.credit.close();
            self.hub.send(Frame::Close {
                stream: self.id,
                code,
                reason: reason.to_owned(),
            });
        }
        let _ = self.to_device.try_send(DeviceOut::Close(code, reason.to_owned()));
    }

    fn touch(&self) {
        self.activity.store(self.relay.now_ms(), Ordering::Relaxed);
    }

    fn idle(&self) -> bool {
        let quiet = self
            .relay
            .now_ms()
            .saturating_sub(self.activity.load(Ordering::Relaxed));
        quiet > u64::try_from(self.relay.config.idle_timeout.as_millis()).unwrap_or(u64::MAX)
    }

    /// `hello`: a first frame that came with the upgrade.
    async fn read_loop(&self, stream: &mut SplitStream<WebSocket>, hello: Option<Bytes>) -> ReadEnd {
        let config = &self.relay.config;
        let mut shutdown = self.relay.shutdown_signal();
        // Never over max_frame: no relay announces less than 17 KiB.
        if let Some(hello) = hello
            && !self.forward(hello, &mut shutdown).await
        {
            return ReadEnd::Closing;
        }
        let mut idle_check = tokio::time::interval((config.idle_timeout / 4).max(Duration::from_millis(50)));
        idle_check.tick().await;
        let mut pings = PingBudget::new(PING_BURST, PING_EVERY);
        loop {
            let message = tokio::select! {
                message = stream.next() => message,
                _ = idle_check.tick() => {
                    if self.idle() {
                        Metrics::inc(&self.relay.metrics.idle_closed_total);
                        self.close_both(close::IDLE_TIMEOUT, "idle timeout");
                        return ReadEnd::Closing;
                    }
                    continue;
                }
                _ = shutdown.changed() => {
                    self.close_both(close::GOING_AWAY, "relay shutting down");
                    return ReadEnd::Closing;
                }
            };
            let bytes = match message {
                Some(Ok(Message::Binary(bytes))) => bytes,
                Some(Ok(Message::Text(_))) => {
                    Metrics::inc(&self.relay.metrics.protocol_errors_total);
                    self.close_both(close::UNSUPPORTED_DATA, "binary frames only");
                    return ReadEnd::Closing;
                }
                Some(Ok(Message::Close(frame))) => {
                    let code = frame
                        .map(|f| f.code)
                        .filter(|c| close::is_sendable(*c))
                        .unwrap_or(close::NORMAL);
                    return ReadEnd::DeviceGone { code };
                }
                // A device answering the relay's pings is alive: a quiet
                // feed is not an idle one.
                Some(Ok(Message::Pong(_))) => {
                    self.touch();
                    continue;
                }
                // So is one pinging, within reason.
                Some(Ok(Message::Ping(_))) => {
                    if !pings.allow(Instant::now()) {
                        Metrics::inc(&self.relay.metrics.ping_floods_total);
                        self.close_both(close::LIMIT, "too many pings");
                        return ReadEnd::Closing;
                    }
                    self.touch();
                    continue;
                }
                Some(Err(err)) if is_oversized(&err) => {
                    Metrics::inc(&self.relay.metrics.oversized_frames_total);
                    self.close_both(close::TOO_BIG, "frame larger than max_frame");
                    return ReadEnd::Oversized;
                }
                Some(Err(_)) | None => {
                    return ReadEnd::DeviceGone {
                        code: close::GOING_AWAY,
                    };
                }
            };
            if bytes.is_empty() {
                // Free to send and carrying nothing: not allowed.
                Metrics::inc(&self.relay.metrics.protocol_errors_total);
                self.close_both(close::PROTOCOL, "empty frame");
                return ReadEnd::Closing;
            }
            if bytes.len() > config.max_frame as usize {
                Metrics::inc(&self.relay.metrics.oversized_frames_total);
                self.close_both(close::TOO_BIG, "frame larger than max_frame");
                return ReadEnd::Closing;
            }
            if !self.forward(bytes, &mut shutdown).await {
                return ReadEnd::Closing;
            }
        }
    }

    /// Waits for `wanted`, but no longer than an idle timeout and not past
    /// shutdown. `None` (with the stream closed) when it does not come.
    async fn wait<T>(
        &self,
        wanted: impl Future<Output = Option<T>>,
        deadline: tokio::time::Instant,
        why: &str,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Option<T> {
        tokio::select! {
            got = wanted => got,
            _ = tokio::time::sleep_until(deadline) => {
                Metrics::inc(&self.relay.metrics.idle_closed_total);
                self.close_both(close::IDLE_TIMEOUT, why);
                None
            }
            _ = shutdown.changed() => {
                self.close_both(close::GOING_AWAY, "relay shutting down");
                None
            }
        }
    }

    /// Passes one frame to the hub once it has room. False when the stream
    /// ended while waiting.
    async fn forward(&self, bytes: Bytes, shutdown: &mut watch::Receiver<bool>) -> bool {
        let deadline = tokio::time::Instant::now() + self.relay.config.idle_timeout;
        // The frame is already in memory: charge it to the hub's share and
        // to what the relay may buffer before anything else, so a frame
        // waiting for the hub's credit is counted too. Waiting here holds
        // the device back over TCP. The charge is held through the waits
        // below and into the hub's queue, and goes back if any of them
        // ends the stream.
        let charge = self.relay.charge(self.hub, budget_cost(bytes.len()));
        let Some(charge) = self.wait(charge, deadline, "the relay is busy", shutdown).await else {
            return false;
        };
        // The hub's credit: a frame costs its payload and a flat overhead.
        let cost = u32::try_from(data_cost(bytes.len())).expect("bounded by max_frame");
        let credit = self.credit.acquire_many(cost);
        let Some(permit) = self
            .wait(
                async { credit.await.ok() },
                deadline,
                "the hub is not reading",
                shutdown,
            )
            .await
        else {
            // Closed: the hub side ended the stream and told the device.
            return false;
        };
        permit.forget();
        // Then a place in the hub's queue.
        let slot = self.hub.data_slots.clone().acquire_owned();
        let Some(slot) = self
            .wait(async { slot.await.ok() }, deadline, "the hub is not reading", shutdown)
            .await
        else {
            return false;
        };
        self.touch();
        self.relay.metrics.relayed(bytes.len());
        // Encoded into a buffer of its own: the queue never pins the rest
        // of the device's receive buffer.
        let frame = Frame::Data {
            stream: self.id,
            payload: bytes,
        }
        .encode();
        self.hub
            .send_data(HubOut::Data {
                frame,
                _charge: charge,
                _slot: slot,
            })
            .await
    }
}

/// Sends one message, giving up after `limit`.
async fn send(sink: &mut SplitSink<WebSocket, Message>, limit: Duration, message: Message) -> Result<(), WriteEnd> {
    match tokio::time::timeout(limit, sink.send(message)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(WriteEnd::Gone),
        Err(_) => Err(WriteEnd::Stalled),
    }
}

#[allow(clippy::too_many_arguments)]
async fn write_loop(
    relay: Arc<Relay>,
    hub: Arc<HubHandle>,
    id: u32,
    mut sink: SplitSink<WebSocket, Message>,
    mut rx: mpsc::Receiver<DeviceOut>,
    unacked: Arc<AtomicU64>,
    activity: Arc<AtomicU64>,
    grant: Arc<Grant>,
) -> WriteEnd {
    let limit = relay.config.write_timeout;
    let mut ping = tokio::time::interval(relay.config.ping_interval);
    ping.tick().await;
    let end = loop {
        tokio::select! {
            item = rx.recv() => match item {
                Some(DeviceOut::Data(bytes, charge)) => {
                    let cost = data_cost(bytes.len());
                    if let Err(end) = send(&mut sink, limit, Message::Binary(bytes)).await {
                        break end;
                    }
                    drop(charge);
                    unacked.fetch_sub(cost, Ordering::SeqCst);
                    activity.store(relay.now_ms(), Ordering::Relaxed);
                    // Written: the hub may send as much again.
                    hub.grant(id, &grant, cost);
                }
                Some(DeviceOut::Close(code, reason)) => {
                    break match send(&mut sink, limit, close_message(code, &reason)).await {
                        Err(WriteEnd::Stalled) => WriteEnd::Stalled,
                        _ => WriteEnd::Closed,
                    };
                }
                // Never queued for a tunnel (the hub's reader refuses it).
                Some(DeviceOut::CardHead(..)) => {
                    let _ = send(&mut sink, limit, close_message(close::PROTOCOL, "unexpected card head")).await;
                    break WriteEnd::Closed;
                }
                None => break WriteEnd::Closed,
            },
            _ = ping.tick() => {
                if let Err(end) = send(&mut sink, limit, Message::Ping(Bytes::new())).await {
                    break end;
                }
            }
        }
    };
    // A device that stalled a write has had its write timeout: a close would
    // only wait as long again behind what it never read, holding its slot and
    // its buffer share. Its connection is dropped instead.
    if !matches!(end, WriteEnd::Stalled) {
        let _ = tokio::time::timeout(limit, sink.close()).await;
    }
    end
}
