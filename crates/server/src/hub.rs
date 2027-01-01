//! `/v1/hub/connect/{hub_id}` (and the legacy `/v1/hub/connect`): a hub
//! proves its key and carries its streams.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use pill_link_protocol::card::MAX_CARD_OPEN_FRAME;
use pill_link_protocol::frame::{HEADER_LEN, data_cost};
use pill_link_protocol::{Challenge, Frame, HubId, HubKey, HubMessage, PROTOCOL_VERSION, RelayMessage, close, unix_ms};
use rand_core::{OsRng, RngCore};
use tokio::sync::{mpsc, oneshot};

use crate::http::client_ip;
use crate::limit::PingBudget;
use crate::metrics::Metrics;
use crate::relay::{DeviceOut, HubHandle, HubOut, PendingAuthGuard, PongSlot, RegisterError, Relay, budget_cost};

/// Text messages before `welcome` are small; this bounds them.
const MAX_AUTH_MESSAGE: usize = 4096;
/// Pings a hub may send at once (protocol and WebSocket pings together).
pub(crate) const PING_BURST: u32 = 10;
/// And one more this often after that.
pub(crate) const PING_EVERY: Duration = Duration::from_secs(1);

/// Socket buffers: small reads, and a write buffer that holds two of the
/// largest frames, plus `largest_other` (a frame larger than `max_frame`
/// that may be written too). tungstenite refuses outright any single
/// message past it (`WriteBufferFull`), which would end the connection.
pub(crate) fn tune(ws: WebSocketUpgrade, max_frame: usize, largest_other: usize) -> WebSocketUpgrade {
    ws.read_buffer_size(8 * 1024)
        .write_buffer_size(0)
        .max_write_buffer_size(write_buffer(max_frame, largest_other))
}

/// The most a socket's write buffer may hold: see [`tune`]. 14 bytes is the
/// largest WebSocket frame header.
pub(crate) fn write_buffer(max_frame: usize, largest_other: usize) -> usize {
    2 * (max_frame + HEADER_LEN) + 4096 + largest_other + 14
}

/// `/v1/hub/connect`: the legacy path, for hubs that do not name their id.
pub(crate) async fn connect(
    State(relay): State<Arc<Relay>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    upgrade(relay, peer, &headers, ws, None, Takes::from_query(query.as_deref()))
}

/// What a hub's connect query opts in to: cards (`cards=1`), downloads
/// (`downloads=1`) and MCP requests (`mcp=1`), each on its own.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Takes {
    cards: bool,
    downloads: bool,
    mcp: bool,
}

impl Takes {
    fn from_query(query: Option<&str>) -> Self {
        let has = |flag: &str| query.is_some_and(|q| q.split('&').any(|pair| pair == flag));
        Self {
            cards: has(pill_link_protocol::card::CARDS_QUERY),
            downloads: has(pill_link_protocol::download::DOWNLOADS_QUERY),
            mcp: has(pill_link_protocol::mcp::MCP_QUERY),
        }
    }
}

/// `/v1/hub/connect/{hub_id}`: the hub names its id up front (so a relay
/// can route it before reading a byte), and must then prove the key that id
/// is derived from.
pub(crate) async fn connect_as(
    State(relay): State<Arc<Relay>>,
    Path(raw): Path<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let Ok(hub_id) = HubId::parse(&raw) else {
        return (StatusCode::BAD_REQUEST, "bad hub id").into_response();
    };
    upgrade(
        relay,
        peer,
        &headers,
        ws,
        Some(hub_id),
        Takes::from_query(query.as_deref()),
    )
}

fn upgrade(
    relay: Arc<Relay>,
    peer: SocketAddr,
    headers: &HeaderMap,
    ws: WebSocketUpgrade,
    expected: Option<HubId>,
    takes: Takes,
) -> Response {
    let ip = client_ip(&relay.config, headers, peer);
    if !relay.rate_hub_connect.check(&ip) {
        Metrics::inc(&relay.metrics.rate_limited_total);
        return (StatusCode::TOO_MANY_REQUESTS, "too many hub connection attempts").into_response();
    }
    if relay.shutting_down() {
        return (StatusCode::SERVICE_UNAVAILABLE, "shutting down").into_response();
    }
    let Some(pending) = relay.try_pending_auth() else {
        Metrics::inc(&relay.metrics.hubs_refused_total);
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "too many hubs authenticating; try again",
        )
            .into_response();
    };
    let max = relay.config.max_frame as usize + HEADER_LEN;
    // A hub may be sent a CardOpen, larger than max_frame.
    tune(ws, relay.config.max_frame as usize, MAX_CARD_OPEN_FRAME)
        .max_message_size(max)
        .max_frame_size(max)
        .on_upgrade(move |socket| run(relay, socket, ip, pending, expected, takes))
}

async fn bye(socket: &mut WebSocket, limit: Duration, code: u16, reason: &str) {
    let text = serde_json::to_string(&RelayMessage::Bye {
        code,
        reason: reason.to_owned(),
    })
    .unwrap_or_default();
    let _ = tokio::time::timeout(limit, socket.send(Message::Text(text.into()))).await;
    let close = Message::Close(Some(CloseFrame {
        code: close::sendable(code),
        reason: close::sanitize_reason(reason).into(),
    }));
    let _ = tokio::time::timeout(limit, socket.send(close)).await;
}

async fn authenticate(
    relay: &Relay,
    socket: &mut WebSocket,
    expected: Option<&HubId>,
) -> Result<HubKey, (u16, String)> {
    let mut challenge = Challenge::random(unix_ms());
    let text = serde_json::to_string(&challenge.message()).map_err(|e| (close::INTERNAL, e.to_string()))?;
    socket
        .send(Message::Text(text.into()))
        .await
        .map_err(|_| (1006, String::new()))?;
    let answer = loop {
        match socket.recv().await {
            Some(Ok(Message::Text(text))) => break text,
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return Err((1006, String::new())),
            Some(Ok(Message::Binary(_))) => return Err((close::PROTOCOL, "expected auth".into())),
        }
    };
    if answer.as_str().len() > MAX_AUTH_MESSAGE {
        return Err((close::PROTOCOL, "auth message too large".into()));
    }
    let HubMessage::Auth(auth) =
        serde_json::from_str::<HubMessage>(answer.as_str()).map_err(|_| (close::PROTOCOL, "expected auth".into()))?;
    let key = challenge
        .verify(&auth, &relay.origin, unix_ms(), &relay.auth_policy)
        .map_err(|err| (close::AUTH_FAILED, err.to_string()))?;
    // A proof for one key cannot register under another hub's id.
    if expected.is_some_and(|id| key.hub_id() != *id) {
        return Err((close::AUTH_FAILED, "the key is not the hub id in the path".into()));
    }
    Ok(key)
}

async fn run(
    relay: Arc<Relay>,
    mut socket: WebSocket,
    ip: IpAddr,
    pending: PendingAuthGuard,
    expected: Option<HubId>,
    takes: Takes,
) {
    let _connection = relay.connection_guard();
    let limit = relay.config.write_timeout;
    // The whole exchange, writes included, is bounded by the auth timeout.
    let auth = authenticate(&relay, &mut socket, expected.as_ref());
    let key = match tokio::time::timeout(relay.config.auth_timeout, auth).await {
        Ok(Ok(key)) => key,
        Ok(Err((code, reason))) => {
            drop(pending);
            if code == close::AUTH_FAILED {
                Metrics::inc(&relay.metrics.hub_auth_failures_total);
                tracing::debug!(%reason, "hub auth refused");
            }
            if code != 1006 {
                bye(&mut socket, limit, code, &reason).await;
            }
            return;
        }
        Err(_) => {
            drop(pending);
            Metrics::inc(&relay.metrics.hub_auth_failures_total);
            bye(&mut socket, limit, close::AUTH_FAILED, "no answer to the challenge").await;
            return;
        }
    };
    drop(pending);
    let hub_id = key.hub_id();
    if !relay.rate_hub_takeover.check(&hub_id) {
        Metrics::inc(&relay.metrics.rate_limited_total);
        bye(
            &mut socket,
            limit,
            close::LIMIT,
            "this hub reconnects too often; wait a minute",
        )
        .await;
        return;
    }
    let Some(_ip_guard) = relay.hubs_per_ip.acquire(ip) else {
        Metrics::inc(&relay.metrics.hubs_refused_total);
        bye(&mut socket, limit, close::LIMIT, "too many hubs from this address").await;
        return;
    };
    if relay.shutting_down() {
        bye(&mut socket, limit, close::GOING_AWAY, "relay shutting down").await;
        return;
    }

    let generation = relay.next_generation();
    let (handle, out_rx) = HubHandle::new(
        hub_id.clone(),
        generation,
        relay.config.max_streams_per_hub,
        relay.config.rate_stream_open,
        relay.config.max_buffer_per_hub,
        relay.config.card_buffer_per_hub,
    );
    handle.cards.store(takes.cards, Ordering::SeqCst);
    handle.downloads.store(takes.downloads, Ordering::SeqCst);
    handle.mcp.store(takes.mcp, Ordering::SeqCst);
    let replaced = match relay.register(handle.clone()) {
        Ok(replaced) => replaced,
        Err(RegisterError::Full) => {
            Metrics::inc(&relay.metrics.hubs_refused_total);
            bye(&mut socket, limit, close::LIMIT, "relay is full").await;
            return;
        }
    };
    Metrics::inc(&relay.metrics.hub_connections_total);
    if replaced {
        Metrics::inc(&relay.metrics.hub_takeovers_total);
    }
    let welcome = RelayMessage::Welcome {
        v: PROTOCOL_VERSION,
        hub_id: hub_id.clone(),
        replaced,
        limits: relay.config.limits(),
    };
    let text = serde_json::to_string(&welcome).unwrap_or_default();
    let sent = tokio::time::timeout(limit, socket.send(Message::Text(text.into()))).await;
    if !matches!(sent, Ok(Ok(()))) {
        relay.unregister(&hub_id, generation);
        handle.close_all(close::HUB_GONE, "hub disconnected");
        return;
    }
    tracing::info!(hub = hub_id.short(), replaced, "hub online");

    let (sink, stream) = socket.split();
    let (end_tx, end_rx) = oneshot::channel();
    let writer = tokio::spawn(write_loop(
        relay.clone(),
        handle.clone(),
        sink,
        out_rx,
        end_rx,
        handle.pong.clone(),
    ));
    let (code, reason) = read_loop(&relay, &handle, stream).await;

    relay.unregister(&hub_id, generation);
    // Devices waiting for a place in this hub's queue, or for room in its
    // buffer share, stop waiting.
    handle.data_slots.close();
    handle.budget.close();
    handle.card_budget.close();
    if handle.overflowed.load(Ordering::SeqCst) {
        Metrics::inc(&relay.metrics.queue_overflows_total);
    }
    let _ = end_tx.send((code, reason));
    let streams = handle.stream_count();
    if code == close::GOING_AWAY {
        handle.close_all(close::GOING_AWAY, "relay shutting down");
    } else {
        handle.close_all(close::HUB_GONE, "hub disconnected");
    }
    let mut writer = writer;
    if tokio::time::timeout(Duration::from_secs(5), &mut writer).await.is_err() {
        writer.abort();
    }
    tracing::info!(hub = hub_id.short(), code, streams, "hub offline");
}

/// Sends one message, giving up after `limit`: `Err(true)` when it timed
/// out, `Err(false)` when the write failed.
async fn send(sink: &mut SplitSink<WebSocket, Message>, message: Message, limit: Duration) -> Result<(), bool> {
    match tokio::time::timeout(limit, sink.send(message)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(false),
        Err(_) => Err(true),
    }
}

async fn write_loop(
    relay: Arc<Relay>,
    handle: Arc<HubHandle>,
    mut sink: SplitSink<WebSocket, Message>,
    mut out: mpsc::Receiver<HubOut>,
    mut end: oneshot::Receiver<(u16, String)>,
    pong: Arc<PongSlot>,
) {
    let limit = relay.config.write_timeout;
    let mut tick = tokio::time::interval(relay.config.ping_interval);
    tick.tick().await;
    let timed_out = loop {
        let message = tokio::select! {
            ended = &mut end => {
                let mut sent = Ok(());
                if let Ok((code, reason)) = ended
                    && code != 1006
                {
                    let text = serde_json::to_string(&RelayMessage::Bye { code, reason: reason.clone() }).unwrap_or_default();
                    sent = send(&mut sink, Message::Text(text.into()), limit).await;
                    if sent.is_ok() {
                        let frame = CloseFrame { code: close::sendable(code), reason: close::sanitize_reason(&reason).into() };
                        sent = send(&mut sink, Message::Close(Some(frame)), limit).await;
                    }
                }
                break sent == Err(true);
            }
            item = out.recv() => match item {
                // The budget and slot permits go when the frame is written.
                Some(HubOut::Data { frame: bytes, _charge, _slot }) => {
                    match send(&mut sink, Message::Binary(bytes), limit).await {
                        Ok(()) => continue,
                        Err(timed_out) => {
                            stalled(&relay, &handle, timed_out);
                            break timed_out;
                        }
                    }
                }
                Some(HubOut::Frame(frame)) => Message::Binary(frame.encode()),
                // Its card budget share goes when it is written.
                Some(HubOut::Card { frame, _charge }) => {
                    match send(&mut sink, Message::Binary(frame), limit).await {
                        Ok(()) => continue,
                        Err(timed_out) => {
                            stalled(&relay, &handle, timed_out);
                            break timed_out;
                        }
                    }
                }
                Some(HubOut::Window(stream, grant)) => {
                    grant.queued.store(false, Ordering::SeqCst);
                    let owed = grant.owed.swap(0, Ordering::SeqCst);
                    if owed == 0 {
                        continue;
                    }
                    let credit = u32::try_from(owed).unwrap_or(u32::MAX);
                    Message::Binary(Frame::Window { stream, credit }.encode())
                }
                Some(HubOut::Pong) => {
                    pong.queued.store(false, Ordering::SeqCst);
                    Message::Binary(Frame::Pong { nonce: pong.nonce.load(Ordering::SeqCst) }.encode())
                }
                None => break false,
            },
            _ = tick.tick() => Message::Binary(Frame::Ping { nonce: OsRng.next_u64() }.encode()),
        };
        if let Err(timed_out) = send(&mut sink, message, limit).await {
            stalled(&relay, &handle, timed_out);
            break timed_out;
        }
    };
    // A hub that stalled a write has had its write timeout: a close would
    // only wait as long again behind what it never read, holding its socket
    // and its queue's buffer share. Its connection is dropped instead.
    if !timed_out {
        let _ = tokio::time::timeout(limit, sink.close()).await;
    }
}

/// The writer could not write: end the hub's connection.
fn stalled(relay: &Relay, handle: &HubHandle, timed_out: bool) {
    if timed_out {
        Metrics::inc(&relay.metrics.write_timeouts_total);
        handle.kill(close::HEARTBEAT_TIMEOUT, "the hub is not reading");
    } else {
        handle.kill(1006, "");
    }
}

/// Reads the hub's frames until its connection ends; answers why.
async fn read_loop(
    relay: &Arc<Relay>,
    handle: &Arc<HubHandle>,
    mut stream: futures_util::stream::SplitStream<WebSocket>,
) -> (u16, String) {
    let silence = relay.config.ping_interval * 3;
    let mut kill = handle.kill.subscribe();
    let mut shutdown = relay.shutdown_signal();
    let mut pings = PingBudget::new(PING_BURST, PING_EVERY);
    loop {
        let message = tokio::select! {
            message = tokio::time::timeout(silence, stream.next()) => message,
            _ = kill.changed() => {
                let (code, reason) = kill.borrow().clone().unwrap_or((close::NORMAL, String::new()));
                return (code, reason);
            }
            _ = shutdown.changed() => return (close::GOING_AWAY, "relay shutting down".into()),
        };
        let message = match message {
            Err(_) => return (close::HEARTBEAT_TIMEOUT, "no heartbeat".into()),
            Ok(None) | Ok(Some(Err(_))) => return (1006, String::new()),
            Ok(Some(Ok(message))) => message,
        };
        match message {
            Message::Binary(bytes) => {
                let frame = match Frame::decode(&bytes) {
                    Ok(frame) => frame,
                    Err(err) => {
                        Metrics::inc(&relay.metrics.protocol_errors_total);
                        return (close::PROTOCOL, err.to_string());
                    }
                };
                if matches!(frame, Frame::Ping { .. }) && !pings.allow(Instant::now()) {
                    Metrics::inc(&relay.metrics.ping_floods_total);
                    return (close::LIMIT, "too many pings".into());
                }
                if let Err(why) = on_frame(relay, handle, frame) {
                    Metrics::inc(&relay.metrics.protocol_errors_total);
                    return (close::PROTOCOL, why.into());
                }
            }
            Message::Close(_) => return (close::NORMAL, String::new()),
            Message::Text(_) => {
                Metrics::inc(&relay.metrics.protocol_errors_total);
                return (close::PROTOCOL, "unexpected text frame".into());
            }
            // The WebSocket layer answers these itself, one pong at a time;
            // they count against the same budget. A hub's heartbeat is one
            // of these (an RFC 6455 ping, so a relay in a hibernating
            // Durable Object is never woken by it): like any message it
            // restarts the silence timeout above.
            Message::Ping(_) => {
                if !pings.allow(Instant::now()) {
                    Metrics::inc(&relay.metrics.ping_floods_total);
                    return (close::LIMIT, "too many pings".into());
                }
            }
            Message::Pong(_) => {}
        }
    }
}

/// Ends one stream for breaking its window, telling both sides.
fn stream_violation(relay: &Relay, handle: &HubHandle, stream: u32, code: u16, why: &str) {
    if code == close::PROTOCOL {
        Metrics::inc(&relay.metrics.protocol_errors_total);
    }
    if let Some(slot) = handle.remove_stream(stream) {
        crate::relay::close_device(&slot, code, why);
    }
    handle.send(Frame::Close {
        stream,
        code,
        reason: why.to_owned(),
    });
}

fn on_frame(relay: &Arc<Relay>, handle: &Arc<HubHandle>, frame: Frame) -> Result<(), &'static str> {
    match frame {
        Frame::Data { stream, payload } => {
            if payload.len() > relay.config.max_frame as usize {
                Metrics::inc(&relay.metrics.oversized_frames_total);
                return Err("frame larger than max_frame");
            }
            data_to_device(relay, handle, stream, payload);
            Ok(())
        }
        Frame::Close { stream, code, reason } => {
            if let Some(slot) = handle.remove_stream(stream) {
                crate::relay::close_device(&slot, close::sendable(code), &close::sanitize_reason(&reason));
            }
            Ok(())
        }
        Frame::Window { stream, credit } => {
            let streams = handle.streams.lock().expect("streams lock");
            let Some(slot) = streams.get(&stream) else {
                return Ok(());
            };
            if slot.credit.available_permits() as u64 + u64::from(credit) > slot.window {
                drop(streams);
                stream_violation(relay, handle, stream, close::PROTOCOL, "credit beyond the window");
                return Ok(());
            }
            slot.credit.add_permits(credit as usize);
            slot.activity.store(relay.now_ms(), Ordering::Relaxed);
            Ok(())
        }
        Frame::Ping { nonce } => {
            handle.pong(nonce);
            Ok(())
        }
        Frame::Pong { .. } => Ok(()),
        Frame::Open { .. } | Frame::CardOpen { .. } => Err("a hub does not open streams"),
        Frame::CardHead { stream, status, head } => {
            let streams = handle.streams.lock().expect("streams lock");
            let Some(slot) = streams.get(&stream) else {
                return Ok(());
            };
            if !slot.card {
                drop(streams);
                stream_violation(relay, handle, stream, close::PROTOCOL, "a card head on a tunnel");
                return Ok(());
            }
            slot.activity.store(relay.now_ms(), Ordering::Relaxed);
            // A copy, so the queue never pins the hub's receive buffer. The
            // queue keeps room for it on top of a window (`open_with`); a
            // second head is the card's to refuse.
            let head = Bytes::copy_from_slice(&head);
            if let Err(mpsc::error::TrySendError::Full(_)) = slot.to_device.try_send(DeviceOut::CardHead(status, head))
            {
                drop(streams);
                stream_violation(relay, handle, stream, close::PROTOCOL, "card head beyond the window");
            }
            Ok(())
        }
    }
}

/// Data from the hub on `stream`, within that stream's own window (a
/// download's is larger than the relay's `window`).
fn data_to_device(relay: &Relay, handle: &HubHandle, stream: u32, payload: Bytes) {
    let streams = handle.streams.lock().expect("streams lock");
    let Some(slot) = streams.get(&stream) else { return };
    let cost = data_cost(payload.len());
    let unacked = slot.unacked.fetch_add(cost, Ordering::SeqCst) + cost;
    if unacked > slot.window {
        drop(streams);
        stream_violation(relay, handle, stream, close::PROTOCOL, "data beyond the window");
        return;
    }
    // Never waits: the hub's reader must not stall. The hub's own share is
    // tried first, so a hub over it never touches the relay-wide budget.
    // A card's body is charged to the card budget, never the tunnels': a
    // caller leaving it unread can never shed a tunnel.
    let card = slot.card;
    let charge = if card {
        relay.try_charge_card(handle, budget_cost(payload.len()))
    } else {
        relay.try_charge(handle, budget_cost(payload.len()))
    };
    let Some(charge) = charge else {
        // Every stream is within its window, but together they hold all
        // this hub (or the relay) may buffer: shed this one rather than grow.
        drop(streams);
        Metrics::inc(&relay.metrics.buffer_full_total);
        let why = if card { "card buffer full" } else { "relay buffer full" };
        stream_violation(relay, handle, stream, close::LIMIT, why);
        return;
    };
    slot.activity.store(relay.now_ms(), Ordering::Relaxed);
    relay.metrics.relayed(payload.len());
    // A copy of exactly this frame, so the queue never pins the rest of
    // the hub's receive buffer.
    let payload = Bytes::copy_from_slice(&payload);
    match slot.to_device.try_send(DeviceOut::Data(payload, charge)) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            // Cannot happen within the window (the queue holds a window of
            // the smallest frames); treated as a violation all the same.
            drop(streams);
            stream_violation(relay, handle, stream, close::PROTOCOL, "data beyond the window");
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hubs_opt_in_to_cards_by_query() {
        let cards = |q: Option<&str>| Takes::from_query(q).cards;
        assert!(cards(Some("cards=1")));
        assert!(cards(Some("x=2&cards=1")));
        assert!(!cards(Some("cards=0")));
        assert!(!cards(Some("cards=10")));
        assert!(!cards(None));
    }

    #[test]
    fn hubs_opt_in_to_cards_downloads_and_mcp_apart() {
        let takes = |q: Option<&str>| Takes::from_query(q);
        assert_eq!(
            takes(Some("downloads=1")),
            Takes {
                cards: false,
                downloads: true,
                mcp: false
            }
        );
        assert_eq!(
            takes(Some("cards=1&downloads=1")),
            Takes {
                cards: true,
                downloads: true,
                mcp: false
            }
        );
        assert_eq!(
            takes(Some("downloads=1&cards=1")),
            Takes {
                cards: true,
                downloads: true,
                mcp: false
            }
        );
        assert_eq!(
            takes(Some("cards=1")),
            Takes {
                cards: true,
                downloads: false,
                mcp: false
            }
        );
        for off in ["downloads=0", "downloads=10", "downloads", "xdownloads=1", ""] {
            assert!(!takes(Some(off)).downloads, "{off}");
        }
        assert_eq!(takes(None), Takes::default());
        for on in ["mcp=1", "cards=1&mcp=1&downloads=1", "x=2&mcp=1"] {
            assert!(takes(Some(on)).mcp, "{on}");
        }
        for off in ["mcp=0", "mcp=10", "mcp", "xmcp=1", "cards=1&downloads=1", ""] {
            assert!(!takes(Some(off)).mcp, "{off}");
        }
        assert_eq!(
            takes(Some("mcp=1")),
            Takes {
                mcp: true,
                ..Takes::default()
            }
        );
    }
    use crate::config::{Config, Rate};
    use pill_link_protocol::HubId;

    #[test]
    fn the_buffer_budget_caps_every_stream_together() {
        // Four streams, each well within its window, together want more
        // than the relay may buffer: the ones past the budget are closed,
        // and the relay never holds more than the budget.
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            buffer_budget: 100_000,
            ..Config::default()
        };
        let relay = Relay::new(config);
        let (hub, _out) = HubHandle::new(
            HubId::parse(&"c".repeat(32)).unwrap(),
            1,
            16,
            Rate::UNLIMITED,
            1 << 20,
            1 << 20,
        );
        let mut streams: Vec<_> = (0..4)
            .map(|_| match hub.open_stream(16, relay.config.window, 0) {
                Ok(parts) => parts,
                Err(_) => panic!("stream opens"),
            })
            .collect();
        let payload = Bytes::from(vec![1u8; 20_000]);
        for parts in &streams {
            for _ in 0..2 {
                data_to_device(&relay, &hub, parts.id, payload.clone());
                assert!(relay.buffered_bytes() <= 100_000);
            }
        }
        // Two frames each for the first two streams fit (4 x 20,128 bytes);
        // the next two streams were shed.
        assert_eq!(relay.buffered_bytes(), 4 * budget_cost(20_000) as usize);
        assert_eq!(relay.metrics.buffer_full_total.load(Ordering::Relaxed), 2);
        let mut data = Vec::new();
        for (n, parts) in streams.iter_mut().enumerate() {
            let mut frames = 0;
            let mut closed = None;
            while let Ok(item) = parts.to_device_rx.try_recv() {
                match item {
                    DeviceOut::Data(bytes, charge) => {
                        frames += 1;
                        data.push((bytes, charge));
                    }
                    DeviceOut::Close(code, _) => closed = Some(code),
                    DeviceOut::CardHead(..) => panic!("a tunnel gets no card head"),
                }
            }
            if n < 2 {
                assert_eq!((frames, closed), (2, None), "stream {n}");
            } else {
                assert_eq!((frames, closed), (0, Some(close::LIMIT)), "stream {n}");
            }
        }
        // Written out: the budget is free again.
        drop(data);
        assert_eq!(relay.buffered_bytes(), 0);
    }

    #[test]
    fn data_past_the_window_is_a_violation_even_in_small_frames() {
        // Credit counts a flat overhead too: a hub sending one-byte frames
        // runs out after window / 129 of them, not window.
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            ..Config::default()
        };
        let relay = Relay::new(config);
        let window = u64::from(relay.config.window);
        let (hub, _out) = HubHandle::new(
            HubId::parse(&"d".repeat(32)).unwrap(),
            1,
            16,
            Rate::UNLIMITED,
            1 << 20,
            1 << 20,
        );
        let Ok(mut parts) = hub.open_stream(16, relay.config.window, 0) else {
            panic!("stream opens")
        };
        let fits = window / data_cost(1);
        for _ in 0..fits + 1 {
            data_to_device(&relay, &hub, parts.id, Bytes::from_static(b"x"));
        }
        let mut frames = 0u64;
        let mut closed = None;
        while let Ok(item) = parts.to_device_rx.try_recv() {
            match item {
                DeviceOut::Data(..) => frames += 1,
                DeviceOut::Close(code, _) => closed = Some(code),
                DeviceOut::CardHead(..) => panic!("a tunnel gets no card head"),
            }
        }
        assert_eq!(frames, fits);
        assert_eq!(closed, Some(close::PROTOCOL));
    }

    #[test]
    fn a_stream_is_held_to_its_own_window_not_the_relays() {
        // A download's window is larger than the relay's: the hub may fill
        // it, and not a byte more.
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            ..Config::default()
        };
        let relay = Relay::new(config);
        let wide = 4 * relay.config.window;
        let (hub, _out) = HubHandle::new(
            HubId::parse(&"w".repeat(32)).unwrap(),
            1,
            16,
            Rate::UNLIMITED,
            1 << 20,
            2 << 20,
        );
        let charge = relay.try_charge_card(&hub, 1).expect("room for a tiny request");
        let Ok(mut parts) = hub.open_card(16, wide, 0, Bytes::new(), Bytes::new(), charge) else {
            panic!("card opens")
        };
        let payload = Bytes::from(vec![1u8; 16_000]);
        let fits = u64::from(wide) / data_cost(payload.len());
        assert!(fits * data_cost(payload.len()) > u64::from(relay.config.window));
        for _ in 0..fits {
            data_to_device(&relay, &hub, parts.id, payload.clone());
        }
        let (frames, closed) = take(&mut parts);
        assert_eq!(
            (frames.len() as u64, closed),
            (fits, None),
            "past the relay's window, within its own"
        );
        drop(frames);
        data_to_device(&relay, &hub, parts.id, payload.clone());
        let (_, closed) = take(&mut parts);
        assert_eq!(closed, Some(close::PROTOCOL), "past its own window");
    }

    /// Takes whatever is queued to a device, keeping the frames (and their
    /// charges) alive: (frames, close code).
    fn take(parts: &mut crate::relay::StreamParts) -> (Vec<DeviceOut>, Option<u16>) {
        let mut frames = Vec::new();
        let mut closed = None;
        while let Ok(item) = parts.to_device_rx.try_recv() {
            match item {
                DeviceOut::Close(code, _) => closed = Some(code),
                data => frames.push(data),
            }
        }
        (frames, closed)
    }

    #[test]
    fn a_hub_flooding_tiny_frames_is_capped_by_its_share_and_others_are_untouched() {
        // An attacker hub floods one-byte frames into devices that
        // never read. Each frame costs the budget exactly its credit (129
        // bytes), so a stream holds at most a window, and the hub as a whole
        // at most its share: its streams past that are shed (4029) while
        // the relay-wide budget keeps all the room another hub needs.
        let share = 4 * 64 * 1024;
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            max_buffer_per_hub: share,
            buffer_budget: 16 * share,
            ..Config::default()
        };
        let relay = Relay::new(config);
        let window = u64::from(relay.config.window);
        let rate = Rate::UNLIMITED;
        let (attacker, _a) = HubHandle::new(HubId::parse(&"f".repeat(32)).unwrap(), 1, 64, rate, share, 1 << 20);
        let (victim, _v) = HubHandle::new(HubId::parse(&"g".repeat(32)).unwrap(), 2, 64, rate, share, 1 << 20);
        let open = |hub: &HubHandle| match hub.open_stream(64, relay.config.window, 0) {
            Ok(parts) => parts,
            Err(_) => panic!("stream opens"),
        };
        let mut attack: Vec<_> = (0..16).map(|_| open(&attacker)).collect();
        let per_window = window / data_cost(1);
        for parts in &attack {
            for _ in 0..per_window {
                data_to_device(&relay, &attacker, parts.id, Bytes::from_static(b"x"));
                // Never more than its share, however tiny the frames.
                assert!(relay.buffered_bytes() <= share);
            }
        }
        // Four windows of tiny frames fill the share exactly; the other
        // twelve streams were shed at their first frame. Nothing is drained:
        // the attacker's devices still read nothing.
        let held: Vec<_> = attack.iter_mut().map(take).collect();
        for (n, (frames, closed)) in held.iter().enumerate() {
            if n < 4 {
                assert_eq!((frames.len() as u64, *closed), (per_window, None), "stream {n}");
            } else {
                assert_eq!((frames.len(), *closed), (0, Some(close::LIMIT)), "stream {n}");
            }
        }
        assert_eq!(relay.metrics.buffer_full_total.load(Ordering::Relaxed), 12);
        assert_eq!(relay.buffered_bytes() as u64, 4 * per_window * data_cost(1));

        // Meanwhile another hub's stream carries a full window, every frame
        // of it, with nothing shed.
        let mut parts = open(&victim);
        let payload = Bytes::from(vec![9u8; 1000]);
        let fits = window / data_cost(1000);
        for _ in 0..fits {
            data_to_device(&relay, &victim, parts.id, payload.clone());
        }
        let (frames, closed) = take(&mut parts);
        assert_eq!((frames.len() as u64, closed), (fits, None));
        assert_eq!(relay.metrics.buffer_full_total.load(Ordering::Relaxed), 12);
        // Written out, every share goes back.
        drop((held, frames));
        assert_eq!(relay.buffered_bytes(), 0);
        assert_eq!(attacker.budget.available_permits(), share);
        assert_eq!(victim.budget.available_permits(), share);
    }

    #[test]
    fn card_bodies_spend_the_card_budget_never_the_tunnels() {
        // Callers that read nothing fill the card budget: past it the card
        // is cut off (4029, "card buffer full"), and the tunnels' share and
        // the relay-wide budget stay untouched.
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            ..Config::default()
        };
        let relay = Relay::new(config);
        let card_share = 100_000;
        let (hub, _out) = HubHandle::new(
            HubId::parse(&"h".repeat(32)).unwrap(),
            1,
            16,
            Rate::UNLIMITED,
            1 << 20,
            card_share,
        );
        let mut cards: Vec<_> = (0..4)
            .map(|_| {
                let charge = relay.try_charge_card(&hub, 1).expect("room for a tiny request");
                match hub.open_card(16, relay.config.window, 0, Bytes::new(), Bytes::new(), charge) {
                    Ok(parts) => parts,
                    Err(_) => panic!("card opens"),
                }
            })
            .collect();
        let payload = Bytes::from(vec![1u8; 30_000]);
        for parts in &cards {
            data_to_device(&relay, &hub, parts.id, payload.clone());
            assert!(relay.card_buffered_bytes() <= card_share);
        }
        assert_eq!(relay.buffered_bytes(), 0, "the relay-wide tunnel budget");
        assert_eq!(hub.budget.available_permits(), 1 << 20, "the hub's tunnel share");
        let held: Vec<_> = cards.iter_mut().map(take).collect();
        // Three 30,128-byte frames fit 100,000 (with the four tiny requests,
        // written long ago in a real relay, still counted here); the fourth
        // card is cut off.
        let closed: Vec<_> = held.iter().map(|(_, code)| *code).collect();
        assert_eq!(closed, [None, None, None, Some(close::LIMIT)]);
        assert_eq!(relay.metrics.buffer_full_total.load(Ordering::Relaxed), 1);
    }
}
