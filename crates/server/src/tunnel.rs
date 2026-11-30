//! `/v1/tunnel/{hub_id}`: a device's end of a stream to a hub. Every
//! binary message is one opaque frame, passed on unread.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use pill_link_protocol::{Frame, HubId, close};
use tokio::sync::{Semaphore, mpsc};

use crate::http::client_ip;
use crate::limit::ConcurrencyGuard;
use crate::metrics::Metrics;
use crate::relay::{DeviceOut, HubHandle, OpenError, Relay, StreamParts};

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
    if relay.shutting_down() {
        return (StatusCode::SERVICE_UNAVAILABLE, "shutting down").into_response();
    }
    if relay.tunnels_open() >= relay.config.max_tunnels {
        Metrics::inc(&relay.metrics.tunnels_refused_total);
        return (StatusCode::SERVICE_UNAVAILABLE, "relay is full").into_response();
    }
    let Some(ip_guard) = relay.tunnels_per_ip.acquire(ip) else {
        Metrics::inc(&relay.metrics.rate_limited_total);
        return (StatusCode::TOO_MANY_REQUESTS, "too many open tunnels from this address").into_response();
    };
    // Room for a frame somewhat over the limit, so it can be refused with a
    // proper close code rather than a broken connection.
    let max = relay.config.max_frame as usize * 2 + 1024;
    ws.max_message_size(max)
        .max_frame_size(max)
        .on_upgrade(move |socket| run(relay, hub_id, socket, ip_guard))
}

fn close_message(code: u16, reason: &str) -> Message {
    Message::Close(Some(CloseFrame {
        code: close::sendable(code),
        reason: close::sanitize_reason(reason).into(),
    }))
}

async fn run(relay: Arc<Relay>, hub_id: HubId, socket: WebSocket, _ip_guard: ConcurrencyGuard) {
    let _connection = relay.connection_guard();
    let (mut sink, stream) = socket.split();
    let refuse = |code: u16, reason: &'static str| (code, reason);
    let opened = match relay.hub(&hub_id) {
        None => Err(refuse(close::HUB_OFFLINE, "hub offline")),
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
            let _ = sink.send(close_message(code, reason)).await;
            let _ = sink.close().await;
            return;
        }
    };
    Metrics::inc(&relay.metrics.tunnels_total);
    let _tunnel = relay.tunnel_guard();
    let StreamParts {
        id,
        to_device_tx,
        to_device_rx,
        credit,
        unacked,
        activity,
    } = parts;

    let mut writer = tokio::spawn(write_loop(
        relay.clone(),
        hub.clone(),
        id,
        sink,
        to_device_rx,
        unacked,
        activity.clone(),
    ));
    let tunnel = Tunnel {
        relay: &relay,
        hub: &hub,
        id,
        to_device: &to_device_tx,
        credit,
        activity,
    };
    let grace = match tunnel.read_loop(stream).await {
        ReadEnd::DeviceGone { code } => {
            if hub.remove_stream(id).is_some() {
                hub.send(Frame::Close {
                    stream: id,
                    code,
                    reason: "device closed".into(),
                });
            }
            let _ = to_device_tx.send(DeviceOut::Close(close::NORMAL, String::new()));
            Duration::from_secs(1)
        }
        ReadEnd::Closing => Duration::from_secs(5),
    };
    if tokio::time::timeout(grace, &mut writer).await.is_err() {
        writer.abort();
    }
}

enum ReadEnd {
    /// The device closed or vanished.
    DeviceGone { code: u16 },
    /// The relay is closing the stream; the writer sends the close.
    Closing,
}

struct Tunnel<'a> {
    relay: &'a Arc<Relay>,
    hub: &'a Arc<HubHandle>,
    id: u32,
    to_device: &'a mpsc::UnboundedSender<DeviceOut>,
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
        let _ = self.to_device.send(DeviceOut::Close(code, reason.to_owned()));
    }

    fn idle(&self) -> bool {
        let quiet = self
            .relay
            .now_ms()
            .saturating_sub(self.activity.load(Ordering::Relaxed));
        quiet > u64::try_from(self.relay.config.idle_timeout.as_millis()).unwrap_or(u64::MAX)
    }

    async fn read_loop(&self, mut stream: SplitStream<WebSocket>) -> ReadEnd {
        let config = &self.relay.config;
        let mut shutdown = self.relay.shutdown_signal();
        let mut idle_check = tokio::time::interval((config.idle_timeout / 4).max(Duration::from_millis(50)));
        idle_check.tick().await;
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
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                Some(Err(_)) | None => {
                    return ReadEnd::DeviceGone {
                        code: close::GOING_AWAY,
                    };
                }
            };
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

    /// Passes one frame to the hub once it has room. False when the stream
    /// ended while waiting.
    async fn forward(&self, bytes: Bytes, shutdown: &mut tokio::sync::watch::Receiver<bool>) -> bool {
        let len = u32::try_from(bytes.len()).expect("bounded by max_frame");
        let permit = tokio::select! {
            permit = self.credit.acquire_many(len) => permit,
            _ = tokio::time::sleep(self.relay.config.idle_timeout) => {
                // The hub granted no room for a whole idle period.
                Metrics::inc(&self.relay.metrics.idle_closed_total);
                self.close_both(close::IDLE_TIMEOUT, "the hub is not reading");
                return false;
            }
            _ = shutdown.changed() => {
                self.close_both(close::GOING_AWAY, "relay shutting down");
                return false;
            }
        };
        match permit {
            Ok(permit) => permit.forget(),
            // Closed: the hub side ended the stream and told the device.
            Err(_) => return false,
        }
        self.activity.store(self.relay.now_ms(), Ordering::Relaxed);
        self.relay.metrics.relayed(bytes.len());
        self.hub.send(Frame::Data {
            stream: self.id,
            payload: bytes,
        });
        true
    }
}

async fn write_loop(
    relay: Arc<Relay>,
    hub: Arc<HubHandle>,
    id: u32,
    mut sink: SplitSink<WebSocket, Message>,
    mut rx: mpsc::UnboundedReceiver<DeviceOut>,
    unacked: Arc<AtomicU64>,
    activity: Arc<AtomicU64>,
) {
    let mut ping = tokio::time::interval(relay.config.ping_interval);
    ping.tick().await;
    loop {
        tokio::select! {
            item = rx.recv() => match item {
                Some(DeviceOut::Data(bytes)) => {
                    let len = bytes.len();
                    if sink.send(Message::Binary(bytes)).await.is_err() {
                        break;
                    }
                    unacked.fetch_sub(len as u64, Ordering::SeqCst);
                    activity.store(relay.now_ms(), Ordering::Relaxed);
                    // Written: the hub may send as much again.
                    if let Ok(credit) = u32::try_from(len)
                        && credit > 0
                    {
                        hub.send(Frame::Window { stream: id, credit });
                    }
                }
                Some(DeviceOut::Close(code, reason)) => {
                    let _ = sink.send(close_message(code, &reason)).await;
                    break;
                }
                None => break,
            },
            _ = ping.tick() => {
                if sink.send(Message::Ping(Bytes::new())).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = sink.close().await;
}
