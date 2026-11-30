//! `/v1/hub/connect`: a hub proves its key and carries its streams.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use pill_link_protocol::frame::HEADER_LEN;
use pill_link_protocol::{Challenge, Frame, HubKey, HubMessage, PROTOCOL_VERSION, RelayMessage, close, unix_ms};
use rand_core::{OsRng, RngCore};
use tokio::sync::mpsc;

use crate::http::client_ip;
use crate::metrics::Metrics;
use crate::relay::{DeviceOut, HubHandle, HubOut, RegisterError, Relay};

/// Text messages before `welcome` are small; this bounds them.
const MAX_AUTH_MESSAGE: usize = 4096;

pub(crate) async fn connect(
    State(relay): State<Arc<Relay>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let ip = client_ip(&relay.config, &headers, peer);
    if !relay.rate_hub_connect.check(&ip) {
        Metrics::inc(&relay.metrics.rate_limited_total);
        return (StatusCode::TOO_MANY_REQUESTS, "too many hub connection attempts").into_response();
    }
    if relay.shutting_down() {
        return (StatusCode::SERVICE_UNAVAILABLE, "shutting down").into_response();
    }
    let max = relay.config.max_frame as usize + HEADER_LEN;
    ws.max_message_size(max)
        .max_frame_size(max)
        .on_upgrade(move |socket| run(relay, socket))
}

async fn bye(socket: &mut WebSocket, code: u16, reason: &str) {
    let text = serde_json::to_string(&RelayMessage::Bye {
        code,
        reason: reason.to_owned(),
    })
    .unwrap_or_default();
    let _ = socket.send(Message::Text(text.into())).await;
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code: close::sendable(code),
            reason: close::sanitize_reason(reason).into(),
        })))
        .await;
}

async fn authenticate(relay: &Relay, socket: &mut WebSocket) -> Result<HubKey, (u16, String)> {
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
    challenge
        .verify(&auth, unix_ms(), &relay.auth_policy)
        .map_err(|err| (close::AUTH_FAILED, err.to_string()))
}

async fn run(relay: Arc<Relay>, mut socket: WebSocket) {
    let _connection = relay.connection_guard();
    let key = match tokio::time::timeout(relay.config.auth_timeout, authenticate(&relay, &mut socket)).await {
        Ok(Ok(key)) => key,
        Ok(Err((code, reason))) => {
            if code == close::AUTH_FAILED {
                Metrics::inc(&relay.metrics.hub_auth_failures_total);
                tracing::debug!(%reason, "hub auth refused");
            }
            if code != 1006 {
                bye(&mut socket, code, &reason).await;
            }
            return;
        }
        Err(_) => {
            Metrics::inc(&relay.metrics.hub_auth_failures_total);
            bye(&mut socket, close::AUTH_FAILED, "no answer to the challenge").await;
            return;
        }
    };
    let hub_id = key.hub_id();
    if !relay.rate_hub_takeover.check(&hub_id) {
        Metrics::inc(&relay.metrics.rate_limited_total);
        bye(
            &mut socket,
            close::LIMIT,
            "this hub reconnects too often; wait a minute",
        )
        .await;
        return;
    }
    if relay.shutting_down() {
        bye(&mut socket, close::GOING_AWAY, "relay shutting down").await;
        return;
    }

    let (out_tx, out_rx) = mpsc::unbounded_channel();
    let generation = relay.next_generation();
    let handle = HubHandle::new(hub_id.clone(), generation, out_tx, relay.config.rate_stream_open);
    let replaced = match relay.register(handle.clone()) {
        Ok(replaced) => replaced,
        Err(RegisterError::Full) => {
            bye(&mut socket, close::LIMIT, "relay is full").await;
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
    let sent = socket
        .send(Message::Text(
            serde_json::to_string(&welcome).unwrap_or_default().into(),
        ))
        .await;
    if sent.is_err() {
        relay.unregister(&hub_id, generation);
        handle.close_all(close::HUB_GONE, "hub disconnected");
        return;
    }
    tracing::info!(hub = hub_id.short(), replaced, "hub online");

    let (sink, stream) = socket.split();
    let writer = tokio::spawn(write_loop(sink, out_rx, relay.config.ping_interval));
    let (code, reason) = read_loop(&relay, &handle, stream).await;

    relay.unregister(&hub_id, generation);
    let _ = handle.out.send(if code == 1006 {
        HubOut::Stop
    } else {
        HubOut::Bye(code, reason.clone())
    });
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

async fn write_loop(
    mut sink: futures_util::stream::SplitSink<WebSocket, Message>,
    mut out: mpsc::UnboundedReceiver<HubOut>,
    ping_every: Duration,
) {
    let mut tick = tokio::time::interval(ping_every);
    tick.tick().await;
    loop {
        tokio::select! {
            item = out.recv() => match item {
                Some(HubOut::Frame(frame)) => {
                    if sink.send(Message::Binary(frame.encode())).await.is_err() {
                        break;
                    }
                }
                Some(HubOut::Bye(code, reason)) => {
                    let text = serde_json::to_string(&RelayMessage::Bye { code, reason: reason.clone() }).unwrap_or_default();
                    let _ = sink.send(Message::Text(text.into())).await;
                    let frame = CloseFrame { code: close::sendable(code), reason: close::sanitize_reason(&reason).into() };
                    let _ = sink.send(Message::Close(Some(frame))).await;
                    break;
                }
                Some(HubOut::Stop) | None => break,
            },
            _ = tick.tick() => {
                let ping = Frame::Ping { nonce: OsRng.next_u64() };
                if sink.send(Message::Binary(ping.encode())).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = sink.close().await;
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
            Message::Ping(_) | Message::Pong(_) => {}
        }
    }
}

/// Ends one stream for breaking its window, telling both sides.
fn stream_violation(relay: &Relay, handle: &HubHandle, stream: u32, why: &str) {
    Metrics::inc(&relay.metrics.protocol_errors_total);
    if let Some(slot) = handle.remove_stream(stream) {
        let _ = slot.to_device.send(DeviceOut::Close(close::PROTOCOL, why.to_owned()));
        slot.credit.close();
    }
    handle.send(Frame::Close {
        stream,
        code: close::PROTOCOL,
        reason: why.to_owned(),
    });
}

fn on_frame(relay: &Arc<Relay>, handle: &Arc<HubHandle>, frame: Frame) -> Result<(), &'static str> {
    let window = u64::from(relay.config.window);
    match frame {
        Frame::Data { stream, payload } => {
            if payload.len() > relay.config.max_frame as usize {
                Metrics::inc(&relay.metrics.oversized_frames_total);
                return Err("frame larger than max_frame");
            }
            data_to_device(relay, handle, stream, payload, window);
            Ok(())
        }
        Frame::Close { stream, code, reason } => {
            if let Some(slot) = handle.remove_stream(stream) {
                let _ = slot
                    .to_device
                    .send(DeviceOut::Close(close::sendable(code), close::sanitize_reason(&reason)));
                slot.credit.close();
            }
            Ok(())
        }
        Frame::Window { stream, credit } => {
            let streams = handle.streams.lock().expect("streams lock");
            let Some(slot) = streams.get(&stream) else {
                return Ok(());
            };
            if slot.credit.available_permits() as u64 + u64::from(credit) > window {
                drop(streams);
                stream_violation(relay, handle, stream, "credit beyond the window");
                return Ok(());
            }
            slot.credit.add_permits(credit as usize);
            slot.activity.store(relay.now_ms(), Ordering::Relaxed);
            Ok(())
        }
        Frame::Ping { nonce } => {
            handle.send(Frame::Pong { nonce });
            Ok(())
        }
        Frame::Pong { .. } => Ok(()),
        Frame::Open { .. } => Err("a hub does not open streams"),
    }
}

fn data_to_device(relay: &Relay, handle: &HubHandle, stream: u32, payload: Bytes, window: u64) {
    let streams = handle.streams.lock().expect("streams lock");
    let Some(slot) = streams.get(&stream) else { return };
    let len = payload.len() as u64;
    let unacked = slot.unacked.fetch_add(len, Ordering::SeqCst) + len;
    if unacked > window {
        drop(streams);
        stream_violation(relay, handle, stream, "data beyond the window");
        return;
    }
    slot.activity.store(relay.now_ms(), Ordering::Relaxed);
    relay.metrics.relayed(payload.len());
    let _ = slot.to_device.send(DeviceOut::Data(payload));
}
