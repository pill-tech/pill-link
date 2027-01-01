//! Helpers for the end-to-end tests: a relay on loopback, echo hubs, raw
//! WebSocket peers, plain HTTP, and a proxy that records every byte on the
//! wire.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::ConnectInfo;
use futures_util::{SinkExt, StreamExt};
use hyper_util::rt::TokioIo;
use pill_link_client::{HubConnection, HubIdentity, SecureStream};
use pill_link_protocol::{Frame, HubMessage, Limits, RelayMessage, auth::decode_challenge, unix_ms};
use pill_link_server::{Config, Rate, RunningRelay};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tower::ServiceExt;

pub type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Settings for tests: loopback, quick heartbeats, no rate limits.
pub fn config() -> Config {
    Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        ping_interval: Duration::from_secs(1),
        shutdown_grace: Duration::from_secs(3),
        rate_tunnel: Rate::UNLIMITED,
        rate_hub_connect: Rate::UNLIMITED,
        rate_hub_takeover: Rate::UNLIMITED,
        rate_status: Rate::UNLIMITED,
        rate_pair: Rate::UNLIMITED,
        rate_secret: Rate::UNLIMITED,
        rate_stream_open: Rate::UNLIMITED,
        ..Config::default()
    }
}

pub async fn relay(config: Config) -> RunningRelay {
    RunningRelay::start(config).await.expect("relay starts")
}

pub fn ws_base(http: &str) -> String {
    http.replacen("http://", "ws://", 1)
}

/// Answers every message on `stream` with `prefix` and the message, until
/// the device closes.
pub async fn echo(mut stream: SecureStream, prefix: &'static [u8]) {
    while let Ok(Some(message)) = stream.recv().await {
        let mut answer = prefix.to_vec();
        answer.extend_from_slice(&message);
        if stream.send(&answer).await.is_err() {
            return;
        }
    }
}

/// Accepts every stream on `connection` and echoes it. Hands the
/// connection back when it ends.
pub fn spawn_echo_hub(mut connection: HubConnection, prefix: &'static [u8]) -> JoinHandle<HubConnection> {
    tokio::spawn(async move {
        while let Some(pending) = connection.accept().await {
            tokio::spawn(async move {
                if let Ok(stream) = pending.handshake().await {
                    echo(stream, prefix).await;
                }
            });
        }
        connection
    })
}

pub async fn echo_hub(
    relay: &RunningRelay,
    identity: &Arc<HubIdentity>,
    prefix: &'static [u8],
) -> JoinHandle<HubConnection> {
    let connection = HubConnection::connect(&relay.url(), identity.clone())
        .await
        .expect("hub connects");
    spawn_echo_hub(connection, prefix)
}

/// Polls `check` until it holds or five seconds pass.
pub async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..250 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for: {what}");
}

/// A plain HTTP/1.1 GET. Answers the status, the head (lower case) and the
/// body.
pub async fn get(addr: SocketAddr, path: &str, headers: &[(&str, &str)]) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut request = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .unwrap()
        .unwrap();
    let raw = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    (status, head.to_ascii_lowercase(), body.to_owned())
}

/// A hub speaking the protocol by hand: authenticated, then left to the
/// test.
pub async fn raw_hub(relay_url: &str, identity: &HubIdentity) -> (Ws, Limits) {
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("{}/v1/hub/connect", ws_base(relay_url)))
        .await
        .unwrap();
    let limits = authenticate(&mut ws, relay_url, identity).await;
    (ws, limits)
}

/// Answers the relay's challenge on `ws`, and reads its welcome.
pub async fn authenticate<S>(ws: &mut WebSocketStream<S>, relay_url: &str, identity: &HubIdentity) -> Limits
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let challenge = match next_relay_message(ws).await {
        RelayMessage::Challenge { challenge, .. } => decode_challenge(&challenge).unwrap(),
        other => panic!("expected a challenge, got {other:?}"),
    };
    let origin = pill_link_protocol::canonical_origin(relay_url).unwrap();
    let auth = HubMessage::Auth(identity.sign_auth(&origin, &challenge, unix_ms()));
    ws.send(Message::Text(serde_json::to_string(&auth).unwrap().into()))
        .await
        .unwrap();
    match next_relay_message(ws).await {
        RelayMessage::Welcome { limits, .. } => limits,
        other => panic!("expected a welcome, got {other:?}"),
    }
}

/// A raw hub socket that has read the challenge and not answered yet.
pub async fn raw_challenge(relay_url: &str) -> (Ws, [u8; 32]) {
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("{}/v1/hub/connect", ws_base(relay_url)))
        .await
        .unwrap();
    match next_relay_message(&mut ws).await {
        RelayMessage::Challenge { challenge, .. } => {
            let challenge = decode_challenge(&challenge).unwrap();
            (ws, challenge)
        }
        other => panic!("expected a challenge, got {other:?}"),
    }
}

/// The code of the relay's `bye`, skipping frames before it; 1006 when the
/// connection ends without one.
pub async fn bye_code(ws: &mut Ws) -> (u16, String) {
    loop {
        match tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("relay says bye in time")
        {
            Some(Ok(Message::Text(text))) => {
                if let Ok(RelayMessage::Bye { code, reason }) = serde_json::from_str(text.as_str()) {
                    return (code, reason);
                }
            }
            Some(Ok(_)) => continue,
            Some(Err(_)) | None => return (1006, String::new()),
        }
    }
}

/// A WebSocket to `path` on `relay` over a pipe in memory that holds
/// `capacity` bytes each way, so a write longer than that stalls for as
/// long as this end is not read: no kernel socket buffer takes it first.
pub async fn piped(relay: &RunningRelay, path: &str, capacity: usize) -> WebSocketStream<DuplexStream> {
    let (ours, theirs) = tokio::io::duplex(capacity);
    let app = pill_link_server::router(relay.relay().clone());
    let peer: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let service = hyper::service::service_fn(move |mut request: hyper::Request<hyper::body::Incoming>| {
        request.extensions_mut().insert(ConnectInfo(peer));
        app.clone().oneshot(request)
    });
    tokio::spawn(
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(theirs), service)
            .with_upgrades(),
    );
    let url = format!("{}{path}", ws_base(&relay.url()));
    tokio_tungstenite::client_async(url, ours).await.unwrap().0
}

pub async fn next_relay_message<S>(ws: &mut WebSocketStream<S>) -> RelayMessage
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("relay answers")
        {
            Some(Ok(Message::Text(text))) => return serde_json::from_str(text.as_str()).unwrap(),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            other => panic!("expected text, got {other:?}"),
        }
    }
}

/// The next frame on a raw hub, skipping pings; `None` when nothing comes
/// within `wait` or the connection ends.
pub async fn next_frame(ws: &mut Ws, wait: Duration) -> Option<Frame> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let message = tokio::time::timeout_at(deadline, ws.next()).await.ok()??;
        match message {
            Ok(Message::Binary(bytes)) => match Frame::decode(&bytes).unwrap() {
                Frame::Ping { nonce } => {
                    let _ = ws.send(Message::Binary(Frame::Pong { nonce }.encode())).await;
                }
                frame => return Some(frame),
            },
            Ok(Message::Close(_)) | Err(_) => return None,
            Ok(_) => continue,
        }
    }
}

/// How a raw WebSocket ended: the close code, or 1006 when it just broke.
pub async fn close_code(ws: &mut Ws) -> u16 {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("closes in time")
        {
            Some(Ok(Message::Close(frame))) => return frame.map_or(1005, |f| f.code.into()),
            Some(Ok(_)) => continue,
            Some(Err(_)) | None => return 1006,
        }
    }
}

/// Every byte that crossed one proxied connection.
#[derive(Default)]
pub struct Wire {
    /// Client to server.
    pub up: Vec<u8>,
    /// Server to client.
    pub down: Vec<u8>,
}

/// A TCP proxy in front of `target` that keeps a copy of everything.
pub async fn recording_proxy(target: SocketAddr) -> (SocketAddr, Arc<Mutex<Vec<Arc<Mutex<Wire>>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let wires: Arc<Mutex<Vec<Arc<Mutex<Wire>>>>> = Arc::default();
    let all = wires.clone();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let server = TcpStream::connect(target).await.unwrap();
            let wire = Arc::new(Mutex::new(Wire::default()));
            all.lock().unwrap().push(wire.clone());
            let (mut client_r, mut client_w) = client.into_split();
            let (mut server_r, mut server_w) = server.into_split();
            let up = wire.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                while let Ok(n) = client_r.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    up.lock().unwrap().up.extend_from_slice(&buf[..n]);
                    if server_w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = server_w.shutdown().await;
            });
            let down = wire;
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                while let Ok(n) = server_r.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    down.lock().unwrap().down.extend_from_slice(&buf[..n]);
                    if client_w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = client_w.shutdown().await;
            });
        }
    });
    (addr, wires)
}

/// The WebSocket frames in one direction of a recorded connection, after
/// its HTTP upgrade, with client masks taken off: `(opcode, payload)`.
pub fn ws_frames(raw: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let Some(start) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Vec::new();
    };
    let mut rest = &raw[start + 4..];
    let mut frames = Vec::new();
    while rest.len() >= 2 {
        let opcode = rest[0] & 0x0f;
        let masked = rest[1] & 0x80 != 0;
        let mut len = (rest[1] & 0x7f) as usize;
        let mut at = 2;
        if len == 126 {
            if rest.len() < 4 {
                break;
            }
            len = u16::from_be_bytes([rest[2], rest[3]]) as usize;
            at = 4;
        } else if len == 127 {
            if rest.len() < 10 {
                break;
            }
            len = u64::from_be_bytes(rest[2..10].try_into().unwrap()) as usize;
            at = 10;
        }
        let mask = if masked {
            if rest.len() < at + 4 {
                break;
            }
            let m = [rest[at], rest[at + 1], rest[at + 2], rest[at + 3]];
            at += 4;
            Some(m)
        } else {
            None
        };
        if rest.len() < at + len {
            break;
        }
        let mut payload = rest[at..at + len].to_vec();
        if let Some(mask) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        frames.push((opcode, payload));
        rest = &rest[at + len..];
    }
    frames
}

pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}
