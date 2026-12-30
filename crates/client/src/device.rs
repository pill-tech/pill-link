//! A device's end: open a tunnel to a hub through the relay.

use std::time::Duration;

use bytes::Bytes;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use pill_link_crypto::{DEFAULT_MAX_MESSAGE, EarlyKey, Initiator, MAX_SEALED, MIN_FRAGMENT};
use pill_link_protocol::upgrade::{CARRIED_PROTOCOL, carry};
use pill_link_protocol::{HubKey, close, unix_ms};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::ProtocolError;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::http::header::SEC_WEBSOCKET_PROTOCOL;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use crate::stream::SecureStream;
use crate::transport::{DeviceOut, DeviceTx, FrameRx, FrameTx, Incoming, Leave};
use crate::{ClientError, tls_init, tunnel_url};

/// How long a WebSocket's writer has, in all, once its stream is closed or
/// dropped: to send what is still queued, then the close frame. A peer that
/// reads slowly gets its last words in this time, over a retransmit or two; one
/// that stopped reading would otherwise hold the socket for as long as it
/// likes, with nothing left on this side that could close it.
pub(crate) const CLOSE_DEADLINE: Duration = Duration::from_secs(5);

/// How often a writer let go of at once is tried again: the reader may have
/// had the socket's lock just then.
const AT_ONCE_TRIES: usize = 3;

/// How often a frame is tried again once what was in its way has left. Pongs
/// can take the room again in between, but only if the peer reads all there
/// was each time; a frame that never fits must not be tried for good.
const FULL_TRIES: usize = 16;

/// A WebSocket that takes messages up to `largest`, and holds two of them at
/// most of what its peer has not read. Without that bound every ping read
/// while a write is stuck adds a pong to it, for as long as the peer pings.
/// tungstenite then keeps only the latest pong, and refuses a frame that does
/// not fit until the rest has left ([`send_frame`]).
pub(crate) fn socket_config(largest: usize) -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(largest))
        .max_frame_size(Some(largest))
        .write_buffer_size(0)
        .max_write_buffer_size(2 * largest)
}

/// How a device opens its tunnel.
#[derive(Debug, Clone)]
pub struct DeviceOptions {
    /// How long the relay and the hub have to answer the hello.
    pub handshake_timeout: Duration,
    /// The largest message taken from the hub.
    pub max_message: usize,
    /// Messages to say first. With `early_key` they go in the hello itself, so
    /// that the hub's first answer comes with its handshake; without, they are
    /// sent once the handshake is done. Either way they reach the hub once,
    /// ahead of all that is sent on the stream: one that does not read them in
    /// the hello is sent them again. Whoever carries the hello may play it
    /// again: say nothing here that must not happen twice.
    pub early: Vec<Vec<u8>>,
    /// The key the hub handed out for early messages, on an earlier stream to
    /// this very hub ([`EarlyKeys::current`](crate::EarlyKeys::current)).
    pub early_key: Option<EarlyKey>,
    /// This device's clock when it dials (Unix time, in milliseconds), which a
    /// hub holds `early` to. `None`: the system's.
    pub now_ms: Option<u64>,
    /// Sends the hello in the WebSocket upgrade, a round trip sooner. A relay
    /// that does not take it there is dialed again without. Not for a version
    /// 1 hello (nothing said early), which is never carried.
    pub carry_hello: bool,
}

impl Default for DeviceOptions {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(15),
            max_message: DEFAULT_MAX_MESSAGE,
            early: Vec::new(),
            early_key: None,
            now_ms: None,
            carry_hello: false,
        }
    }
}

/// Opens an end-to-end encrypted stream to the hub with `hub_key`
/// through `relay` (such as `https://pill.link`).
pub async fn connect_device(relay: &str, hub_key: &HubKey) -> Result<SecureStream, ClientError> {
    connect_device_with(relay, hub_key, DeviceOptions::default()).await
}

/// [`connect_device`] with options.
pub async fn connect_device_with(
    relay: &str,
    hub_key: &HubKey,
    options: DeviceOptions,
) -> Result<SecureStream, ClientError> {
    connect_device_url(&tunnel_url(relay, &hub_key.hub_id())?, hub_key, options).await
}

/// Opens a stream through the tunnel at `url` (a full
/// `wss://…/v1/tunnel/<hub_id>` address, for relays behind other paths)
/// and checks, end to end, that the hub answering holds `hub_key`.
pub async fn connect_device_url(
    url: &str,
    hub_key: &HubKey,
    options: DeviceOptions,
) -> Result<SecureStream, ClientError> {
    tls_init();
    let initiator = match &options.early_key {
        Some(to) if !options.early.is_empty() => {
            let early: Vec<&[u8]> = options.early.iter().map(Vec::as_slice).collect();
            let now = options.now_ms.unwrap_or_else(unix_ms);
            Initiator::new_v3(*hub_key, MIN_FRAGMENT, now, to, &early)?
        }
        _ => Initiator::new(*hub_key),
    };
    let hello = initiator.hello();
    let offer = options.carry_hello.then(|| carry(&hello)).flatten();
    let (ws, carried) = tokio::time::timeout(options.handshake_timeout, open(url, offer))
        .await
        .map_err(|_| ClientError::Timeout("connecting to the relay"))??;
    let (out_tx, mut in_rx) = pump(ws, "the relay");
    if !carried {
        out_tx.send(hello.into()).await.map_err(|_| ClientError::Closed {
            code: 1006,
            reason: "connection lost".into(),
        })?;
    }
    let reply = tokio::time::timeout(options.handshake_timeout, in_rx.recv())
        .await
        .map_err(|_| ClientError::Timeout("waiting for the hub's handshake"))?;
    let session = match reply {
        Some(Incoming::Frame(reply)) => match initiator.finish(&reply) {
            Ok(session) => session,
            Err(err) => {
                out_tx.close(close::PROTOCOL, "handshake failed").await;
                return Err(err.into());
            }
        },
        Some(Incoming::Closed { code, reason }) => return Err(ClientError::Closed { code, reason }),
        None => {
            return Err(ClientError::Closed {
                code: 1006,
                reason: "connection lost".into(),
            });
        }
    };
    let mut stream = SecureStream::new(
        session,
        FrameTx::Device(out_tx),
        FrameRx::Device(in_rx),
        options.max_message,
    );
    if !stream.early_taken() {
        for message in &options.early {
            stream.send(message).await?;
        }
    }
    Ok(stream)
}

/// Opens the WebSocket at `url`, `offer`ing its subprotocols if any are given,
/// and says whether the relay took the hello in them.
async fn open(url: &str, offer: Option<String>) -> Result<(WebSocketStream<MaybeTlsStream<TcpStream>>, bool), WsError> {
    let config = Some(socket_config(MAX_SEALED + 1024));
    if let Some(offer) = offer.and_then(|offer| HeaderValue::from_str(&offer).ok()) {
        let mut request = url.into_client_request()?;
        request.headers_mut().insert(SEC_WEBSOCKET_PROTOCOL, offer);
        match tokio_tungstenite::connect_async_with_config(request, config, true).await {
            // It names the one that says so, or the hello was not passed on.
            Ok((ws, answer)) => {
                let named = answer.headers().get(SEC_WEBSOCKET_PROTOCOL);
                return Ok((ws, named.is_some_and(|name| name == CARRIED_PROTOCOL)));
            }
            // A relay that knows nothing of it answers the upgrade and names
            // no subprotocol.
            Err(WsError::Protocol(ProtocolError::SecWebSocketSubProtocolError(_))) => {}
            Err(err) => return Err(err),
        }
    }
    let (ws, _) = tokio_tungstenite::connect_async_with_config(url, config, true).await?;
    Ok((ws, false))
}

/// Moves sealed frames over a WebSocket, in two tasks: what is sent to
/// `out`, and what comes in (each binary message one frame, then how the
/// socket closed). `peer` names the other end in a close reason. The socket
/// is let go once both ends given here are dropped, and, whatever the peer
/// does or is still held here, [`CLOSE_DEADLINE`] after the sending end was
/// closed or dropped if the close has not left by then, or after sending
/// failed.
pub(crate) fn pump<S>(ws: WebSocketStream<S>, peer: &'static str) -> (DeviceTx, mpsc::Receiver<Incoming>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sink, mut source) = ws.split();

    let (out_tx, mut out_rx) = mpsc::channel::<DeviceOut>(32);
    let (in_tx, in_rx) = mpsc::channel::<Incoming>(64);
    let (leave_tx, mut leave) = watch::channel(Leave::No);
    // One beside each half of the socket, dropped after it.
    let (writing, socket) = watch::channel(());
    let reading = writing.clone();
    let (mut cut, was_cut) = oneshot::channel::<&'static str>();

    // Whether all of it left, the close too.
    let writer = async move {
        let close = loop {
            match out_rx.recv().await {
                Some(DeviceOut::Frame(bytes)) => {
                    if !send_frame(&mut sink, bytes).await {
                        return false;
                    }
                }
                Some(DeviceOut::Close(code, reason)) => {
                    break Some(CloseFrame {
                        code: CloseCode::from(close::sendable(code)),
                        reason: reason.into(),
                    });
                }
                None => break None,
            }
        };
        // Room first: a close that finds none is lost, and is not taken again.
        let _ = sink.flush().await;
        let sent = sink.send(Message::Close(close)).await.is_ok();
        // Whatever became of it, this sends what is still held, such as the
        // answer to the peer's own close.
        sink.close().await.is_ok() && sent
    };
    // Any await in the writer can be stuck on a peer that does not read: a
    // frame, the close, or the pongs the socket flushes before either. So the
    // deadline is over all of it, and dropping the writer drops its half.
    let overdue = async move {
        // An error is the stream dropped without a close: it is leaving too.
        let _ = leave.wait_for(|leave| *leave != Leave::No).await;
        let at_once = async {
            if leave.wait_for(|leave| *leave == Leave::AtOnce).await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            () = at_once => {}
            () = tokio::time::sleep(CLOSE_DEADLINE) => {}
        }
        for _ in 0..AT_ONCE_TRIES {
            tokio::task::yield_now().await;
        }
    };
    tokio::spawn(async move {
        // The writer first: let go of at once, it still sends what the
        // socket takes without waiting.
        let all_left = tokio::select! {
            biased;
            all_left = writer => Some(all_left),
            () = overdue => None,
        };
        drop(writing);
        // The reader has the other half. A close that left in time leaves it
        // reading what the peer still says.
        match all_left {
            Some(true) => {}
            Some(false) => {
                // Sending fails as a peer goes, too: what it said last, and
                // why it closed, may be unread yet, and gets this long.
                tokio::select! {
                    () = cut.closed() => {}
                    () = tokio::time::sleep(CLOSE_DEADLINE) => {}
                }
                let _ = cut.send("connection lost");
            }
            None => {
                let _ = cut.send("close timed out");
            }
        }
    });

    let reader = {
        let in_tx = in_tx.clone();
        async move {
            loop {
                match source.next().await {
                    Some(Ok(Message::Binary(bytes))) => {
                        if in_tx.send(Incoming::Frame(bytes)).await.is_err() {
                            return None;
                        }
                    }
                    Some(Ok(Message::Close(frame))) => {
                        return Some(match frame {
                            Some(f) => Incoming::Closed {
                                code: f.code.into(),
                                reason: f.reason.as_str().to_owned(),
                            },
                            None => Incoming::Closed {
                                code: 1005,
                                reason: String::new(),
                            },
                        });
                    }
                    Some(Ok(Message::Text(_))) => {
                        return Some(Incoming::Closed {
                            code: close::PROTOCOL,
                            reason: format!("text frame from {peer}"),
                        });
                    }
                    Some(Ok(_)) => continue,
                    Some(Err(err)) => {
                        return Some(Incoming::Closed {
                            code: 1006,
                            reason: err.to_string(),
                        });
                    }
                    None => {
                        return Some(Incoming::Closed {
                            code: 1006,
                            reason: "connection lost".into(),
                        });
                    }
                }
            }
        }
    };
    let was_cut = async move {
        match was_cut.await {
            Ok(why) => why,
            // The writer done in time.
            Err(_) => std::future::pending().await,
        }
    };
    // The reader stops as soon as nothing takes what it reads (the stream
    // dropped, or a handshake given up), and when the writer was cut off or
    // failed: else a peer that never sends nor closes would keep its half of
    // the socket, and so the socket, open.
    tokio::spawn(async move {
        let end = tokio::select! {
            biased;
            () = in_tx.closed() => None,
            why = was_cut => Some(Incoming::Closed {
                code: 1006,
                reason: why.into(),
            }),
            end = reader => end,
        };
        // Its half of the socket went with it, before this waits for room.
        drop(reading);
        if let Some(end) = end {
            let _ = in_tx.send(end).await;
        }
    });

    (DeviceTx::new(out_tx, leave_tx, socket), in_rx)
}

/// Sends a sealed frame; whether it left. The pongs read into the socket while
/// nothing was sent may leave it no room, and it says so rather than wait: they
/// go first then, for as long as the peer takes to read them.
async fn send_frame<S>(sink: &mut SplitSink<WebSocketStream<S>, Message>, frame: Bytes) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut message = Message::Binary(frame);
    for _ in 0..FULL_TRIES {
        match sink.send(message).await {
            Err(WsError::WriteBufferFull(unsent)) => message = *unsent,
            sent => return sent.is_ok(),
        }
        if sink.flush().await.is_err() {
            return false;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::time::Instant;
    use tokio_tungstenite::tungstenite::protocol::Role;

    #[tokio::test]
    async fn the_pump_lets_a_silent_socket_go_once_nothing_reads_it() {
        let (ours, mut theirs) = tokio::io::duplex(64 * 1024);
        let ws = WebSocketStream::from_raw_socket(ours, Role::Server, None).await;
        let (out_tx, in_rx) = pump(ws, "the peer");
        drop(in_rx);
        drop(out_tx);
        // The other end never writes nor closes: it still sees the end of
        // the socket (after the close frame), as both tasks let it go.
        let mut seen = Vec::new();
        let ended = tokio::time::timeout(Duration::from_secs(5), theirs.read_to_end(&mut seen)).await;
        assert!(ended.is_ok(), "the socket was kept open: {} bytes so far", seen.len());
    }

    /// The largest message on a [`small_socket`].
    const LARGEST: usize = 64 * 1024;

    /// A pumped socket that holds 1 KiB each way, and the peer's raw end.
    async fn small_socket() -> (DeviceTx, mpsc::Receiver<Incoming>, DuplexStream) {
        let (ours, theirs) = tokio::io::duplex(1024);
        let ws = WebSocketStream::from_raw_socket(ours, Role::Server, Some(socket_config(LARGEST))).await;
        let (out_tx, in_rx) = pump(ws, "the peer");
        (out_tx, in_rx, theirs)
    }

    /// Sends pings and reads no pong until the socket is let go, or for
    /// `most`: whether it was, and after how long.
    async fn ping_until_let_go(theirs: &mut DuplexStream, most: Duration) -> (bool, Duration) {
        // A client's ping of 125 bytes, masked with zeros.
        let mut ping = vec![0x89, 0x80 | 125, 0, 0, 0, 0];
        ping.resize(6 + 125, b'p');
        let started = Instant::now();
        let gone = async {
            while theirs.write_all(&ping).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let gone = tokio::time::timeout(most, gone).await.is_ok();
        (gone, started.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_reads_no_pongs_is_let_go_by_the_deadline() {
        for refused in [true, false] {
            let (out_tx, in_rx, mut theirs) = small_socket().await;
            let (gone, _) = ping_until_let_go(&mut theirs, Duration::from_secs(1)).await;
            assert!(!gone, "the socket is the stream's while it is held");
            if refused {
                out_tx.close(close::PROTOCOL, "handshake failed").await;
            }
            drop((out_tx, in_rx));
            let (gone, after) = ping_until_let_go(&mut theirs, Duration::from_secs(600)).await;
            assert!(gone, "refused {refused}: the socket was kept open");
            // Stuck until the deadline, or this tests nothing.
            assert!(
                after >= CLOSE_DEADLINE && after < CLOSE_DEADLINE + Duration::from_secs(1),
                "refused {refused}: let go after {after:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_frame_stuck_as_the_stream_is_dropped_keeps_no_socket() {
        let (out_tx, in_rx, mut theirs) = small_socket().await;
        // The first frame is stuck in the socket, the rest fill the queue.
        while tokio::time::timeout(Duration::from_secs(1), out_tx.send(vec![7; 4096].into()))
            .await
            .is_ok()
        {}
        // A stream still held is not cut, however long its peer reads nothing.
        let (gone, _) = ping_until_let_go(&mut theirs, 10 * CLOSE_DEADLINE).await;
        assert!(!gone, "a held stream lost its socket");
        drop((out_tx, in_rx));
        let (gone, after) = ping_until_let_go(&mut theirs, Duration::from_secs(600)).await;
        assert!(gone, "the socket was kept open");
        assert!(
            after >= CLOSE_DEADLINE && after < CLOSE_DEADLINE + Duration::from_secs(1),
            "let go after {after:?}"
        );
    }

    /// The writer cut off takes the reader with it: a receiving half still
    /// held, read or not, keeps no socket and hears why.
    #[tokio::test(start_paused = true)]
    async fn a_receiver_still_held_at_the_deadline_keeps_no_socket() {
        for unread in [0, 100] {
            let (out_tx, mut in_rx, mut theirs) = small_socket().await;
            let (gone, _) = ping_until_let_go(&mut theirs, Duration::from_secs(1)).await;
            assert!(!gone);
            // More than the receiver holds waiting, so the reader waits on it.
            let frames = [0x82, 0x80 | 1, 0, 0, 0, 0, b'f'].repeat(unread);
            theirs.write_all(&frames).await.unwrap();
            out_tx.close(close::NORMAL, "").await;
            let started = Instant::now();
            tokio::time::timeout(Duration::from_secs(600), out_tx.gone())
                .await
                .expect("the socket was kept open");
            let after = started.elapsed();
            assert!(
                after >= CLOSE_DEADLINE && after < CLOSE_DEADLINE + Duration::from_secs(1),
                "{unread} unread: let go after {after:?}"
            );
            assert!(theirs.write_all(b"x").await.is_err(), "the peer sees it gone");
            let end = loop {
                match in_rx.recv().await {
                    Some(Incoming::Frame(_)) => continue,
                    end => break end,
                }
            };
            match end {
                Some(Incoming::Closed { code: 1006, reason }) => assert_eq!(reason, "close timed out"),
                other => panic!("{unread} unread: {other:?}"),
            }
        }
    }

    /// A close that left in time cuts nothing: what the peer still says is
    /// read for as long as the receiving half is held.
    #[tokio::test(start_paused = true)]
    async fn a_close_taken_in_time_leaves_the_receiver_reading() {
        let (out_tx, mut in_rx, mut theirs) = small_socket().await;
        out_tx.close(close::NORMAL, "").await;
        drop(out_tx);
        tokio::time::sleep(4 * CLOSE_DEADLINE).await;
        theirs.write_all(&[0x82, 0x80 | 1, 0, 0, 0, 0, b'f']).await.unwrap();
        match tokio::time::timeout(Duration::from_secs(1), in_rx.recv()).await {
            Ok(Some(Incoming::Frame(frame))) => assert_eq!(frame, &b"f"[..]),
            other => panic!("{other:?}"),
        }
    }

    /// Let go of at once, a peer that reads hears the close all the same, and
    /// one that does not has no socket the moment that is said.
    #[tokio::test(start_paused = true)]
    async fn a_close_at_once_tells_a_peer_that_reads_and_waits_for_no_other() {
        for jammed in [false, true] {
            let identity = pill_link_crypto::HubIdentity::generate();
            let initiator = Initiator::new(identity.hub_key());
            let (session, reply) = pill_link_crypto::respond(&identity, &initiator.hello()).unwrap();
            let (_, mut opener) = initiator.finish(&reply).unwrap().split();
            let (out_tx, in_rx, mut theirs) = small_socket().await;
            let stream = SecureStream::new(session, FrameTx::Device(out_tx), FrameRx::Device(in_rx), 1024);
            if jammed {
                let (gone, _) = ping_until_let_go(&mut theirs, Duration::from_secs(1)).await;
                assert!(!gone);
            }
            let (sender, receiver) = stream.split();
            let started = Instant::now();
            sender.close_at_once("not paired").await.unwrap();
            receiver.let_go().await;
            assert_eq!(started.elapsed(), Duration::ZERO, "jammed {jammed}");
            assert!(theirs.write_all(b"x").await.is_err(), "jammed {jammed}: still open");
            if !jammed {
                let mut peer = WebSocketStream::from_raw_socket(theirs, Role::Client, None).await;
                match peer.next().await {
                    Some(Ok(Message::Binary(frame))) => {
                        let said = (pill_link_crypto::KIND_CLOSE, b"not paired".to_vec());
                        assert_eq!(opener.open(&frame).unwrap(), said);
                    }
                    other => panic!("not told: {other:?}"),
                }
                assert!(matches!(peer.next().await, Some(Ok(Message::Close(_)))));
            }
        }
    }

    /// Pongs a peer does not read are held up to two of the largest messages,
    /// however many pings it sends, and the socket still goes in time.
    #[tokio::test(start_paused = true)]
    async fn a_ping_flood_is_held_to_a_bounded_buffer() {
        let (out_tx, in_rx, mut theirs) = small_socket().await;
        let mut ping = vec![0x89, 0x80 | 125, 0, 0, 0, 0];
        ping.resize(6 + 125, b'p');
        // Sixteen times what may be held.
        let flood = ping.repeat(16 * 2 * LARGEST / ping.len());
        theirs.write_all(&flood).await.unwrap();
        drop((out_tx, in_rx));
        let mut held = Vec::new();
        let ended = tokio::time::timeout(CLOSE_DEADLINE, theirs.read_to_end(&mut held)).await;
        assert!(ended.is_ok(), "the socket was kept open");
        assert!(
            held.len() > LARGEST && held.len() <= 2 * LARGEST + 4 * 1024,
            "{} bytes were held",
            held.len()
        );
    }

    /// A [`small_socket`] whose peer has sent more pings than there is room to
    /// answer and read no pong, while nothing was being sent.
    async fn full_socket() -> (DeviceTx, mpsc::Receiver<Incoming>, DuplexStream) {
        let (out_tx, in_rx, mut theirs) = small_socket().await;
        let mut ping = vec![0x89, 0x80 | 125, 0, 0, 0, 0];
        ping.resize(6 + 125, b'p');
        theirs
            .write_all(&ping.repeat(2 * 2 * LARGEST / ping.len()))
            .await
            .unwrap();
        // All of them read.
        tokio::time::sleep(Duration::from_secs(1)).await;
        (out_tx, in_rx, theirs)
    }

    /// A close that finds the socket full of pongs waits for room like any
    /// other, and the deadline ends the receiving half with it.
    #[tokio::test(start_paused = true)]
    async fn a_close_behind_a_full_buffer_still_ends_the_receiver_by_the_deadline() {
        let identity = pill_link_crypto::HubIdentity::generate();
        let initiator = Initiator::new(identity.hub_key());
        let (session, _) = pill_link_crypto::respond(&identity, &initiator.hello()).unwrap();
        let (out_tx, in_rx, mut theirs) = full_socket().await;
        let stream = SecureStream::new(session, FrameTx::Device(out_tx), FrameRx::Device(in_rx), 1024);
        let (sender, mut receiver) = stream.split();
        let started = Instant::now();
        sender.close("bye").await.unwrap();
        let end = tokio::time::timeout(Duration::from_secs(600), receiver.recv())
            .await
            .expect("the receiver was left waiting");
        let after = started.elapsed();
        assert!(
            after >= CLOSE_DEADLINE && after < CLOSE_DEADLINE + Duration::from_secs(1),
            "ended after {after:?}"
        );
        match end {
            // Not "connection lost": the writer was still trying.
            Err(ClientError::Closed { code: 1006, reason }) => assert_eq!(reason, "close timed out"),
            other => panic!("{other:?}"),
        }
        assert!(theirs.write_all(b"x").await.is_err(), "the peer sees it gone");
    }

    /// The pongs in the way of a frame, or of a close, only delay it: a peer
    /// that starts to read gets them, then all of it.
    #[tokio::test(start_paused = true)]
    async fn a_full_buffer_drains_to_a_peer_that_reads_again() {
        for closes in [false, true] {
            let (out_tx, _in_rx, theirs) = full_socket().await;
            if closes {
                out_tx.close(close::PROTOCOL, "handshake failed").await;
            } else {
                // As large as they come: it needs the pongs gone.
                out_tx.send(vec![7; LARGEST].into()).await.unwrap();
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            let mut peer = WebSocketStream::from_raw_socket(theirs, Role::Client, None).await;
            let mut pongs = 0;
            let got = loop {
                match tokio::time::timeout(Duration::from_secs(1), peer.next()).await {
                    Ok(Some(Ok(Message::Pong(_)))) => pongs += 1,
                    got => break got,
                }
            };
            // The socket was full, or this tests nothing.
            assert!(pongs * 127 > 2 * LARGEST - 127, "{pongs} pongs");
            match got {
                Ok(Some(Ok(Message::Binary(frame)))) if !closes => assert_eq!(frame, vec![7; LARGEST]),
                Ok(Some(Ok(Message::Close(Some(frame))))) if closes => {
                    assert_eq!(u16::from(frame.code), close::PROTOCOL);
                    assert_eq!(frame.reason.as_str(), "handshake failed");
                }
                other => panic!("closes {closes}: {other:?}"),
            }
        }
    }

    /// A writer that failed, here on a frame too large to ever fit, does not
    /// leave the receiving half waiting on a peer that says nothing.
    #[tokio::test(start_paused = true)]
    async fn a_writer_that_fails_ends_the_receiver_too() {
        let (out_tx, mut in_rx, _theirs) = small_socket().await;
        out_tx.send(vec![7; 3 * LARGEST].into()).await.unwrap();
        let started = Instant::now();
        let end = tokio::time::timeout(Duration::from_secs(600), in_rx.recv())
            .await
            .expect("the receiver was left waiting");
        assert!(started.elapsed() < CLOSE_DEADLINE + Duration::from_secs(1));
        match end {
            Some(Incoming::Closed { code: 1006, reason }) => assert_eq!(reason, "connection lost"),
            other => panic!("{other:?}"),
        }
    }

    /// Sending to a peer that has gone fails at once, with its last messages
    /// and its reason still to be read: they are.
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_left_is_heard_out_after_sending_fails() {
        let (out_tx, mut in_rx, mut theirs) = small_socket().await;
        // More than the receiver holds waiting, so the reader waits on it.
        let mut said = [0x82, 0x80 | 1, 0, 0, 0, 0, b'f'].repeat(100);
        said.extend([0x88, 0x80 | 12, 0, 0, 0, 0]);
        said.extend(4001u16.to_be_bytes());
        said.extend(b"not paired");
        theirs.write_all(&said).await.unwrap();
        drop(theirs);
        out_tx.send(vec![7; 16].into()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(out_tx.send(vec![7; 16].into()).await.is_err(), "sending has not failed");
        for i in 0..100 {
            match in_rx.recv().await {
                Some(Incoming::Frame(frame)) => assert_eq!(frame, &b"f"[..]),
                other => panic!("message {i}: {other:?}"),
            }
        }
        match in_rx.recv().await {
            Some(Incoming::Closed { code: 4001, reason }) => assert_eq!(reason, "not paired"),
            other => panic!("{other:?}"),
        }
    }

    /// The sending half closed behind a full queue, with the receiving half
    /// still held: the close has no room to be queued, and must still end.
    #[tokio::test(start_paused = true)]
    async fn a_close_with_no_room_in_the_queue_ends_by_the_deadline() {
        let identity = pill_link_crypto::HubIdentity::generate();
        let initiator = Initiator::new(identity.hub_key());
        let (session, _) = pill_link_crypto::respond(&identity, &initiator.hello()).unwrap();
        let (out_tx, in_rx, mut theirs) = small_socket().await;
        let stream = SecureStream::new(session, FrameTx::Device(out_tx), FrameRx::Device(in_rx), 1024);
        let (mut sender, receiver) = stream.split();
        while tokio::time::timeout(Duration::from_secs(1), sender.send(&[7; 4096]))
            .await
            .is_ok()
        {}
        let closed = tokio::time::timeout(CLOSE_DEADLINE + Duration::from_secs(1), sender.close("bye")).await;
        assert!(closed.is_ok(), "the close waited on a peer that reads nothing");
        drop(receiver);
        let (gone, after) = ping_until_let_go(&mut theirs, Duration::from_secs(600)).await;
        assert!(gone && after < Duration::from_secs(1), "gone {gone} after {after:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_peer_still_gets_the_last_frames_and_the_close() {
        let (out_tx, in_rx, theirs) = small_socket().await;
        // More than the socket holds, so the writer waits on the peer.
        for i in 0..8u8 {
            out_tx.send(vec![i; 4096].into()).await.unwrap();
        }
        out_tx.close(close::PROTOCOL, "handshake failed").await;
        drop((out_tx, in_rx));
        let mut peer = WebSocketStream::from_raw_socket(theirs, Role::Client, None).await;
        for i in 0..8u8 {
            // Four seconds in all, inside the deadline.
            tokio::time::sleep(Duration::from_millis(500)).await;
            match peer.next().await {
                Some(Ok(Message::Binary(frame))) => assert_eq!(frame, vec![i; 4096]),
                other => panic!("frame {i}: {other:?}"),
            }
        }
        match peer.next().await {
            Some(Ok(Message::Close(Some(frame)))) => {
                assert_eq!(u16::from(frame.code), close::PROTOCOL);
                assert_eq!(frame.reason.as_str(), "handshake failed");
            }
            other => panic!("no close: {other:?}"),
        }
    }
}
