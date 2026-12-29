//! A device's end: open a tunnel to a hub through the relay.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use pill_link_crypto::{DEFAULT_MAX_MESSAGE, Initiator, MAX_SEALED};
use pill_link_protocol::{HubKey, close};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};

use crate::stream::SecureStream;
use crate::transport::{DeviceOut, DeviceTx, FrameRx, FrameTx, Incoming};
use crate::{ClientError, tls_init, tunnel_url};

/// How long a WebSocket's writer has, in all, once its stream is closed or
/// dropped: to send what is still queued, then the close frame. A peer that
/// reads slowly gets its last words in this time, over a retransmit or two; one
/// that stopped reading would otherwise hold the socket for as long as it
/// likes, with nothing left on this side that could close it.
pub(crate) const CLOSE_DEADLINE: Duration = Duration::from_secs(5);

/// How a device opens its tunnel.
#[derive(Debug, Clone)]
pub struct DeviceOptions {
    /// How long the relay and the hub have to answer the hello.
    pub handshake_timeout: Duration,
    /// The largest message taken from the hub.
    pub max_message: usize,
}

impl Default for DeviceOptions {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(15),
            max_message: DEFAULT_MAX_MESSAGE,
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
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_SEALED + 1024))
        .max_frame_size(Some(MAX_SEALED + 1024));
    let (ws, _) = tokio::time::timeout(
        options.handshake_timeout,
        tokio_tungstenite::connect_async_with_config(url, Some(config), true),
    )
    .await
    .map_err(|_| ClientError::Timeout("connecting to the relay"))??;
    let (out_tx, mut in_rx) = pump(ws, "the relay");

    let initiator = Initiator::new(*hub_key);
    out_tx
        .send(initiator.hello().into())
        .await
        .map_err(|_| ClientError::Closed {
            code: 1006,
            reason: "connection lost".into(),
        })?;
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
    Ok(SecureStream::new(
        session,
        FrameTx::Device(out_tx),
        FrameRx::Device(in_rx),
        options.max_message,
    ))
}

/// Moves sealed frames over a WebSocket, in two tasks: what is sent to
/// `out`, and what comes in (each binary message one frame, then how the
/// socket closed). `peer` names the other end in a close reason. The socket
/// is let go once both ends given here are dropped, whatever the peer does: at
/// the latest [`CLOSE_DEADLINE`] after the first was closed or dropped.
pub(crate) fn pump<S>(ws: WebSocketStream<S>, peer: &'static str) -> (DeviceTx, mpsc::Receiver<Incoming>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sink, mut source) = ws.split();

    let (out_tx, mut out_rx) = mpsc::channel::<DeviceOut>(32);
    let (in_tx, in_rx) = mpsc::channel::<Incoming>(64);
    let (leaving_tx, mut leaving) = watch::channel(false);

    let writer = async move {
        loop {
            match out_rx.recv().await {
                Some(DeviceOut::Frame(bytes)) => {
                    if sink.send(Message::Binary(bytes)).await.is_err() {
                        return;
                    }
                }
                Some(DeviceOut::Close(code, reason)) => {
                    let frame = CloseFrame {
                        code: CloseCode::from(close::sendable(code)),
                        reason: reason.into(),
                    };
                    let _ = sink.send(Message::Close(Some(frame))).await;
                    break;
                }
                None => {
                    let _ = sink.send(Message::Close(None)).await;
                    break;
                }
            }
        }
        let _ = sink.close().await;
    };
    // Any await in the writer can be stuck on a peer that does not read: a
    // frame, the close, or the pongs the socket flushes before either. So the
    // deadline is over all of it, and dropping the writer drops its half.
    let overdue = async move {
        // An error is the stream dropped without a close: it is leaving too.
        let _ = leaving.wait_for(|leaving| *leaving).await;
        tokio::time::sleep(CLOSE_DEADLINE).await;
    };
    tokio::spawn(async move {
        tokio::select! {
            () = writer => {}
            () = overdue => {}
        }
    });

    // The reader stops as soon as nothing takes what it reads (the stream
    // dropped, or a handshake given up): else a peer that never sends nor
    // closes would keep its half of the socket, and so the socket, open.
    tokio::spawn(async move {
        let end = loop {
            let next = tokio::select! {
                biased;
                () = in_tx.closed() => return,
                next = source.next() => next,
            };
            match next {
                Some(Ok(Message::Binary(bytes))) => {
                    if in_tx.send(Incoming::Frame(bytes)).await.is_err() {
                        return;
                    }
                }
                Some(Ok(Message::Close(frame))) => {
                    break match frame {
                        Some(f) => Incoming::Closed {
                            code: f.code.into(),
                            reason: f.reason.as_str().to_owned(),
                        },
                        None => Incoming::Closed {
                            code: 1005,
                            reason: String::new(),
                        },
                    };
                }
                Some(Ok(Message::Text(_))) => {
                    break Incoming::Closed {
                        code: close::PROTOCOL,
                        reason: format!("text frame from {peer}"),
                    };
                }
                Some(Ok(_)) => continue,
                Some(Err(err)) => {
                    break Incoming::Closed {
                        code: 1006,
                        reason: err.to_string(),
                    };
                }
                None => {
                    break Incoming::Closed {
                        code: 1006,
                        reason: "connection lost".into(),
                    };
                }
            }
        };
        let _ = in_tx.send(end).await;
    });

    (DeviceTx::new(out_tx, leaving_tx), in_rx)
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

    /// A pumped socket that holds 1 KiB each way, and the peer's raw end.
    async fn small_socket() -> (DeviceTx, mpsc::Receiver<Incoming>, DuplexStream) {
        let (ours, theirs) = tokio::io::duplex(1024);
        let ws = WebSocketStream::from_raw_socket(ours, Role::Server, None).await;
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
            after < CLOSE_DEADLINE + Duration::from_secs(1),
            "let go after {after:?}"
        );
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
