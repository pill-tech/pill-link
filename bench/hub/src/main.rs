//! The benchmark's hub: the production `pill-link-client` hub end, answering a
//! few benchmark messages inside its end-to-end streams (`../lib/device.mjs`
//! is the other side).
//!
//! ```sh
//! pill-link-bench-hub <relay origin> [--hubs <n>] [--direct]
//! ```
//!
//! `--hubs n` connects `n` hubs, each with a key of its own (a cold connect
//! needs a hub nobody dialed lately). `--direct` also listens on loopback for
//! devices with no relay between: the same handshake, frames and answers, so
//! what a relay adds can be told from what the two ends cost.
//!
//! Prints one JSON line per hub, then the direct port, then `{"ready":true}`.
//! A hub that loses its relay ends the process: a benchmark never measures
//! across a reconnect it did not ask for.
//!
//! Messages, first byte the kind, integers big-endian:
//!
//! | from | message |
//! | --- | --- |
//! | device | `1 ‖ …`: a ping, sent back as it is |
//! | device | `2 ‖ id u32 ‖ total u64 ‖ message u32`: a download of `total` bytes in messages of `message` |
//! | hub | `0x12 ‖ id u32 ‖ bytes`: its data |
//! | device | `3 ‖ id u32 ‖ total u64`: an upload of `total` bytes begins |
//! | device | `4 ‖ id u32 ‖ bytes`: its data |
//! | hub | `0x14 ‖ id u32 ‖ received u64 ‖ micros u64`: received so far, and how long after its first bytes |

use std::collections::HashMap;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use pill_link_client::{HubConnection, HubIdentity, HubOptions, SecureReceiver, SecureSender, SecureStream};
use pill_link_crypto::{DEFAULT_MAX_MESSAGE, Event, MAX_FRAGMENT_V2, MessageOpener, MessageSealer, respond_limited};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

const PING: u8 = 1;
const DOWNLOAD: u8 = 2;
const UPLOAD: u8 = 3;
const UPLOAD_DATA: u8 = 4;
const DOWNLOAD_DATA: u8 = 0x12;
const UPLOAD_ACK: u8 = 0x14;
/// A data message's kind and id.
const DATA_HEAD: usize = 5;
const MAX_DATA_MESSAGE: usize = 1024 * 1024;

type Ws = WebSocketStream<TcpStream>;

/// The hub's sending half: through a relay, or straight to the device.
enum Tx {
    Relay(SecureSender),
    Direct(MessageSealer, SplitSink<Ws, Message>),
}

impl Tx {
    /// Whether it went.
    async fn send(&mut self, message: &[u8]) -> bool {
        match self {
            Tx::Relay(tx) => tx.send(message).await.is_ok(),
            Tx::Direct(sealer, sink) => {
                let Ok(frames) = sealer.seal_message(message) else {
                    return false;
                };
                for frame in frames {
                    if sink.send(Message::Binary(Bytes::from(frame))).await.is_err() {
                        return false;
                    }
                }
                true
            }
        }
    }
}

enum Rx {
    Relay(SecureReceiver),
    Direct(MessageOpener, SplitStream<Ws>),
}

impl Rx {
    async fn recv(&mut self) -> Option<Vec<u8>> {
        match self {
            Rx::Relay(rx) => rx.recv().await.ok().flatten(),
            Rx::Direct(opener, source) => loop {
                match source.next().await? {
                    Ok(Message::Binary(frame)) => match opener.push(&frame).ok()? {
                        Some(Event::Message(message)) => return Some(message),
                        Some(Event::Close(_)) => return None,
                        None => {}
                    },
                    Ok(Message::Close(_)) | Err(_) => return None,
                    Ok(_) => {}
                }
            },
        }
    }
}

struct Upload {
    total: u64,
    received: u64,
    since: Option<Instant>,
}

fn u32_at(message: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(message.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(message: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(message.get(at..at + 8)?.try_into().ok()?))
}

/// Sends `total` bytes in messages of `size` (the last one shorter).
async fn download(tx: Arc<Mutex<Tx>>, id: u32, total: u64, size: usize) {
    let mut message = vec![0u8; size];
    // Not zeros, so nothing on the way finds them easy; sealed, they are noise anyway.
    for (i, byte) in message.iter_mut().enumerate() {
        *byte = u8::try_from((i * 31 + (i >> 8) * 7) & 0xff).unwrap_or(0);
    }
    message[0] = DOWNLOAD_DATA;
    message[1..DATA_HEAD].copy_from_slice(&id.to_be_bytes());
    let mut left = total;
    while left > 0 {
        let data = usize::try_from(left).unwrap_or(usize::MAX).min(size - DATA_HEAD);
        if !tx.lock().await.send(&message[..DATA_HEAD + data]).await {
            return;
        }
        left -= data as u64;
    }
}

/// Answers one device until it goes, or says what no device of ours says.
async fn answer(tx: Tx, mut rx: Rx) {
    let tx = Arc::new(Mutex::new(tx));
    let mut uploads: HashMap<u32, Upload> = HashMap::new();
    while let Some(message) = rx.recv().await {
        let ok = match message.first() {
            Some(&PING) => tx.lock().await.send(&message).await,
            Some(&DOWNLOAD) => {
                let (Some(id), Some(total), Some(size)) =
                    (u32_at(&message, 1), u64_at(&message, 5), u32_at(&message, 13))
                else {
                    return;
                };
                let size = (size as usize).clamp(DATA_HEAD + 1, MAX_DATA_MESSAGE);
                tokio::spawn(download(tx.clone(), id, total, size));
                true
            }
            Some(&UPLOAD) => {
                let (Some(id), Some(total)) = (u32_at(&message, 1), u64_at(&message, 5)) else {
                    return;
                };
                let fresh = Upload {
                    total,
                    received: 0,
                    since: None,
                };
                uploads.insert(id, fresh);
                true
            }
            Some(&UPLOAD_DATA) => {
                let Some(id) = u32_at(&message, 1) else { return };
                let Some(upload) = uploads.get_mut(&id) else { return };
                let since = *upload.since.get_or_insert_with(Instant::now);
                upload.received += (message.len() - DATA_HEAD) as u64;
                let micros = u64::try_from(since.elapsed().as_micros()).unwrap_or(u64::MAX);
                let mut ack = Vec::with_capacity(21);
                ack.push(UPLOAD_ACK);
                ack.extend_from_slice(&id.to_be_bytes());
                ack.extend_from_slice(&upload.received.to_be_bytes());
                ack.extend_from_slice(&micros.to_be_bytes());
                if upload.received >= upload.total {
                    uploads.remove(&id);
                }
                tx.lock().await.send(&ack).await
            }
            _ => return,
        };
        if !ok {
            return;
        }
    }
}

async fn answer_relayed(stream: SecureStream) {
    let (tx, rx) = stream.split();
    answer(Tx::Relay(tx), Rx::Relay(rx)).await;
}

/// One device straight to this hub: the handshake a relayed one has, at the
/// largest fragment.
async fn answer_direct(socket: TcpStream, identity: Arc<HubIdentity>) -> Option<()> {
    socket.set_nodelay(true).ok()?;
    let ws = tokio_tungstenite::accept_async(socket).await.ok()?;
    let (mut sink, mut source) = ws.split();
    let hello = loop {
        match source.next().await?.ok()? {
            Message::Binary(hello) => break hello,
            Message::Close(_) => return None,
            _ => {}
        }
    };
    let (session, reply) = respond_limited(&identity, &hello, MAX_FRAGMENT_V2).ok()?;
    sink.send(Message::Binary(Bytes::from(reply))).await.ok()?;
    let (sealer, opener) = session.split();
    let tx = Tx::Direct(MessageSealer::new(sealer), sink);
    let rx = Rx::Direct(MessageOpener::new(opener, DEFAULT_MAX_MESSAGE), source);
    answer(tx, rx).await;
    Some(())
}

/// Takes devices until the relay is lost.
async fn take(mut hub: HubConnection) -> String {
    while let Some(pending) = hub.accept().await {
        tokio::spawn(async move {
            match pending.handshake().await {
                Ok(stream) => answer_relayed(stream).await,
                Err(err) => eprintln!("a device's handshake failed: {err}"),
            }
        });
    }
    format!("{:?}", hub.disconnect())
}

struct Args {
    relay: String,
    hubs: usize,
    direct: bool,
}

fn args() -> Option<Args> {
    let mut relay = None;
    let mut hubs = 1;
    let mut direct = false;
    let mut words = std::env::args().skip(1);
    while let Some(word) = words.next() {
        match word.as_str() {
            "--hubs" => hubs = words.next()?.parse().ok().filter(|n| (1..=64).contains(n))?,
            "--direct" => direct = true,
            _ if relay.is_none() && !word.starts_with('-') => relay = Some(word),
            _ => return None,
        }
    }
    Some(Args {
        relay: relay?,
        hubs,
        direct,
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    let Some(args) = args() else {
        eprintln!("usage: pill-link-bench-hub <relay origin> [--hubs <1-64>] [--direct]");
        return ExitCode::from(2);
    };
    let (lost, mut ended) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mut first = None;
    for i in 0..args.hubs {
        let identity = Arc::new(HubIdentity::generate());
        let hub = match HubConnection::connect_with(&args.relay, identity.clone(), HubOptions::default()).await {
            Ok(hub) => hub,
            Err(err) => {
                eprintln!("hub {i} could not connect to {}: {err}", args.relay);
                return ExitCode::FAILURE;
            }
        };
        let limits = &hub.welcome().limits;
        println!(
            r#"{{"hub":{i},"hub_key":"{}","hub_id":"{}","max_frame":{},"window":{}}}"#,
            identity.hub_key(),
            identity.hub_id(),
            limits.max_frame,
            limits.window
        );
        first.get_or_insert(identity);
        let lost = lost.clone();
        tokio::spawn(async move {
            let _ = lost.send(take(hub).await);
        });
    }
    if let (true, Some(identity)) = (args.direct, first) {
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => listener,
            Err(err) => {
                eprintln!("could not listen: {err}");
                return ExitCode::FAILURE;
            }
        };
        println!(r#"{{"direct_port":{}}}"#, listener.local_addr().map_or(0, |a| a.port()));
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(answer_direct(socket, identity.clone()));
            }
        });
    }
    println!(r#"{{"ready":true}}"#);
    let why = ended.recv().await.unwrap_or_default();
    eprintln!("a hub lost its relay: {why}");
    ExitCode::FAILURE
}
