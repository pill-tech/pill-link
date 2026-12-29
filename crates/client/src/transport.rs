//! Moving sealed frames: straight over a device's WebSocket, or as one
//! stream among many over a hub's connection.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use pill_link_protocol::frame::data_cost;
use pill_link_protocol::{Frame, close};
use tokio::sync::{Semaphore, mpsc, watch};

use crate::ClientError;
use crate::hub::{Grant, Shared};

/// What arrives on a stream.
#[derive(Debug)]
pub(crate) enum Incoming {
    Frame(Bytes),
    Closed { code: u16, reason: String },
}

/// What a device's WebSocket writer is asked to send.
#[derive(Debug)]
pub(crate) enum DeviceOut {
    Frame(Bytes),
    Close(u16, String),
}

/// How long a WebSocket's writer still has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Leave {
    /// As long as the stream is held.
    No,
    /// `CLOSE_DEADLINE`, to send what is queued.
    InTime,
    /// None: only what the socket takes without waiting is sent.
    AtOnce,
}

/// A stream's hold on its WebSocket's writer. Dropping it lets the socket go.
///
/// The writer takes one frame at a time and waits for the socket to take it,
/// so what is queued behind a frame the peer never reads is never reached.
/// `leave` is apart from the queue so that the writer learns of a close, or
/// of the drop, while it is stuck, and gives the socket up in time.
pub(crate) struct DeviceTx {
    out: mpsc::Sender<DeviceOut>,
    leave: watch::Sender<Leave>,
    /// Its senders are held beside each half of the socket.
    socket: watch::Receiver<()>,
}

impl DeviceTx {
    pub fn new(out: mpsc::Sender<DeviceOut>, leave: watch::Sender<Leave>, socket: watch::Receiver<()>) -> Self {
        Self { out, leave, socket }
    }

    /// Queues one sealed frame; an error once the writer is gone.
    pub async fn send(&self, frame: Bytes) -> Result<(), ClientError> {
        self.out.send(DeviceOut::Frame(frame)).await.map_err(|_| stream_ended())
    }

    /// Starts the time the writer has left to send what is queued.
    pub fn leave(&self) {
        self.leave.send_if_modified(|leave| {
            let first = *leave == Leave::No;
            if first {
                *leave = Leave::InTime;
            }
            first
        });
    }

    /// Lets the socket go with no time to send what it does not take at once,
    /// whatever was queued or is still held.
    pub fn let_go(&self) {
        let _ = self.out.try_send(DeviceOut::Close(close::NORMAL, String::new()));
        self.leave.send_replace(Leave::AtOnce);
    }

    /// Ends once the socket is dropped, both halves of it. Until the stream's
    /// receiver is dropped too, that is only once the writer was cut off.
    pub async fn gone(&self) {
        let mut socket = self.socket.clone();
        while socket.changed().await.is_ok() {}
    }

    /// Closes the socket with `code` and `reason`, after what is queued.
    pub async fn close(&self, code: u16, reason: &str) {
        self.leave();
        let _ = self.out.send(DeviceOut::Close(code, reason.to_owned())).await;
    }
}

fn stream_ended() -> ClientError {
    ClientError::Closed {
        code: close::HUB_GONE,
        reason: "the stream ended".into(),
    }
}

/// One stream on a hub's connection, shared by its sending and receiving
/// halves. When both are dropped without closing, the relay is told.
pub(crate) struct HubStream {
    pub id: u32,
    /// Credit toward the relay: what this side may still send.
    pub credit: Arc<Semaphore>,
    /// Credit the relay used that this side has not handed back yet.
    pub pending: Arc<AtomicU64>,
    /// Credit to grant back to the relay, coalesced into one `Window`.
    pub grant: Arc<Grant>,
    pub shared: Arc<Shared>,
    pub closed: Arc<AtomicBool>,
    /// How long a send waits for the relay to grant room.
    pub credit_timeout: Duration,
}

impl HubStream {
    pub(crate) fn close_now(&self, code: u16, reason: &str) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.shared.forget(self.id);
            self.credit.close();
            self.shared.send(Frame::Close {
                stream: self.id,
                code,
                reason: reason.to_owned(),
            });
        }
    }
}

impl Drop for HubStream {
    fn drop(&mut self) {
        self.close_now(close::NORMAL, "");
    }
}

/// The sending side of a transport.
pub(crate) enum FrameTx {
    Device(DeviceTx),
    Hub(Arc<HubStream>),
}

impl FrameTx {
    pub async fn send(&self, frame: Vec<u8>) -> Result<(), ClientError> {
        if frame.is_empty() {
            // An empty data frame is a protocol error on the relay.
            return Err(ClientError::Protocol("empty frame".into()));
        }
        match self {
            FrameTx::Device(out) => out.send(Bytes::from(frame)).await,
            FrameTx::Hub(stream) => {
                let cost = u32::try_from(data_cost(frame.len()))
                    .map_err(|_| ClientError::Protocol("frame too large".into()))?;
                // Wait for the relay to grant room: it has passed on what
                // was sent before.
                let permit = match tokio::time::timeout(stream.credit_timeout, stream.credit.acquire_many(cost)).await {
                    Ok(permit) => permit.map_err(|_| stream_ended())?,
                    Err(_) => {
                        stream.close_now(close::IDLE_TIMEOUT, "no room from the relay");
                        return Err(ClientError::Timeout("waiting for the relay to grant room"));
                    }
                };
                permit.forget();
                if stream.closed.load(Ordering::SeqCst) {
                    return Err(stream_ended());
                }
                stream
                    .shared
                    .send_data(Frame::Data {
                        stream: stream.id,
                        payload: Bytes::from(frame),
                    })
                    .await
                    .map_err(|_| stream_ended())
            }
        }
    }

    /// Says the stream is closing before its last frame is sent: that frame
    /// may have to wait for room behind others the peer does not read. On a
    /// hub's connection every send is already bounded (`credit_timeout`).
    pub fn leave(&self) {
        if let FrameTx::Device(out) = self {
            out.leave();
        }
    }

    pub async fn close(&self, code: u16, reason: &str) {
        match self {
            FrameTx::Device(out) => out.close(code, reason).await,
            FrameTx::Hub(stream) => stream.close_now(code, reason),
        }
    }

    /// Closes with `last` as the last frame. On a device's WebSocket nothing
    /// is waited for: what the socket does not take at once is dropped with
    /// it.
    pub async fn close_at_once(&self, last: Vec<u8>) -> Result<(), ClientError> {
        match self {
            FrameTx::Device(out) => {
                let queued = out.out.try_send(DeviceOut::Frame(Bytes::from(last)));
                out.let_go();
                queued.map_err(|_| stream_ended())
            }
            FrameTx::Hub(stream) => {
                let sent = self.send(last).await;
                stream.close_now(close::NORMAL, "");
                sent
            }
        }
    }

    /// Lets the transport go at once, and ends when it is gone: a device's
    /// WebSocket dropped, or the relay told.
    pub async fn let_go(&self) {
        match self {
            FrameTx::Device(out) => {
                out.let_go();
                out.gone().await;
            }
            FrameTx::Hub(stream) => stream.close_now(close::NORMAL, ""),
        }
    }
}

/// The receiving side of a transport.
pub(crate) enum FrameRx {
    Device(mpsc::Receiver<Incoming>),
    Hub {
        rx: mpsc::UnboundedReceiver<Incoming>,
        stream: Arc<HubStream>,
    },
}

impl FrameRx {
    pub async fn recv(&mut self) -> Option<Incoming> {
        match self {
            FrameRx::Device(rx) => rx.recv().await,
            FrameRx::Hub { rx, stream } => {
                // Bounded by the receive window: the reader refuses data
                // beyond it before it reaches this queue.
                let item = rx.recv().await?;
                if let Incoming::Frame(bytes) = &item {
                    // Consumed: give the relay room for as much again.
                    let cost = data_cost(bytes.len());
                    let mut pending = stream.pending.load(Ordering::SeqCst);
                    while let Err(now) = stream.pending.compare_exchange_weak(
                        pending,
                        pending.saturating_sub(cost),
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    ) {
                        pending = now;
                    }
                    if !stream.closed.load(Ordering::SeqCst) {
                        stream.shared.grant(stream.id, &stream.grant, cost);
                    }
                }
                Some(item)
            }
        }
    }
}
