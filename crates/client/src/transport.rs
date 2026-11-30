//! Moving sealed frames: straight over a device's WebSocket, or as one
//! stream among many over a hub's connection.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bytes::Bytes;
use pill_link_protocol::Frame;
use pill_link_protocol::close;
use tokio::sync::{Semaphore, mpsc};

use crate::ClientError;
use crate::hub::Shared;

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

/// One stream on a hub's connection, shared by its sending and receiving
/// halves. When both are dropped without closing, the relay is told.
pub(crate) struct HubStream {
    pub id: u32,
    pub credit: Arc<Semaphore>,
    pub pending: Arc<AtomicU64>,
    pub shared: Arc<Shared>,
    pub closed: Arc<AtomicBool>,
}

impl HubStream {
    pub(crate) fn close_now(&self, code: u16, reason: &str) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.shared.forget(self.id);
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
    Device(mpsc::Sender<DeviceOut>),
    Hub(Arc<HubStream>),
}

impl FrameTx {
    pub async fn send(&self, frame: Vec<u8>) -> Result<(), ClientError> {
        let gone = || ClientError::Closed {
            code: close::HUB_GONE,
            reason: "the stream ended".into(),
        };
        match self {
            FrameTx::Device(out) => out.send(DeviceOut::Frame(Bytes::from(frame))).await.map_err(|_| gone()),
            FrameTx::Hub(stream) => {
                let len = u32::try_from(frame.len()).map_err(|_| ClientError::Protocol("frame too large".into()))?;
                // Wait for the relay to grant room: it has passed on what
                // was sent before.
                let permit = stream.credit.acquire_many(len).await.map_err(|_| gone())?;
                permit.forget();
                if stream.closed.load(Ordering::SeqCst) {
                    return Err(gone());
                }
                stream.shared.send(Frame::Data {
                    stream: stream.id,
                    payload: Bytes::from(frame),
                });
                Ok(())
            }
        }
    }

    pub async fn close(&self, code: u16, reason: &str) {
        match self {
            FrameTx::Device(out) => {
                let _ = out.send(DeviceOut::Close(code, reason.to_owned())).await;
            }
            FrameTx::Hub(stream) => stream.close_now(code, reason),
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
                let item = rx.recv().await?;
                if let Incoming::Frame(bytes) = &item {
                    // Consumed: give the relay room for as much again.
                    let len = bytes.len() as u64;
                    stream
                        .pending
                        .fetch_sub(len.min(stream.pending.load(Ordering::SeqCst)), Ordering::SeqCst);
                    if let Ok(credit) = u32::try_from(len)
                        && credit > 0
                        && !stream.closed.load(Ordering::SeqCst)
                    {
                        stream.shared.send(Frame::Window {
                            stream: stream.id,
                            credit,
                        });
                    }
                }
                Some(item)
            }
        }
    }
}
