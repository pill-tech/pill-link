//! A hub's end of a card: a plain HTTP request someone made to
//! `https://<relay>/c/<hub_id>/<token>`, answered through the hub's relay
//! connection. Not end-to-end encrypted: cards are for whoever holds the
//! link (`docs/protocol.md`, "Cards").

use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use pill_link_protocol::card::{CardRequestHead, CardResponseHead, MAX_CARD_HEAD};
use pill_link_protocol::frame::FRAME_OVERHEAD;
use pill_link_protocol::{Frame, close};

use crate::ClientError;
use crate::transport::{FrameTx, HubStream};

/// A card request the relay passed on. Answer it with [`reply`](Self::reply):
/// a head, then the body, then [`CardReply::finish`]. Dropping the reply
/// unfinished aborts the answer (the caller sees it cut off, never complete).
pub struct CardRequest {
    /// What was asked: method, token, subpath, query, origin, headers.
    pub head: CardRequestHead,
    /// The whole request body (a `POST`'s; empty otherwise): at most 64 KiB,
    /// or 4 MiB on an MCP request ([`CardRequestHead::is_mcp`]).
    pub body: Bytes,
    /// Where the answer goes.
    pub reply: CardReply,
}

impl std::fmt::Debug for CardRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The token is a capability: never in logs.
        f.debug_struct("CardRequest")
            .field("method", &self.head.method)
            .field("path", &self.head.path)
            .field("body", &self.body.len())
            .finish_non_exhaustive()
    }
}

/// The answer to one card request, on its stream.
pub struct CardReply {
    stream: Arc<HubStream>,
    tx: FrameTx,
    /// The largest body chunk: one `Data` frame that fits the relay's
    /// `max_frame` and the stream's window.
    chunk: usize,
    head_sent: bool,
    done: bool,
}

impl CardReply {
    pub(crate) fn new(stream: Arc<HubStream>, max_frame: usize, window: u32) -> Self {
        let room = (window as usize).saturating_sub(FRAME_OVERHEAD);
        Self {
            tx: FrameTx::Hub(stream.clone()),
            stream,
            chunk: max_frame.min(room).max(1),
            head_sent: false,
            done: false,
        }
    }

    /// The stream's id on the hub's connection.
    pub fn stream_id(&self) -> u32 {
        self.stream.id
    }

    /// Whether the relay ended the stream (the caller went away, a timeout).
    pub fn is_closed(&self) -> bool {
        self.stream.closed.load(Ordering::SeqCst)
    }

    /// Sends the status (200 to 599) and headers. Once, before any body.
    pub async fn head(&mut self, status: u16, head: &CardResponseHead) -> Result<(), ClientError> {
        if self.head_sent {
            return Err(ClientError::Protocol("a card answer has one head".into()));
        }
        if !(200..=599).contains(&status) {
            return Err(ClientError::Protocol(format!("card status {status} is not 200 to 599")));
        }
        let json = serde_json::to_vec(head).map_err(|e| ClientError::Protocol(e.to_string()))?;
        if json.len() > MAX_CARD_HEAD {
            return Err(ClientError::Protocol("card head too large".into()));
        }
        if self.is_closed() {
            return Err(gone());
        }
        self.head_sent = true;
        // In the connection's one ordered queue, so it always precedes the body.
        self.stream
            .shared
            .send_data(Frame::CardHead {
                stream: self.stream.id,
                status,
                head: Bytes::from(json),
            })
            .await
            .map_err(|_| gone())
    }

    /// Sends part of the body, in frames within the relay's limits and the
    /// stream's credit (waiting for the relay to grant more).
    pub async fn body(&mut self, bytes: &[u8]) -> Result<(), ClientError> {
        if !self.head_sent {
            return Err(ClientError::Protocol("a card's head goes before its body".into()));
        }
        for chunk in bytes.chunks(self.chunk) {
            self.tx.send(chunk.to_vec()).await?;
        }
        Ok(())
    }

    /// Ends the answer: the body is complete.
    pub fn finish(mut self) {
        self.done = true;
        self.stream.close_now(close::NORMAL, "");
    }

    /// Ends the answer as failed: a 502 if no head went yet, else the
    /// caller's body is cut off.
    pub fn abort(mut self, reason: &str) {
        self.done = true;
        self.stream.close_now(close::INTERNAL, reason);
    }

    /// The whole answer at once: head, body, finish.
    pub async fn respond(mut self, status: u16, head: &CardResponseHead, body: &[u8]) -> Result<(), ClientError> {
        self.head(status, head).await?;
        if !body.is_empty() {
            self.body(body).await?;
        }
        self.finish();
        Ok(())
    }
}

impl Drop for CardReply {
    fn drop(&mut self) {
        // Never a 1000: that would tell the caller a cut-off body is whole.
        if !self.done {
            self.stream.close_now(close::INTERNAL, "card answer abandoned");
        }
    }
}

fn gone() -> ClientError {
    ClientError::Closed {
        code: close::HUB_GONE,
        reason: "the card's stream ended".into(),
    }
}
