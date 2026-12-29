use pill_link_crypto::{Event, MessageOpener, MessageSealer, Session};
use pill_link_protocol::close;

use crate::ClientError;
use crate::transport::{FrameRx, FrameTx, Incoming};

/// An end-to-end encrypted stream between a device and a hub.
///
/// Messages keep their boundaries: what one end sends in one
/// [`send`](Self::send) the other receives in one [`recv`](Self::recv),
/// however large (up to the receiver's limit, 16 MiB by default).
pub struct SecureStream {
    sender: SecureSender,
    receiver: SecureReceiver,
    session_id: [u8; 16],
}

/// The sending half of a [`SecureStream`].
pub struct SecureSender {
    sealer: MessageSealer,
    tx: std::sync::Arc<FrameTx>,
}

/// The receiving half of a [`SecureStream`].
pub struct SecureReceiver {
    opener: MessageOpener,
    rx: FrameRx,
    ended: bool,
    tx: std::sync::Arc<FrameTx>,
}

impl SecureStream {
    pub(crate) fn new(session: Session, tx: FrameTx, rx: FrameRx, max_message: usize) -> Self {
        let session_id = session.session_id();
        let (sealer, opener) = session.split();
        let tx = std::sync::Arc::new(tx);
        Self {
            session_id,
            sender: SecureSender {
                sealer: MessageSealer::new(sealer),
                tx: tx.clone(),
            },
            receiver: SecureReceiver {
                opener: MessageOpener::new(opener, max_message),
                rx,
                ended: false,
                tx,
            },
        }
    }

    /// 16 bytes the two ends share and the relay does not know, different
    /// for every stream. A hub can bind what a device proves inside the
    /// stream (its device token) to this stream with it.
    pub fn session_id(&self) -> [u8; 16] {
        self.session_id
    }

    /// Sends one message.
    pub async fn send(&mut self, message: &[u8]) -> Result<(), ClientError> {
        self.sender.send(message).await
    }

    /// The next message; `None` once the other end closed the stream on
    /// purpose. An error when the stream was cut short or tampered with.
    pub async fn recv(&mut self) -> Result<Option<Vec<u8>>, ClientError> {
        self.receiver.recv().await
    }

    /// Closes the stream: the other end's `recv` answers `None`.
    pub async fn close(self, reason: &str) -> Result<(), ClientError> {
        self.sender.close(reason).await
    }

    /// Changes the largest message taken from the other end from here on
    /// (see [`SecureReceiver::set_max_message`]).
    pub fn set_max_message(&mut self, max_message: usize) {
        self.receiver.set_max_message(max_message);
    }

    /// The halves, to send and receive from different tasks.
    pub fn split(self) -> (SecureSender, SecureReceiver) {
        (self.sender, self.receiver)
    }
}

impl SecureSender {
    /// Sends one message.
    pub async fn send(&mut self, message: &[u8]) -> Result<(), ClientError> {
        for frame in self.sealer.seal_message(message)? {
            self.tx.send(frame).await?;
        }
        Ok(())
    }

    /// Closes the stream with an end-to-end close, then the transport. On a
    /// device's own WebSocket this ends within seconds even if the peer reads
    /// nothing: what it has not taken by then is dropped with the socket, and
    /// the receiving half's `recv` fails.
    ///
    /// `Ok` says the close was queued, not that the peer has it: the last
    /// messages and the close may still be dropped that way.
    pub async fn close(mut self, reason: &str) -> Result<(), ClientError> {
        let frame = self.sealer.seal_close(reason)?;
        self.tx.leave();
        let sent = self.tx.send(frame).await;
        self.tx.close(close::NORMAL, "").await;
        sent
    }

    /// [`close`](Self::close), waiting for nothing on a device's own
    /// WebSocket: a peer that is reading is told, and one that is not is let
    /// go of without a word. For a peer that is owed no time.
    pub async fn close_at_once(mut self, reason: &str) -> Result<(), ClientError> {
        let frame = self.sealer.seal_close(reason)?;
        self.tx.close_at_once(frame).await
    }
}

impl SecureReceiver {
    /// Changes the largest message taken from here on. A hub can hold an
    /// unauthenticated device to a small limit and raise it once the device
    /// proves who it is; a message past the limit fails the stream.
    pub fn set_max_message(&mut self, max_message: usize) {
        self.opener.set_max_message(max_message);
    }

    /// The largest message currently taken.
    pub fn max_message(&self) -> usize {
        self.opener.max_message()
    }

    /// Lets the stream go at once, whatever its sending half still has to
    /// send, and ends when a device's own WebSocket is really dropped: whoever
    /// counts open sockets can count this one until then.
    pub async fn let_go(self) {
        let Self { rx, tx, .. } = self;
        drop(rx);
        tx.let_go().await;
    }

    /// The next message; `None` once the other end closed the stream.
    pub async fn recv(&mut self) -> Result<Option<Vec<u8>>, ClientError> {
        if self.ended {
            return Ok(None);
        }
        loop {
            match self.rx.recv().await {
                Some(Incoming::Frame(bytes)) => match self.opener.push(&bytes)? {
                    Some(Event::Message(message)) => return Ok(Some(message)),
                    Some(Event::Close(_)) => {
                        self.ended = true;
                        return Ok(None);
                    }
                    None => continue,
                },
                Some(Incoming::Closed { code, reason }) => return Err(ClientError::Closed { code, reason }),
                None => {
                    return Err(ClientError::Closed {
                        code: 1006,
                        reason: "connection lost".into(),
                    });
                }
            }
        }
    }
}
