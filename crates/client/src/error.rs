use pill_link_crypto::CryptoError;

/// What went wrong on a tunnel.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The relay address is not a `ws`, `wss`, `http` or `https` URL.
    #[error("bad relay address: {0}")]
    BadUrl(String),
    /// A pairing link that could not be read, or names a key that does not
    /// match its hub id.
    #[error("bad pairing link: {0}")]
    BadLink(&'static str),
    /// The relay refused the WebSocket before it opened (an HTTP status,
    /// such as 429 when rate limited).
    #[error("the relay refused the connection (HTTP {0})")]
    Refused(u16),
    /// The connection could not be made or broke.
    #[error("connection failed: {0}")]
    Connect(String),
    /// The relay or the other end closed the transport without an
    /// end-to-end close: the stream was cut short.
    #[error("closed by the relay ({code}): {reason}")]
    Closed {
        /// The close code (see `pill_link_protocol::close`), or 1006 when
        /// the connection just ended.
        code: u16,
        /// The reason given.
        reason: String,
    },
    /// The relay said something the protocol does not allow.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// The relay refused the hub's proof of its key.
    #[error("the relay refused the hub ({code}): {reason}")]
    Rejected {
        /// The close code.
        code: u16,
        /// The reason given.
        reason: String,
    },
    /// A handshake or frame failed end-to-end checks.
    #[error("end-to-end check failed: {0}")]
    Crypto(#[from] CryptoError),
    /// Something took too long.
    #[error("timed out: {0}")]
    Timeout(&'static str),
}

impl From<tokio_tungstenite::tungstenite::Error> for ClientError {
    fn from(err: tokio_tungstenite::tungstenite::Error) -> Self {
        use tokio_tungstenite::tungstenite::Error;
        match err {
            Error::Http(response) => ClientError::Refused(response.status().as_u16()),
            Error::Url(e) => ClientError::BadUrl(e.to_string()),
            other => ClientError::Connect(other.to_string()),
        }
    }
}
