//! The two ends of a pill.link tunnel.
//!
//! - A **hub** keeps one connection to the relay ([`HubConnection`], or
//!   [`serve`] to stay connected), proves it holds its key, and accepts the
//!   streams devices open to it. Each accepted stream finishes the
//!   end-to-end handshake as the responder ([`PendingStream::handshake`]).
//! - A **device** or node opens a stream to a hub through the relay
//!   ([`connect_device`]) and checks, end to end, that it reached the hub
//!   whose key it was given in the pairing link ([`PairingLink`]).
//!
//! - A hub that opts in ([`HubOptions::cards`]) also answers **cards**:
//!   plain HTTP requests for `https://<relay>/c/<hub_id>/<token>`
//!   ([`HubConnection::accept_card`], [`serve_with_cards`]). Cards are not
//!   end-to-end encrypted: they are for whoever holds the link.
//!
//! - A hub that opts in ([`HubOptions::downloads`], apart from cards) also
//!   streams **one-shot downloads**: `https://<relay>/d/<hub_id>/<token>[/<filename>]`,
//!   on the same queue as cards, told apart by
//!   [`CardRequestHead::is_download`].
//!
//! - A hub wakes a paired phone with a signed push ([`send_push`]): an
//!   end-to-end encrypted envelope the relay hands to APNs or FCM unread.
//!
//! Either way the result is a [`SecureStream`]: messages in and out,
//! encrypted end to end with keys the relay never sees. What travels inside
//! (Pill's feed: `pair`, `hello`, `get`, …) is up to the hub and the
//! device; the relay sees only ciphertext.
//!
//! ```no_run
//! # async fn demo() -> Result<(), pill_link_client::ClientError> {
//! use std::sync::Arc;
//! use pill_link_client::{HubConnection, HubIdentity, connect_device};
//!
//! let identity = Arc::new(HubIdentity::generate());
//! let mut hub = HubConnection::connect("https://pill.link", identity.clone()).await?;
//! tokio::spawn(async move {
//!     while let Some(pending) = hub.accept().await {
//!         tokio::spawn(async move {
//!             let Ok(mut stream) = pending.handshake().await else { return };
//!             while let Ok(Some(message)) = stream.recv().await {
//!                 let _ = stream.send(&message).await; // echo
//!             }
//!         });
//!     }
//! });
//!
//! let mut device = connect_device("https://pill.link", &identity.hub_key()).await?;
//! device.send(b"hello").await?;
//! assert_eq!(device.recv().await?, Some(b"hello".to_vec()));
//! # Ok(()) }
//! ```

mod card;
mod device;
mod error;
mod hub;
mod outbound;
mod pairing;
mod push;
mod stream;
mod transport;
mod url;

pub use card::{CardReply, CardRequest};
pub use device::{DeviceOptions, connect_device, connect_device_url, connect_device_with};
pub use error::ClientError;
pub use hub::{Disconnect, HubConnection, HubOptions, PendingStream, ServeEnd, Welcome, serve, serve_with_cards};
pub use pairing::PairingLink;
pub use push::{PUSH_TIMEOUT, PushReply, PushSigner, post_push, send_push};
pub use stream::{SecureReceiver, SecureSender, SecureStream};
pub use url::{hub_connect_url, tunnel_url};

pub use pill_link_crypto::{EARLY_KEY_TURN, EarlyKey, EarlyKeys, HubIdentity};
pub use pill_link_protocol::card::{CARD_AUTH_HEADER, CARD_PRIVATE_HEADER, CardRequestHead, CardResponseHead};
pub use pill_link_protocol::{
    HubId, HubKey, Limits, PushEnvironment, PushParams, PushPriority, PushProvider, PushSendRequest, PushSendResponse,
};

/// Installs rustls' `ring` provider once, so `wss://` works whatever other
/// crates in the process enabled.
pub(crate) fn tls_init() {
    #[cfg(feature = "tls")]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
    }
}
