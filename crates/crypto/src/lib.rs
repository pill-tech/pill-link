//! End-to-end encryption for pill.link tunnels.
//!
//! A device (the *initiator*) and a hub (the *responder*) agree on keys
//! through the relay without the relay learning them, and the device knows
//! it reached the hub whose key the pairing link named (`#k=<hub_key>`):
//!
//! ```text
//! device → hub   HELLO = "PLK1" || 0x01 || e_c                       (37 bytes)
//! hub → device   REPLY = "PLK1" || 0x02 || e_h || sig                 (101 bytes)
//!
//! th   = SHA-256("pill-link/v1/e2e-transcript" || hub_key || e_c || e_h)
//! sig  = Ed25519(hub's key, "pill-link/v1/e2e-signature" || th)
//! dh   = X25519(e_c, e_h)            (all-zero results are refused)
//! c2h  = HKDF-SHA256(salt = th, ikm = dh, info = "pill-link/v1 c2h", 32)
//! h2c  = HKDF-SHA256(salt = th, ikm = dh, info = "pill-link/v1 h2c", 32)
//! sid  = HKDF-SHA256(salt = th, ikm = dh, info = "pill-link/v1 sid", 16)
//! ```
//!
//! Every later frame is `ChaCha20-Poly1305(key, nonce, aad = "PLK1",
//! kind || data)`, where the nonce is four zero bytes and a 64-bit
//! big-endian counter that starts at 0 in each direction. The counter is
//! not sent: the transport is reliable and ordered, so a dropped,
//! reordered, replayed or altered frame fails to open, and the session is
//! dead from then on. `kind` is [`KIND_FINAL`], [`KIND_MORE`] (more
//! fragments of the same message follow) or [`KIND_CLOSE`] (the sender is
//! done; a transport that ends without one was cut short).
//!
//! Both ephemeral keys are fresh for every stream, so each stream has its
//! own keys (forward secrecy): learning the hub's long-term key later does
//! not open recorded traffic.
//!
//! The relay sees the two ephemeral public keys, the signature and the
//! sizes and timing of frames. It cannot read, change, reorder, drop
//! without detection, or forge a single byte, and it cannot pose as the
//! hub without the hub's private key.

mod channel;
mod handshake;
mod identity;

#[cfg(test)]
mod vectors;

pub use channel::{Event, MessageOpener, MessageSealer, Opener, Sealer, Session};
pub use handshake::{Initiator, respond, respond_with_secret};
pub use identity::HubIdentity;

/// The first four bytes of every handshake message, and the AEAD's
/// associated data.
pub const MAGIC: &[u8; 4] = b"PLK1";
/// Length of the device's hello.
pub const HELLO_LEN: usize = 37;
/// Length of the hub's reply.
pub const REPLY_LEN: usize = 101;
/// Bytes the AEAD adds to each frame.
pub const TAG_LEN: usize = 16;
/// The most plaintext one frame carries. Longer messages are split.
pub const MAX_FRAGMENT: usize = 16 * 1024;
/// The largest sealed frame: kind, a full fragment and the tag.
pub const MAX_SEALED: usize = 1 + MAX_FRAGMENT + TAG_LEN;
/// A frame that ends a message.
pub const KIND_FINAL: u8 = 0;
/// A frame followed by more of the same message.
pub const KIND_MORE: u8 = 1;
/// A frame that ends the stream, with a reason.
pub const KIND_CLOSE: u8 = 2;
/// The largest message reassembled from fragments, by default.
pub const DEFAULT_MAX_MESSAGE: usize = 16 * 1024 * 1024;

/// Why a handshake or a frame failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// A handshake message of the wrong length or with the wrong header.
    #[error("malformed handshake message")]
    Malformed,
    /// The hub's signature does not match the key the device expected:
    /// the other end is not the hub the pairing link named.
    #[error("the hub's signature does not match its key")]
    BadSignature,
    /// An ephemeral key that gives an all-zero shared secret.
    #[error("non-contributory key exchange")]
    WeakKey,
    /// A frame failed to open: altered, dropped, reordered or replayed.
    #[error("frame failed authentication")]
    Decrypt,
    /// A frame that opens but holds an unknown kind or nothing at all.
    #[error("frame has an unknown kind")]
    BadKind,
    /// A frame after the session failed or closed.
    #[error("the session is closed")]
    Closed,
    /// A message larger than allowed.
    #[error("message too large")]
    TooLarge,
    /// 2^64 frames were sent in one direction.
    #[error("nonce counter exhausted")]
    NonceExhausted,
}
