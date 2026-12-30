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
//! not open recorded traffic. That holds for version 3's early data too, from
//! a day after the hub made the key it is sealed to (below).
//!
//! The relay sees the two ephemeral public keys, the signature and the
//! sizes and timing of frames. It cannot read, change, reorder, drop
//! without detection, or forge a single byte, and it cannot pose as the
//! hub without the hub's private key.
//!
//! ## Version 2 (`PLK2`)
//!
//! A device may offer version 2 instead, for hardware AES and larger
//! fragments:
//!
//! ```text
//! device → hub   HELLO = "PLK2" || 0x01 || e_c || max_fragment (u32 BE)       (41 bytes)
//! hub → device   REPLY = "PLK2" || 0x02 || e_h || fragment (u32 BE) || sig   (105 bytes)
//!
//! th   = SHA-256("pill-link/v2/e2e-transcript" || hub_key || HELLO || e_h || fragment)
//! sig  = Ed25519(hub's key, "pill-link/v2/e2e-signature" || th)
//! c2h, h2c, sid as version 1, with "pill-link/v2 c2h", "pill-link/v2 h2c", "pill-link/v2 sid"
//! ```
//!
//! `max_fragment` is the most plaintext the device takes in one frame;
//! the hub answers the `fragment` both ends use: at most that, at most
//! what its way to the device carries (a relay's `max_frame`), and at
//! least [`MIN_FRAGMENT`]. Frames are then `AES-256-GCM(key, nonce, aad =
//! "PLK2", kind || data)`, nonces and kinds as version 1. The whole hello
//! and the hub's choice are under the signature: a relay cannot change
//! either without the device seeing a bad signature.
//!
//! A hub that knows only version 1 refuses a `PLK2` hello as malformed and
//! closes the stream; the device then opens another with a `PLK1` hello.
//! A relay can force version 1 without closing anything: it rewrites the
//! `PLK2` hello to a `PLK1` one with the same `e_c`, and the hub's signed
//! version 1 reply is taken (or it closes the stream, as a version 1 hub
//! would). Never anything weaker than version 1.
//!
//! ## Version 3 (`PLK3`)
//!
//! Version 2 with the device's first messages in its hello, so the hub's
//! first answer to them comes with its reply:
//!
//! ```text
//! device → hub   HELLO = HEAD || early
//!                HEAD  = "PLK3" || 0x01 || e_c || max_fragment (u32 BE) || ts (u64 BE) || id   (57 bytes)
//! hub → device   REPLY = "PLK3" || 0x02 || e_h || fragment (u32 BE) || taken (u8) || sig       (106 bytes)
//!
//! K, id = a short-lived X25519 key of the hub's and its 8-byte name, handed to
//!         the device on an earlier stream
//! es    = X25519(e_c, K)
//! k     = HKDF-SHA256(salt = SHA-256("pill-link/v3/e2e-early" || hub_key || K || HEAD), ikm = es,
//!                     info = "pill-link/v3 early", 32)
//! early = AES-256-GCM(k, nonce = 0, aad = HEAD, (len (u32 BE) || message)*)
//!
//! th   = SHA-256("pill-link/v3/e2e-transcript" || hub_key || SHA-256(HELLO) || e_h || fragment || taken)
//! sig  = Ed25519(hub's key, "pill-link/v3/e2e-signature" || th)
//! ee   = X25519(e_c, e_h)
//! c2h, h2c, sid as version 2, with "pill-link/v3 …" labels and
//!      ikm = ee || es when taken is 1, ee when it is 0
//! ```
//!
//! Every frame after the handshake is version 2's, under these keys.
//!
//! The hub's early keys ([`EarlyKeys`]) are only ever in its process's memory:
//! it hands each out for twelve hours, and wipes it twelve hours after that.
//! Until then, someone who steals it from that memory can read early data
//! sealed to it, though nothing after. From then on nobody can, whoever holds
//! the hub's long-term key too.
//!
//! Whoever carries early data can send it again while the key lives. The keys
//! remember each hello read, and none far from the hub's clock is read, so a
//! hub reads each once. It must still act on nothing there that may not happen
//! twice. `taken` says, under the signature, whether it was read. A hub that
//! does not know `id` (it started again, or the key's time is up) says 0 and
//! goes on: the device says the same again as ordinary frames, and nothing else
//! is lost.

mod channel;
mod early;
mod handshake;
mod identity;

#[cfg(test)]
mod vectors;

pub use channel::{Event, MessageOpener, MessageSealer, Opener, Sealer, Session, Suite};
pub use early::{
    EARLY_KEY_ID_LEN, EARLY_KEY_TURN, EARLY_WINDOW_MS, EarlyKey, EarlyKeys, MAX_EARLY, MAX_EARLY_MESSAGES,
};
pub use handshake::{
    Initiator, Responded, respond, respond_early, respond_early_with_secret, respond_limited,
    respond_limited_with_secret, respond_with_secret,
};

/// The largest sealed frame for fragments of `fragment` bytes.
pub const fn sealed_len(fragment: usize) -> usize {
    1 + fragment + TAG_LEN
}
pub use identity::HubIdentity;

/// The first four bytes of every handshake message, and the AEAD's
/// associated data.
pub const MAGIC: &[u8; 4] = b"PLK1";
/// Length of the device's hello.
pub const HELLO_LEN: usize = 37;
/// Length of the hub's reply.
pub const REPLY_LEN: usize = 101;
/// [`MAGIC`] of version 2 (AES-256-GCM, a fragment size agreed in the
/// handshake).
pub const MAGIC_V2: &[u8; 4] = b"PLK2";
/// Length of a version 2 hello.
pub const HELLO_V2_LEN: usize = 41;
/// Length of a version 2 reply.
pub const REPLY_V2_LEN: usize = 105;
/// [`MAGIC`] of version 3 (version 2, with early data).
pub const MAGIC_V3: &[u8; 4] = b"PLK3";
/// Length of a version 3 hello before its early data.
pub const HELLO_V3_LEN: usize = 57;
/// Length of a version 3 reply.
pub const REPLY_V3_LEN: usize = 106;
/// The smallest fragment version 2 agrees: version 1's.
pub const MIN_FRAGMENT: usize = MAX_FRAGMENT;
/// The largest fragment version 2 agrees: a power of two, so a hub halves it
/// down to what an older relay (256 KiB, 16 KiB) carries.
pub const MAX_FRAGMENT_V2: usize = 512 * 1024;
/// The largest sealed frame of version 2.
pub const MAX_SEALED_V2: usize = 1 + MAX_FRAGMENT_V2 + TAG_LEN;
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
    /// A frame that opens but holds an unknown kind or nothing at all, or a
    /// fragment with no data that is not a message's last.
    #[error("frame has an unknown kind or nothing in it")]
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
