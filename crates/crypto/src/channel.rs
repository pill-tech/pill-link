//! Sealing and opening frames once a handshake is done, and splitting
//! messages into frames.

use aes_gcm::Aes256Gcm;
use chacha20poly1305::ChaCha20Poly1305;

use crate::{CryptoError, KIND_CLOSE, KIND_FINAL, KIND_MORE, MAGIC, MAGIC_V2, MAX_FRAGMENT, TAG_LEN};

fn nonce(counter: u64) -> [u8; 12] {
    let mut bytes = [0u8; 12];
    bytes[4..].copy_from_slice(&counter.to_be_bytes());
    bytes
}

/// Which version a session speaks: its AEAD, its associated data and its
/// fragment size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    /// `PLK1`: ChaCha20-Poly1305, 16 KiB fragments.
    V1,
    /// `PLK2`: AES-256-GCM, fragments of the size the handshake agreed.
    V2 {
        /// The most plaintext one frame carries.
        fragment: usize,
    },
}

impl Suite {
    /// The most plaintext one frame carries.
    pub fn max_fragment(self) -> usize {
        match self {
            Suite::V1 => MAX_FRAGMENT,
            Suite::V2 { fragment } => fragment,
        }
    }

    fn aad(self) -> &'static [u8] {
        match self {
            Suite::V1 => MAGIC,
            Suite::V2 { .. } => MAGIC_V2,
        }
    }
}

/// Boxed, both: moving a session then moves a pointer, not a copy of its keys.
enum Cipher {
    ChaCha(Box<ChaCha20Poly1305>),
    Aes(Box<Aes256Gcm>),
}

/// A frame failed to seal or open.
struct AeadError;

/// How much stack is wiped after a key is made or used. In release builds
/// the deepest key copy seen was under 9 KiB down (AES-256-GCM with AVX-512,
/// whose round keys are spilled four times over), so this covers them.
///
/// Unoptimised builds are not fully covered: with AVX-512, sealing or opening
/// a small frame in the `dev` profile leaves round keys and a raw key up to
/// about 18 KiB down. Wiping more would slow every release frame for builds
/// nobody ships.
///
/// These depths were measured on Linux (x86_64 and aarch64). For macOS and
/// Windows only the compiler's output was checked, not a running stack.
const STACK_WIPE: usize = 16 * 1024;

/// Runs `work`, then wipes the stack it used, whether it returns or panics. A
/// cipher or a secret wipes its own storage when dropped, but making or using
/// one also leaves copies on the stack. They are wiped after every use, not
/// once at the end: the frames of one session may be sealed and opened on
/// different threads. The handshake runs in here too, for its ephemeral
/// secrets and the keys it derives.
///
/// What `work` answers is not wiped, so it must hold its keys behind a
/// pointer, as [`Cipher`] does.
///
/// Best effort: how deep the copies go is the compiler's choice. Not covered:
/// - what is left in registers, or spilled from them later (unwinding on
///   aarch64 does);
/// - unoptimised builds, as [`STACK_WIPE`] says;
/// - the hub's long-term key outside the handshake (`identity.rs`), and a
///   secret passed by value to the handshake's test-only entry points, whose
///   caller has a copy.
///
/// No test here can show that the wipe works: reading the stack takes
/// `unsafe`. In Pill's repository `pill/scripts/pill-link-stack-scan` does;
/// run it when the Rust toolchain or a crate that handles keys changes.
pub(crate) fn with_stack_wiped<T>(work: impl FnOnce() -> T) -> T {
    // Never inlined, so all `work` uses is below this frame, where the wipe
    // reaches.
    #[inline(never)]
    fn below<T>(work: impl FnOnce() -> T) -> T {
        work()
    }
    /// Wipes when dropped, so also when `work` panics.
    struct Wipe;
    impl Drop for Wipe {
        // Inlined, so the wipe starts where `below` did, not a frame lower.
        #[inline(always)]
        fn drop(&mut self) {
            zeroize::zeroize_stack::<STACK_WIPE>();
        }
    }
    let _wipe = Wipe;
    below(work)
}

// `aes-gcm` 0.11 and `chacha20poly1305` 0.10 are built on different versions
// of the `aead` traits, so each arm names its own.
impl Cipher {
    fn new(suite: Suite, key: &[u8; 32]) -> Self {
        with_stack_wiped(|| match suite {
            Suite::V1 => Cipher::ChaCha(Box::new(chacha20poly1305::KeyInit::new(key.into()))),
            Suite::V2 { .. } => Cipher::Aes(Box::new(aes_gcm::KeyInit::new(key.into()))),
        })
    }

    fn encrypt(&self, nonce: &[u8; 12], msg: &[u8], aad: &[u8]) -> Result<Vec<u8>, AeadError> {
        with_stack_wiped(|| match self {
            Cipher::ChaCha(c) => {
                use chacha20poly1305::aead::{Aead, Payload};
                c.encrypt(nonce.into(), Payload { msg, aad }).map_err(|_| AeadError)
            }
            Cipher::Aes(c) => {
                use aes_gcm::aead::{Aead, Payload};
                c.encrypt(nonce.into(), Payload { msg, aad }).map_err(|_| AeadError)
            }
        })
    }

    fn decrypt(&self, nonce: &[u8; 12], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, AeadError> {
        with_stack_wiped(|| match self {
            Cipher::ChaCha(c) => {
                use chacha20poly1305::aead::{Aead, Payload};
                c.decrypt(nonce.into(), Payload { msg: sealed, aad })
                    .map_err(|_| AeadError)
            }
            Cipher::Aes(c) => {
                use aes_gcm::aead::{Aead, Payload};
                c.decrypt(nonce.into(), Payload { msg: sealed, aad })
                    .map_err(|_| AeadError)
            }
        })
    }
}

/// Seals frames in one direction.
pub struct Sealer {
    cipher: Cipher,
    suite: Suite,
    counter: u64,
}

impl Sealer {
    fn new(suite: Suite, key: &[u8; 32]) -> Self {
        Self {
            cipher: Cipher::new(suite, key),
            suite,
            counter: 0,
        }
    }

    /// The most plaintext one frame carries.
    pub fn max_fragment(&self) -> usize {
        self.suite.max_fragment()
    }

    /// Seals one frame: `kind` and `data` (at most [`Self::max_fragment`]
    /// bytes).
    pub fn seal(&mut self, kind: u8, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if data.len() > self.suite.max_fragment() {
            return Err(CryptoError::TooLarge);
        }
        if self.counter == u64::MAX {
            return Err(CryptoError::NonceExhausted);
        }
        // The plaintext copy is wiped once sealed.
        let mut plaintext = zeroize::Zeroizing::new(Vec::with_capacity(1 + data.len() + TAG_LEN));
        plaintext.push(kind);
        plaintext.extend_from_slice(data);
        let sealed = self
            .cipher
            .encrypt(&nonce(self.counter), &plaintext, self.suite.aad())
            .map_err(|_| CryptoError::TooLarge)?;
        self.counter += 1;
        Ok(sealed)
    }

    #[cfg(test)]
    pub(crate) fn set_counter(&mut self, counter: u64) {
        self.counter = counter;
    }
}

/// Opens frames in one direction. The first frame that fails to open ends
/// it: every later frame is refused too.
pub struct Opener {
    cipher: Cipher,
    suite: Suite,
    counter: u64,
    dead: bool,
}

impl Opener {
    fn new(suite: Suite, key: &[u8; 32]) -> Self {
        Self {
            cipher: Cipher::new(suite, key),
            suite,
            counter: 0,
            dead: false,
        }
    }

    /// The most plaintext one frame carries.
    pub fn max_fragment(&self) -> usize {
        self.suite.max_fragment()
    }

    /// Opens one frame, answering its kind and data.
    pub fn open(&mut self, sealed: &[u8]) -> Result<(u8, Vec<u8>), CryptoError> {
        if self.dead {
            return Err(CryptoError::Closed);
        }
        if self.counter == u64::MAX {
            self.dead = true;
            return Err(CryptoError::NonceExhausted);
        }
        if sealed.len() > 1 + self.suite.max_fragment() + TAG_LEN {
            self.dead = true;
            return Err(CryptoError::TooLarge);
        }
        let Ok(mut plaintext) = self.cipher.decrypt(&nonce(self.counter), sealed, self.suite.aad()) else {
            self.dead = true;
            return Err(CryptoError::Decrypt);
        };
        self.counter += 1;
        if plaintext.is_empty() {
            self.dead = true;
            return Err(CryptoError::BadKind);
        }
        let kind = plaintext.remove(0);
        if !matches!(kind, KIND_FINAL | KIND_MORE | KIND_CLOSE) {
            self.dead = true;
            return Err(CryptoError::BadKind);
        }
        Ok((kind, plaintext))
    }
}

/// Version 3's early data has a key of its own, used for one frame, so its
/// nonce is zero. `head` is the hello ahead of it.
pub(crate) fn seal_early(key: &[u8; 32], head: &[u8], packed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    Cipher::new(EARLY_SUITE, key)
        .encrypt(&nonce(0), packed, head)
        .map_err(|_| CryptoError::TooLarge)
}

/// Opens what [`seal_early`] sealed.
pub(crate) fn open_early(
    key: &[u8; 32],
    head: &[u8],
    sealed: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
    Cipher::new(EARLY_SUITE, key)
        .decrypt(&nonce(0), sealed, head)
        .map(zeroize::Zeroizing::new)
        .map_err(|_| CryptoError::Decrypt)
}

/// Early data's cipher, version 2's. Its size is bounded by the handshake.
const EARLY_SUITE: Suite = Suite::V2 { fragment: MAX_FRAGMENT };

/// Both directions of an end-to-end session.
pub struct Session {
    sealer: Sealer,
    opener: Opener,
    session_id: [u8; 16],
    suite: Suite,
    early_taken: bool,
}

impl Session {
    pub(crate) fn new(send_key: &[u8; 32], recv_key: &[u8; 32], session_id: [u8; 16]) -> Self {
        Self::with_suite(Suite::V1, send_key, recv_key, session_id)
    }

    pub(crate) fn with_suite(suite: Suite, send_key: &[u8; 32], recv_key: &[u8; 32], session_id: [u8; 16]) -> Self {
        Self {
            sealer: Sealer::new(suite, send_key),
            opener: Opener::new(suite, recv_key),
            session_id,
            suite,
            early_taken: false,
        }
    }

    pub(crate) fn with_early_taken(mut self, taken: bool) -> Self {
        self.early_taken = taken;
        self
    }

    /// Whether the hub read what the device's hello said early
    /// ([`Initiator::new_v3`](crate::Initiator::new_v3)). If not, the device
    /// has it to send again.
    pub fn early_taken(&self) -> bool {
        self.early_taken
    }

    /// The version this session speaks.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// The most plaintext one frame carries, either way.
    pub fn max_fragment(&self) -> usize {
        self.suite.max_fragment()
    }

    /// 16 bytes both ends share and nobody else knows: the same on the
    /// device and the hub, different for every stream.
    pub fn session_id(&self) -> [u8; 16] {
        self.session_id
    }

    /// Seals one frame to the other end.
    pub fn seal(&mut self, kind: u8, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.sealer.seal(kind, data)
    }

    /// Opens one frame from the other end.
    pub fn open(&mut self, sealed: &[u8]) -> Result<(u8, Vec<u8>), CryptoError> {
        self.opener.open(sealed)
    }

    /// The two directions, to send and receive from different tasks.
    pub fn split(self) -> (Sealer, Opener) {
        (self.sealer, self.opener)
    }
}

/// Splits messages into sealed frames.
pub struct MessageSealer {
    sealer: Sealer,
    closed: bool,
}

impl MessageSealer {
    /// Wraps a sealer.
    pub fn new(sealer: Sealer) -> Self {
        Self { sealer, closed: false }
    }

    /// The sealed frames for one message, in order. An empty message is
    /// one empty frame.
    pub fn seal_message(&mut self, message: &[u8]) -> Result<Vec<Vec<u8>>, CryptoError> {
        if self.closed {
            return Err(CryptoError::Closed);
        }
        if message.is_empty() {
            return Ok(vec![self.sealer.seal(KIND_FINAL, &[])?]);
        }
        let fragment = self.sealer.max_fragment();
        let mut frames = Vec::with_capacity(message.len().div_ceil(fragment));
        let mut chunks = message.chunks(fragment).peekable();
        while let Some(chunk) = chunks.next() {
            let kind = if chunks.peek().is_some() { KIND_MORE } else { KIND_FINAL };
            frames.push(self.sealer.seal(kind, chunk)?);
        }
        Ok(frames)
    }

    /// The sealed frame that ends the stream, with a reason (cut to 123
    /// bytes). Nothing more can be sealed after it.
    pub fn seal_close(&mut self, reason: &str) -> Result<Vec<u8>, CryptoError> {
        if self.closed {
            return Err(CryptoError::Closed);
        }
        self.closed = true;
        let reason = pill_link_protocol::close::sanitize_reason(reason);
        self.sealer.seal(KIND_CLOSE, reason.as_bytes())
    }
}

/// What a frame completed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A whole message.
    Message(Vec<u8>),
    /// The other end closed the stream, with this reason.
    Close(String),
}

/// Opens frames and puts messages back together.
pub struct MessageOpener {
    opener: Opener,
    partial: Vec<u8>,
    max_message: usize,
    closed: bool,
}

impl MessageOpener {
    /// Wraps an opener; messages longer than `max_message` are refused.
    pub fn new(opener: Opener, max_message: usize) -> Self {
        Self {
            opener,
            partial: Vec::new(),
            max_message,
            closed: false,
        }
    }

    /// Changes the largest message taken from here on, such as a tight
    /// limit before the other end has proved who it is and a larger one
    /// after. A message already partly received is held to the new limit
    /// as its next fragment arrives.
    pub fn set_max_message(&mut self, max_message: usize) {
        self.max_message = max_message;
    }

    /// The largest message currently taken.
    pub fn max_message(&self) -> usize {
        self.max_message
    }

    /// Opens one frame. Answers an event when the frame completes a
    /// message or closes the stream, and nothing for a fragment.
    pub fn push(&mut self, sealed: &[u8]) -> Result<Option<Event>, CryptoError> {
        if self.closed {
            return Err(CryptoError::Closed);
        }
        let (kind, data) = self.opener.open(sealed)?;
        match kind {
            KIND_CLOSE => {
                self.closed = true;
                if !self.partial.is_empty() {
                    // A close in the middle of a message: the sender was cut
                    // off; the half message is dropped.
                    self.partial.clear();
                }
                Ok(Some(Event::Close(String::from_utf8_lossy(&data).into_owned())))
            }
            // No sender makes one. It adds nothing to the message, so
            // `max_message` would never stop a peer sending them forever.
            KIND_MORE if data.is_empty() => {
                self.closed = true;
                self.partial = Vec::new();
                Err(CryptoError::BadKind)
            }
            _ => {
                if self.partial.len() + data.len() > self.max_message {
                    self.closed = true;
                    self.partial = Vec::new();
                    return Err(CryptoError::TooLarge);
                }
                if kind == KIND_MORE {
                    self.partial.extend_from_slice(&data);
                    return Ok(None);
                }
                let message = if self.partial.is_empty() {
                    data
                } else {
                    [std::mem::take(&mut self.partial), data].concat()
                };
                Ok(Some(Event::Message(message)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Session, Session) {
        let a = [1u8; 32];
        let b = [2u8; 32];
        (Session::new(&a, &b, [0; 16]), Session::new(&b, &a, [0; 16]))
    }

    #[test]
    fn round_trip_both_ways() {
        let (mut x, mut y) = pair();
        for i in 0..100u32 {
            let data = i.to_be_bytes();
            let sealed = x.seal(KIND_FINAL, &data).unwrap();
            assert_eq!(sealed.len(), 1 + 4 + TAG_LEN);
            assert_eq!(y.open(&sealed).unwrap(), (KIND_FINAL, data.to_vec()));
            let sealed = y.seal(KIND_MORE, &data).unwrap();
            assert_eq!(x.open(&sealed).unwrap(), (KIND_MORE, data.to_vec()));
        }
    }

    #[test]
    fn same_plaintext_never_seals_the_same() {
        let (mut x, _) = pair();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            assert!(seen.insert(x.seal(KIND_FINAL, b"same").unwrap()));
        }
    }

    #[test]
    fn nonces_are_unique_per_counter() {
        let nonces: std::collections::HashSet<_> = (0..10_000u64).map(nonce).collect();
        assert_eq!(nonces.len(), 10_000);
        assert_eq!(nonce(1), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    }

    /// Both ciphers wipe their keys when dropped. For AES-GCM this holds only
    /// with `aes-gcm`'s `zeroize` feature, so it stops compiling without it.
    #[test]
    fn ciphers_wipe_their_keys_on_drop() {
        fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        wiped_on_drop::<ChaCha20Poly1305>();
        wiped_on_drop::<Aes256Gcm>();
    }

    /// A cipher holds its keys behind a pointer, whichever version: held
    /// inline, every move of a session would leave a copy on the stack.
    #[test]
    fn a_cipher_moves_without_its_keys() {
        assert!(size_of::<Cipher>() <= 2 * size_of::<usize>());
    }

    /// A panic goes on through the wipe, and the thread is fit for use after.
    #[test]
    fn a_panic_passes_through_the_wipe() {
        let caught = std::panic::catch_unwind(|| with_stack_wiped(|| panic!("in the work")));
        assert_eq!(caught.unwrap_err().downcast_ref(), Some(&"in the work"));
        round_trip_both_ways();
    }

    /// Wiping the stack must not need more of it than a small thread has: the
    /// largest frames seal and open on 128 KiB. With nothing optimised, as in
    /// pill-link's own tests, a scan saw them use about 25 KiB; Pill tests its
    /// copy of this crate with dependencies optimised.
    #[test]
    fn the_stack_wipe_fits_a_small_stack() {
        let work = || {
            let (a, b) = ([1u8; 32], [2u8; 32]);
            let fragment = crate::MAX_FRAGMENT_V2;
            for suite in [Suite::V1, Suite::V2 { fragment }] {
                let mut x = Session::with_suite(suite, &a, &b, [0; 16]);
                let mut y = Session::with_suite(suite, &b, &a, [0; 16]);
                let data = vec![7; suite.max_fragment()];
                let sealed = x.seal(KIND_FINAL, &data).unwrap();
                assert_eq!(y.open(&sealed).unwrap(), (KIND_FINAL, data));
            }
        };
        let small = std::thread::Builder::new().stack_size(128 * 1024);
        small.spawn(work).unwrap().join().unwrap();
    }

    #[test]
    fn any_flipped_bit_is_caught() {
        let (mut x, _) = pair();
        let sealed = x.seal(KIND_FINAL, b"payload").unwrap();
        for byte in 0..sealed.len() {
            for bit in 0..8 {
                let (_, mut y) = pair();
                let mut tampered = sealed.clone();
                tampered[byte] ^= 1 << bit;
                assert_eq!(y.open(&tampered), Err(CryptoError::Decrypt), "byte {byte} bit {bit}");
            }
        }
    }

    #[test]
    fn truncated_frames_are_caught() {
        let (mut x, _) = pair();
        let sealed = x.seal(KIND_FINAL, b"payload").unwrap();
        for len in 0..sealed.len() {
            let (_, mut y) = pair();
            assert!(y.open(&sealed[..len]).is_err(), "len {len}");
        }
    }

    #[test]
    fn replayed_reordered_and_dropped_frames_are_caught() {
        let (mut x, mut y) = pair();
        let first = x.seal(KIND_FINAL, b"1").unwrap();
        let second = x.seal(KIND_FINAL, b"2").unwrap();
        let third = x.seal(KIND_FINAL, b"3").unwrap();
        assert!(y.open(&first).is_ok());
        // Replay.
        assert_eq!(y.open(&first), Err(CryptoError::Decrypt));
        // Once failed, the direction stays dead, even for the right frame.
        assert_eq!(y.open(&second), Err(CryptoError::Closed));

        let (_, mut y) = pair();
        // Reordered.
        assert_eq!(y.open(&second), Err(CryptoError::Decrypt));

        let (_, mut y) = pair();
        assert!(y.open(&first).is_ok());
        // Dropped the second.
        assert_eq!(y.open(&third), Err(CryptoError::Decrypt));
    }

    #[test]
    fn a_frame_cannot_be_reflected_back() {
        // The two directions use different keys: a frame sent back to its
        // sender does not open.
        let (mut x, _) = pair();
        let sealed = x.seal(KIND_FINAL, b"echo").unwrap();
        assert_eq!(x.open(&sealed), Err(CryptoError::Decrypt));
    }

    #[test]
    fn counter_exhaustion_is_refused() {
        let (mut x, _) = pair();
        x.sealer.set_counter(u64::MAX - 1);
        assert!(x.seal(KIND_FINAL, b"last").is_ok());
        assert_eq!(x.seal(KIND_FINAL, b"one more"), Err(CryptoError::NonceExhausted));
    }

    #[test]
    fn fragments_are_bounded() {
        let (mut x, _) = pair();
        assert!(x.seal(KIND_FINAL, &vec![0; MAX_FRAGMENT]).is_ok());
        assert_eq!(
            x.seal(KIND_FINAL, &vec![0; MAX_FRAGMENT + 1]),
            Err(CryptoError::TooLarge)
        );
    }

    #[test]
    fn unknown_kinds_are_refused() {
        let (mut x, mut y) = pair();
        let sealed = x.seal(9, b"?").unwrap();
        assert_eq!(y.open(&sealed), Err(CryptoError::BadKind));
    }

    fn messages() -> (MessageSealer, MessageOpener) {
        let (x, y) = pair();
        (
            MessageSealer::new(x.split().0),
            MessageOpener::new(y.split().1, 100_000),
        )
    }

    #[test]
    fn messages_are_fragmented_and_reassembled() {
        let (mut sealer, mut opener) = messages();
        for size in [
            0,
            1,
            MAX_FRAGMENT - 1,
            MAX_FRAGMENT,
            MAX_FRAGMENT + 1,
            3 * MAX_FRAGMENT + 5,
        ] {
            let message: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let frames = sealer.seal_message(&message).unwrap();
            assert_eq!(frames.len(), size.div_ceil(MAX_FRAGMENT).max(1));
            let mut events = Vec::new();
            for frame in &frames {
                events.extend(opener.push(frame).unwrap());
            }
            assert_eq!(events, vec![Event::Message(message)]);
        }
    }

    #[test]
    fn an_empty_fragment_before_the_last_is_refused() {
        // First in a message, and in the middle of one.
        for before in [&[][..], &[&b"part"[..]][..]] {
            let (mut x, y) = pair();
            let mut opener = MessageOpener::new(y.split().1, 100_000);
            for data in before {
                assert_eq!(opener.push(&x.seal(KIND_MORE, data).unwrap()), Ok(None));
            }
            let empty = x.seal(KIND_MORE, b"").unwrap();
            assert_eq!(opener.push(&empty), Err(CryptoError::BadKind));
            assert_eq!(opener.partial.capacity(), 0, "what came before it is let go of");
            // The stream is over, even for a frame that would open.
            let next = x.seal(KIND_FINAL, b"rest").unwrap();
            assert_eq!(opener.push(&next), Err(CryptoError::Closed));
        }
        // An empty last fragment still ends a message.
        let (mut x, y) = pair();
        let mut opener = MessageOpener::new(y.split().1, 100_000);
        assert_eq!(opener.push(&x.seal(KIND_MORE, b"part").unwrap()), Ok(None));
        let last = x.seal(KIND_FINAL, b"").unwrap();
        assert_eq!(opener.push(&last), Ok(Some(Event::Message(b"part".to_vec()))));
    }

    #[test]
    fn close_ends_the_stream() {
        let (mut sealer, mut opener) = messages();
        let close = sealer.seal_close("bye").unwrap();
        assert_eq!(sealer.seal_message(b"late"), Err(CryptoError::Closed));
        assert_eq!(opener.push(&close).unwrap(), Some(Event::Close("bye".into())));
        assert_eq!(opener.push(&close), Err(CryptoError::Closed));
    }

    #[test]
    fn oversized_messages_are_refused() {
        let (mut sealer, mut opener) = messages();
        let frames = sealer.seal_message(&vec![1; 100_001]).unwrap();
        let mut result = Ok(None);
        for frame in &frames {
            result = opener.push(frame);
            if result.is_err() {
                break;
            }
        }
        assert_eq!(result, Err(CryptoError::TooLarge));
        assert_eq!(opener.partial.capacity(), 0, "what came before it is let go of");
    }

    /// Pushes every frame of one message, stopping at the first error.
    fn push_all(opener: &mut MessageOpener, frames: &[Vec<u8>]) -> Result<Option<Event>, CryptoError> {
        let mut result = Ok(None);
        for frame in frames {
            result = opener.push(frame);
            if result.is_err() {
                break;
            }
        }
        result
    }

    #[test]
    fn the_limit_can_be_raised_and_lowered() {
        let (mut sealer, mut opener) = messages();
        assert_eq!(opener.max_message(), 100_000);
        // Raised: a message past the first limit now goes through.
        opener.set_max_message(250_000);
        let big = vec![7; 200_000];
        let frames = sealer.seal_message(&big).unwrap();
        assert_eq!(push_all(&mut opener, &frames), Ok(Some(Event::Message(big))));
        // Lowered: the next large one is refused and the stream ends.
        opener.set_max_message(10);
        let frames = sealer.seal_message(&[1; 11]).unwrap();
        assert_eq!(push_all(&mut opener, &frames), Err(CryptoError::TooLarge));
        assert_eq!(
            opener.push(&sealer.seal_message(b"x").unwrap()[0]),
            Err(CryptoError::Closed)
        );
    }
}
