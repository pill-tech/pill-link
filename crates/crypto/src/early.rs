//! What a device says in its first flight, before the hub has answered
//! (version 3's early data), and the keys a hub reads it with.
//!
//! Early data goes out before the hub has made an ephemeral key for the
//! stream, so it is sealed to one the hub made earlier and handed out:
//! [`EarlyKeys`]. That key lives in the memory of one process for a day at
//! most, and is wiped after. From then on a recording of early data is closed
//! to everyone, whoever holds the hub's long-term key too.
//!
//! What is left is that whoever holds a recording can send it again while the
//! key lives. The keys remember each hello they read, and read none twice.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::channel::with_stack_wiped;
use crate::handshake::agree;

/// The most early data a hello carries, sealed: it must fit an HTTP header
/// (`docs/protocol.md`, "The hello in the upgrade") and a first flight.
pub const MAX_EARLY: usize = 4096;
/// The most messages in it.
pub const MAX_EARLY_MESSAGES: usize = 16;
/// How far a hello's time may be from the hub's clock, either way.
pub const EARLY_WINDOW_MS: u64 = 60_000;
/// Length of an [`EarlyKey`]'s id.
pub const EARLY_KEY_ID_LEN: usize = 8;
/// How long a hub hands one key out for. It reads what was sealed to it for as
/// long again, so a device has between once and twice this to come back in.
pub const EARLY_KEY_TURN: Duration = Duration::from_secs(12 * 60 * 60);
/// How long a key lives, from when it is made to when it is wiped.
const EARLY_KEY_LIFE: Duration = Duration::from_secs(2 * EARLY_KEY_TURN.as_secs());
/// The most early hellos remembered at once. Each is one that was read, so
/// only someone the hub gave a key to can fill it.
const MAX_REMEMBERED: usize = 16_384;

/// The public half of a hub's key for early data, as the hub hands it to a
/// device: inside a stream, so the device knows it for the hub's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EarlyKey {
    /// Which key it is: random, and said in the clear in a hello.
    pub id: [u8; EARLY_KEY_ID_LEN],
    /// The X25519 public key.
    pub key: [u8; 32],
    /// How long the hub will still read what is sealed to it, in milliseconds.
    pub ttl_ms: u64,
}

/// A hub's short-lived keys for early data, and which hellos it has read with
/// them. One for a hub's key, shared by every connection that takes early
/// data, for as long as the process runs.
///
/// The secrets are only ever here, in memory: nothing writes them down or
/// hands them out. There are two at most, the one handed out now and the one
/// before it, and each is wiped a day after it was made, or with this. That
/// takes someone to look: call [`turn`](Self::turn) every so often, or a hub
/// nobody connects to keeps a key past its time.
///
/// No stream depends on them once its handshake is done, so a key that goes
/// ends nothing. A hello sealed to one that is gone, or that another process
/// made, is answered as any other. What it said early is not read, and the
/// device says it again.
///
/// A hello is read once: by the process that made the key, while it lives,
/// near the time it was made, and never again. When there is no room to
/// remember one more, none is read.
pub struct EarlyKeys {
    max: usize,
    state: Mutex<State>,
}

struct State {
    current: Held,
    previous: Option<Held>,
    /// The latest time the hub's clock has said. It never goes back, or a
    /// hello forgotten as too old could be read again.
    now: u64,
    /// The time and key of each hello read, oldest first.
    taken: BTreeSet<(u64, [u8; 32])>,
}

struct Held {
    id: [u8; EARLY_KEY_ID_LEN],
    /// Boxed, so moving it leaves no copy behind. Wiped when dropped.
    secret: Box<StaticSecret>,
    public: [u8; 32],
    made: Moment,
}

/// A time by both clocks. The one that never goes back may stand still while a
/// machine sleeps, and the other may be set back: a key's age is whichever says
/// more, so neither keeps one past its time.
#[derive(Clone, Copy)]
pub(crate) struct Moment {
    /// Unix time, in milliseconds.
    pub wall: u64,
    pub steady: Instant,
}

impl Moment {
    pub(crate) fn now() -> Self {
        Self::at(pill_link_protocol::unix_ms())
    }

    pub(crate) fn at(wall: u64) -> Self {
        Self {
            wall,
            steady: Instant::now(),
        }
    }

    fn since(self, earlier: Moment) -> Duration {
        let wall = Duration::from_millis(self.wall.saturating_sub(earlier.wall));
        wall.max(self.steady.saturating_duration_since(earlier.steady))
    }
}

impl Held {
    fn new(made: Moment) -> Self {
        let mut id = [0; EARLY_KEY_ID_LEN];
        OsRng.fill_bytes(&mut id);
        with_stack_wiped(|| Self::with_secret(id, StaticSecret::random_from_rng(OsRng), made))
    }

    fn with_secret(id: [u8; EARLY_KEY_ID_LEN], secret: StaticSecret, made: Moment) -> Self {
        let public = PublicKey::from(&secret).to_bytes();
        Self {
            id,
            secret: Box::new(secret),
            public,
            made,
        }
    }
}

impl State {
    /// Makes a new key once the current one was handed out long enough, and
    /// wipes whichever is past its time.
    fn turn(&mut self, now: Moment) {
        if now.since(self.current.made) >= EARLY_KEY_TURN {
            self.replace(now);
        }
        if self
            .previous
            .as_ref()
            .is_some_and(|p| now.since(p.made) >= EARLY_KEY_LIFE)
        {
            self.previous = None;
        }
    }

    fn replace(&mut self, now: Moment) {
        self.previous = Some(std::mem::replace(&mut self.current, Held::new(now)));
    }
}

impl EarlyKeys {
    /// Keys of a process that starts now.
    pub fn new() -> Self {
        Self::with(Held::new(Moment::now()), MAX_REMEMBERED)
    }

    /// Keys whose first is given, made at `now_ms`. Only for tests.
    #[doc(hidden)]
    pub fn from_secret(id: [u8; EARLY_KEY_ID_LEN], secret: [u8; 32], now_ms: u64) -> Self {
        let secret = Zeroizing::new(secret);
        let held = with_stack_wiped(|| Held::with_secret(id, StaticSecret::from(*secret), Moment::at(now_ms)));
        Self::with(held, MAX_REMEMBERED)
    }

    fn with(current: Held, max: usize) -> Self {
        Self {
            max,
            state: Mutex::new(State {
                now: current.made.wall,
                current,
                previous: None,
                taken: BTreeSet::new(),
            }),
        }
    }

    /// Nothing under the lock panics halfway through a change.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The key to hand to a device now, over a stream the hub proved itself on.
    pub fn current(&self) -> EarlyKey {
        self.current_at(Moment::now())
    }

    fn current_at(&self, now: Moment) -> EarlyKey {
        let mut state = self.state();
        state.turn(now);
        let Held { id, public, made, .. } = state.current;
        let ttl = EARLY_KEY_LIFE.saturating_sub(now.since(made));
        EarlyKey {
            id,
            key: public,
            ttl_ms: u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX),
        }
    }

    /// Wipes what is past its time, and makes the next key when it is due. Any
    /// use of the keys does so too.
    pub fn turn(&self) {
        self.state().turn(Moment::now());
    }

    /// Makes the next key now, due or not. Only for tests.
    #[doc(hidden)]
    pub fn turn_early(&self) {
        let mut state = self.state();
        // By the clock of the key before, which may be a test's own.
        let made = Moment::at(state.current.made.wall);
        state.replace(made);
    }

    /// What the key `id` and a device's ephemeral key agree on, and the key's
    /// public half; `None` when there is no such key here, or no more.
    #[allow(clippy::type_complexity)]
    pub(crate) fn agree(
        &self,
        id: &[u8],
        device: &[u8; 32],
        now: Moment,
    ) -> Option<Result<(Zeroizing<[u8; 32]>, [u8; 32]), CryptoError>> {
        let mut state = self.state();
        state.turn(now);
        let State { current, previous, .. } = &*state;
        let held = std::iter::once(current).chain(previous).find(|held| held.id == id)?;
        Some(agree(&held.secret, device).map(|es| (es, held.public)))
    }

    /// Whether the hello made at `ts` with the ephemeral key `key` may be
    /// read. True once for each.
    pub(crate) fn admit(&self, key: &[u8; 32], ts: u64, now: Moment) -> bool {
        let mut state = self.state();
        state.now = state.now.max(now.wall);
        let now = state.now;
        if ts.abs_diff(now) > EARLY_WINDOW_MS {
            return false;
        }
        while let Some(&oldest) = state.taken.first() {
            if oldest.0.saturating_add(EARLY_WINDOW_MS) >= now {
                break;
            }
            state.taken.remove(&oldest);
        }
        if state.taken.len() >= self.max {
            return false;
        }
        state.taken.insert((ts, *key))
    }
}

impl Default for EarlyKeys {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for EarlyKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EarlyKeys").finish_non_exhaustive()
    }
}

/// The messages as sealed: each its length (u32) and its bytes.
pub(crate) fn pack(messages: &[&[u8]]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let len = messages.iter().map(|m| 4 + m.len()).sum::<usize>();
    if messages.is_empty() || messages.len() > MAX_EARLY_MESSAGES || len + crate::TAG_LEN > MAX_EARLY {
        return Err(CryptoError::TooLarge);
    }
    // Sized up front: growing would leave copies behind that nothing wipes.
    let mut out = Zeroizing::new(Vec::with_capacity(len + crate::TAG_LEN));
    for message in messages {
        out.extend_from_slice(&(message.len() as u32).to_be_bytes());
        out.extend_from_slice(message);
    }
    Ok(out)
}

pub(crate) fn unpack(mut packed: &[u8]) -> Result<Vec<Vec<u8>>, CryptoError> {
    let mut messages = Vec::new();
    while !packed.is_empty() {
        let (len, rest) = packed.split_first_chunk::<4>().ok_or(CryptoError::Malformed)?;
        let len = u32::from_be_bytes(*len) as usize;
        if len > rest.len() || messages.len() == MAX_EARLY_MESSAGES {
            return Err(CryptoError::Malformed);
        }
        let (message, rest) = rest.split_at(len);
        messages.push(message.to_vec());
        packed = rest;
    }
    if messages.is_empty() {
        return Err(CryptoError::Malformed);
    }
    Ok(messages)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000_000;

    fn keys(max: usize) -> EarlyKeys {
        EarlyKeys::with(Held::new(Moment::at(T0)), max)
    }

    #[test]
    fn a_hello_is_read_once() {
        let keys = keys(8);
        assert!(keys.admit(&[1; 32], T0, Moment::at(T0)));
        for later in [0, 1, EARLY_WINDOW_MS, EARLY_WINDOW_MS + 1, 10 * EARLY_WINDOW_MS] {
            assert!(!keys.admit(&[1; 32], T0, Moment::at(T0 + later)), "{later} ms later");
        }
        let later = T0 + 10 * EARLY_WINDOW_MS;
        assert!(keys.admit(&[2; 32], later, Moment::at(later)));
    }

    #[test]
    fn a_hello_far_from_the_hubs_clock_is_refused() {
        let keys = keys(8);
        let now = Moment::at(T0);
        assert!(keys.admit(&[1; 32], T0 - EARLY_WINDOW_MS, now));
        assert!(keys.admit(&[2; 32], T0 + EARLY_WINDOW_MS, now));
        for ts in [T0 - EARLY_WINDOW_MS - 1, T0 + EARLY_WINDOW_MS + 1, 0, u64::MAX] {
            assert!(!keys.admit(&[3; 32], ts, now), "{ts}");
        }
    }

    #[test]
    fn a_clock_set_back_lets_nothing_be_read_again() {
        let keys = keys(8);
        assert!(keys.admit(&[1; 32], T0, Moment::at(T0)));
        // Long enough for it to be forgotten.
        let later = T0 + 3 * EARLY_WINDOW_MS;
        assert!(keys.admit(&[2; 32], later, Moment::at(later)));
        assert!(!keys.admit(&[1; 32], T0, Moment::at(T0)));
        // Right again once the clock has caught up.
        assert!(keys.admit(&[3; 32], later + 1, Moment::at(later + 1)));
    }

    #[test]
    fn with_no_room_none_is_read_and_none_forgotten() {
        let keys = keys(2);
        let now = Moment::at(T0);
        assert!(keys.admit(&[1; 32], T0, now));
        assert!(keys.admit(&[2; 32], T0, now));
        assert!(!keys.admit(&[3; 32], T0, now));
        assert!(!keys.admit(&[1; 32], T0, now));
        let later = T0 + EARLY_WINDOW_MS + 1;
        assert!(keys.admit(&[3; 32], later, Moment::at(later)));
    }

    #[test]
    fn one_of_many_at_once_reads_a_hello() {
        let keys = keys(1000);
        let taken = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for key in 0..64u8 {
                        if keys.admit(&[key; 32], T0, Moment::at(T0)) {
                            taken.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        assert_eq!(taken.into_inner(), 64);
    }

    /// `ms` after `from`, by the clocks said to move.
    fn after(from: Moment, by: Duration, wall: bool, steady: bool) -> Moment {
        Moment {
            wall: from.wall + if wall { by.as_millis() as u64 } else { 0 },
            steady: from.steady + if steady { by } else { Duration::ZERO },
        }
    }

    #[test]
    fn a_key_is_handed_out_for_one_turn_and_kept_for_two() {
        // By both clocks; by the wall clock alone, as over a sleep; and by the
        // steady one alone, the other set back.
        for (wall, steady) in [(true, true), (true, false), (false, true)] {
            let start = Moment::at(T0);
            let keys = EarlyKeys::with(Held::new(start), 8);
            let at = |by: Duration| after(start, by, wall, steady);
            let ms = Duration::from_millis(1);
            let device = PublicKey::from(&StaticSecret::from([5; 32])).to_bytes();
            let knows = |id: &[u8; 8], now| keys.agree(id, &device, now).is_some();

            let first = keys.current_at(start);
            assert_eq!(first.ttl_ms, EARLY_KEY_LIFE.as_millis() as u64);
            let late = keys.current_at(at(EARLY_KEY_TURN - ms));
            assert_eq!((late.id, late.key), (first.id, first.key));
            assert_eq!(late.ttl_ms, EARLY_KEY_TURN.as_millis() as u64 + 1);

            let second = keys.current_at(at(EARLY_KEY_TURN));
            assert_ne!((second.id, second.key), (first.id, first.key));
            assert!(knows(&first.id, at(EARLY_KEY_LIFE - ms)) && knows(&second.id, at(EARLY_KEY_LIFE - ms)));
            assert!(!knows(&first.id, at(EARLY_KEY_LIFE)), "wiped");
            assert!(knows(&second.id, at(EARLY_KEY_LIFE)), "the one before the third");
            assert!(!knows(&second.id, at(EARLY_KEY_TURN + EARLY_KEY_LIFE)));
        }
    }

    #[test]
    fn a_hub_nobody_came_to_for_days_keeps_no_old_key() {
        let start = Moment::at(T0);
        let keys = EarlyKeys::with(Held::new(start), 8);
        let old = keys.current_at(start).id;
        keys.state().turn(after(start, 3 * EARLY_KEY_LIFE, true, true));
        let state = keys.state();
        assert!(state.previous.is_none());
        assert_ne!(state.current.id, old);
    }

    #[test]
    fn what_is_shown_of_the_keys_is_nothing() {
        let keys = EarlyKeys::from_secret([0xab; 8], [0x41; 32], T0);
        assert_eq!(format!("{keys:?}"), "EarlyKeys { .. }");
    }

    #[test]
    fn messages_round_trip_and_nothing_else_unpacks() {
        let messages: [&[u8]; 3] = [b"hello", b"", b"open"];
        assert_eq!(unpack(&pack(&messages).unwrap()).unwrap(), messages);
        for bad in [
            &b""[..],
            &[0, 0, 0],
            &[0, 0, 0, 2, 1],
            &[255, 255, 255, 255, 1],
            &[0, 0, 0, 0, 9],
        ] {
            assert_eq!(unpack(bad), Err(CryptoError::Malformed), "{bad:?}");
        }
        assert_eq!(unpack(&[0; 4 * MAX_EARLY_MESSAGES]).unwrap().len(), MAX_EARLY_MESSAGES);
        assert_eq!(unpack(&[0; 4 * (MAX_EARLY_MESSAGES + 1)]), Err(CryptoError::Malformed));
        assert!(pack(&[]).is_err());
        assert!(pack(&[&b""[..]; MAX_EARLY_MESSAGES + 1]).is_err());
        let most = vec![7; MAX_EARLY - crate::TAG_LEN - 4];
        assert_eq!(pack(&[&most]).unwrap().len() + crate::TAG_LEN, MAX_EARLY);
        assert!(pack(&[&vec![7; most.len() + 1]]).is_err());
    }
}
