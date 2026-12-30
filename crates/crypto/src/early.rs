//! What a device says in its first flight, before the hub has answered
//! (version 3's early data), and the hub's guard against a replayed one.
//!
//! Early data is sealed to the hub's long-term key alone, so it has two
//! weaknesses no other frame has: whoever holds a recording can send it again,
//! and whoever later steals the hub's key can read it. [`EarlyGuard`] answers
//! the first; the second is why only a hello and reads belong in it.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Mutex;

use zeroize::Zeroizing;

use crate::CryptoError;

/// The most early data a hello carries, sealed: it must fit an HTTP header
/// (`docs/protocol.md`, "The hello in the upgrade") and a first flight.
pub const MAX_EARLY: usize = 4096;
/// The most messages in it.
pub const MAX_EARLY_MESSAGES: usize = 16;
/// How far a hello's time may be from the hub's clock, either way.
pub const EARLY_WINDOW_MS: u64 = 60_000;
/// The most early hellos remembered at once. Each is an accepted one, so
/// only holders of the hub's key can fill it.
const MAX_REMEMBERED: usize = 16_384;

/// Which early hellos a hub has taken, so that none is taken twice. One for
/// a hub's key, shared by every connection that takes early data, and kept
/// for as long as the process runs.
///
/// It refuses whatever it cannot vouch for: a hello too far from the hub's
/// clock, one that may have been taken by a process before this one, and any
/// at all once it is full. A refused one costs a round trip, never the
/// connection: the device says the same again once the handshake is done.
///
/// Two processes with one hub key do not share it. While both run (an
/// upgrade), a relay could have each take the same hello once.
pub struct EarlyGuard {
    /// The hub's clock when this was made.
    since: u64,
    max: usize,
    seen: Mutex<Seen>,
}

struct Seen {
    /// The latest time the hub's clock has said. It never goes back, or a
    /// hello forgotten as too old could be taken again.
    now: u64,
    /// The time and key of each hello taken, oldest first.
    taken: BTreeSet<(u64, [u8; 32])>,
}

impl EarlyGuard {
    /// A guard that starts at `now_ms` (Unix time, in milliseconds).
    pub fn new(now_ms: u64) -> Self {
        Self::with_room(now_ms, MAX_REMEMBERED)
    }

    fn with_room(now_ms: u64, max: usize) -> Self {
        Self {
            since: now_ms,
            max,
            seen: Mutex::new(Seen {
                now: now_ms,
                taken: BTreeSet::new(),
            }),
        }
    }

    /// Whether the early hello made at `ts` with the ephemeral key `key` may
    /// be taken, at `now_ms`. True once for each.
    pub(crate) fn admit(&self, key: &[u8; 32], ts: u64, now_ms: u64) -> bool {
        // A process before this one took hellos up to a window ahead of its
        // clock, and what it took is not known here.
        if ts <= self.since.saturating_add(EARLY_WINDOW_MS) {
            return false;
        }
        let Ok(mut seen) = self.seen.lock() else { return false };
        seen.now = seen.now.max(now_ms);
        let now = seen.now;
        if ts.abs_diff(now) > EARLY_WINDOW_MS {
            return false;
        }
        while let Some(&oldest) = seen.taken.first() {
            if oldest.0.saturating_add(EARLY_WINDOW_MS) >= now {
                break;
            }
            seen.taken.remove(&oldest);
        }
        if seen.taken.len() >= self.max {
            return false;
        }
        seen.taken.insert((ts, *key))
    }
}

impl fmt::Debug for EarlyGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EarlyGuard").finish_non_exhaustive()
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
    /// Past the time a new guard refuses everything for.
    const T1: u64 = T0 + 10 * EARLY_WINDOW_MS;

    #[test]
    fn a_hello_is_taken_once() {
        let guard = EarlyGuard::new(T0);
        assert!(guard.admit(&[1; 32], T1, T1));
        for later in [0, 1, EARLY_WINDOW_MS, EARLY_WINDOW_MS + 1, 10 * EARLY_WINDOW_MS] {
            assert!(!guard.admit(&[1; 32], T1, T1 + later), "{later} ms later");
        }
        assert!(guard.admit(&[2; 32], T1 + 10 * EARLY_WINDOW_MS, T1 + 10 * EARLY_WINDOW_MS));
    }

    #[test]
    fn a_hello_far_from_the_hubs_clock_is_refused() {
        let guard = EarlyGuard::new(T0);
        assert!(guard.admit(&[1; 32], T1 - EARLY_WINDOW_MS, T1));
        assert!(guard.admit(&[2; 32], T1 + EARLY_WINDOW_MS, T1));
        assert!(!guard.admit(&[3; 32], T1 - EARLY_WINDOW_MS - 1, T1));
        assert!(!guard.admit(&[4; 32], T1 + EARLY_WINDOW_MS + 1, T1));
        assert!(!guard.admit(&[5; 32], 0, T1));
        assert!(!guard.admit(&[6; 32], u64::MAX, T1));
    }

    #[test]
    fn what_a_process_before_took_is_refused_by_the_next() {
        // Taken from a device whose clock is a whole window ahead, just before the restart.
        let before = EarlyGuard::new(T0);
        assert!(before.admit(&[1; 32], T1 + EARLY_WINDOW_MS, T1));
        let after = EarlyGuard::new(T1);
        for later in [0, 1, EARLY_WINDOW_MS, 2 * EARLY_WINDOW_MS] {
            assert!(!after.admit(&[1; 32], T1 + EARLY_WINDOW_MS, T1 + later));
        }
        let now = T1 + EARLY_WINDOW_MS + 1;
        assert!(after.admit(&[2; 32], now, now));
    }

    #[test]
    fn a_clock_set_back_lets_nothing_be_taken_again() {
        let guard = EarlyGuard::new(T0);
        assert!(guard.admit(&[1; 32], T1, T1));
        // Long enough for it to be forgotten.
        let later = T1 + 3 * EARLY_WINDOW_MS;
        assert!(guard.admit(&[2; 32], later, later));
        assert!(!guard.admit(&[1; 32], T1, T1));
        // Right again once the clock has caught up.
        assert!(guard.admit(&[3; 32], later + 1, later + 1));
    }

    #[test]
    fn a_full_guard_refuses_rather_than_forgets() {
        let guard = EarlyGuard::with_room(T0, 2);
        assert!(guard.admit(&[1; 32], T1, T1));
        assert!(guard.admit(&[2; 32], T1, T1));
        assert!(!guard.admit(&[3; 32], T1, T1));
        assert!(!guard.admit(&[1; 32], T1, T1));
        let later = T1 + EARLY_WINDOW_MS + 1;
        assert!(guard.admit(&[3; 32], later, later));
    }

    #[test]
    fn one_of_many_at_once_takes_a_hello() {
        let guard = EarlyGuard::new(T0);
        let taken = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for key in 0..64u8 {
                        if guard.admit(&[key; 32], T1, T1) {
                            taken.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        assert_eq!(taken.into_inner(), 64);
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
