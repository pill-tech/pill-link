//! Rate and concurrency limits, kept in memory.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config::Rate;

/// The key limits count an address under: an IPv4 address itself (also
/// when written as IPv4-mapped IPv6), and an IPv6 address's /64, since one
/// customer typically holds a whole /64.
pub fn ip_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

/// Token buckets by key.
pub struct RateLimiter<K> {
    per_ms: f64,
    burst: f64,
    max_keys: usize,
    buckets: Mutex<HashMap<K, (f64, Instant)>>,
}

impl<K: Hash + Eq + Clone> RateLimiter<K> {
    /// A limiter at `rate`, remembering at most `max_keys` keys.
    pub fn new(rate: Rate, max_keys: usize) -> Self {
        Self {
            per_ms: f64::from(rate.per_minute) / 60_000.0,
            burst: f64::from(rate.burst.max(1)),
            max_keys: max_keys.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Takes one from `key`'s bucket; false when it is empty.
    pub fn check(&self, key: &K) -> bool {
        self.check_at(key, Instant::now())
    }

    /// [`check`](Self::check) at a given time.
    pub fn check_at(&self, key: &K, now: Instant) -> bool {
        if self.per_ms == 0.0 {
            return true;
        }
        let mut buckets = self.buckets.lock().expect("rate limiter lock");
        if buckets.len() >= self.max_keys && !buckets.contains_key(key) {
            // Forget the keys whose buckets have filled up again: they are
            // the same as new ones.
            let (per_ms, burst) = (self.per_ms, self.burst);
            buckets.retain(|_, (tokens, at)| {
                *tokens + now.saturating_duration_since(*at).as_secs_f64() * 1000.0 * per_ms < burst
            });
            if buckets.len() >= self.max_keys {
                // Still full: too many distinct keys at once. Forget the
                // tenth that was seen longest ago, so memory stays bounded
                // without wiping everyone's buckets at once.
                let evict = (self.max_keys / 10).max(1);
                let mut ages: Vec<Instant> = buckets.values().map(|(_, at)| *at).collect();
                let (_, cutoff, _) = ages.select_nth_unstable(evict - 1);
                let cutoff = *cutoff;
                let mut left = evict;
                buckets.retain(|_, (_, at)| {
                    if left > 0 && *at <= cutoff {
                        left -= 1;
                        false
                    } else {
                        true
                    }
                });
                tracing::warn!(
                    keys = buckets.len(),
                    evicted = evict,
                    "rate limiter full; forgot the oldest keys"
                );
            }
        }
        let (tokens, at) = buckets.entry(key.clone()).or_insert((self.burst, now));
        let elapsed = now.saturating_duration_since(*at).as_secs_f64() * 1000.0;
        *tokens = (*tokens + elapsed * self.per_ms).min(self.burst);
        *at = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Keys remembered now.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.buckets.lock().expect("rate limiter lock").len()
    }
}

/// The prefix an IPv6 address is cut to, keeping its first `len` bits.
fn ipv6_prefix(v6: Ipv6Addr, len: u8) -> Ipv6Addr {
    let bits = u128::from(v6);
    let mask = if len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(len))
    };
    Ipv6Addr::from(bits & mask)
}

/// The keys an address is counted under, each with the multiple of the
/// base limit it may hold: an IPv4 address on its own; an IPv6 address by
/// its /64 (the base limit), its /56 (twice) and its /48 (four times), so
/// rotating through the /64s of one allocation buys at most four times the
/// limit, not one per /64.
fn tiers(ip: IpAddr) -> Vec<((IpAddr, u8), usize)> {
    match ip_key(ip) {
        IpAddr::V4(v4) => vec![((IpAddr::V4(v4), 32), 1)],
        IpAddr::V6(v6) => [(64u8, 1usize), (56, 2), (48, 4)]
            .into_iter()
            .map(|(len, times)| ((IpAddr::V6(ipv6_prefix(v6, len)), len), times))
            .collect(),
    }
}

/// How many things are open at once per address: IPv4 addresses each on
/// their own, IPv6 addresses by /64, /56 and /48 together (see [`tiers`]).
pub struct ConcurrencyLimiter {
    max: usize,
    open: Mutex<HashMap<(IpAddr, u8), usize>>,
}

/// One open thing; let go of every prefix it counted under when dropped.
pub struct ConcurrencyGuard {
    limiter: Arc<ConcurrencyLimiter>,
    keys: Vec<(IpAddr, u8)>,
}

impl ConcurrencyLimiter {
    /// At most `max` at once per address (and, for IPv6, twice that per /56
    /// and four times per /48).
    pub fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            max,
            open: Mutex::new(HashMap::new()),
        })
    }

    /// Counts one more for `ip` under every prefix it belongs to, unless
    /// any of them is at its limit, in which case nothing is counted.
    pub fn acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConcurrencyGuard> {
        let tiers = tiers(ip);
        let mut open = self.open.lock().expect("concurrency lock");
        // Checked first, all under one lock: either every prefix is
        // counted or none is.
        let full = tiers
            .iter()
            .any(|(key, times)| open.get(key).copied().unwrap_or(0) >= self.max.saturating_mul(*times));
        if full {
            return None;
        }
        let keys: Vec<(IpAddr, u8)> = tiers.into_iter().map(|(key, _)| key).collect();
        for key in &keys {
            *open.entry(*key).or_insert(0) += 1;
        }
        Some(ConcurrencyGuard {
            limiter: self.clone(),
            keys,
        })
    }

    /// How many are open for `ip` (by its own key: the address, or its /64).
    #[cfg(test)]
    pub fn count(&self, ip: IpAddr) -> usize {
        let key = tiers(ip)[0].0;
        self.open
            .lock()
            .expect("concurrency lock")
            .get(&key)
            .copied()
            .unwrap_or(0)
    }

    /// Prefixes with anything open now.
    #[cfg(test)]
    pub fn keys(&self) -> usize {
        self.open.lock().expect("concurrency lock").len()
    }
}

impl Drop for ConcurrencyGuard {
    fn drop(&mut self) {
        let mut open = self.limiter.open.lock().expect("concurrency lock");
        for key in &self.keys {
            if let Some(count) = open.get_mut(key) {
                *count -= 1;
                if *count == 0 {
                    open.remove(key);
                }
            }
        }
    }
}

/// A token bucket for one connection's pings: `burst` at once, then one
/// per `every`.
pub struct PingBudget {
    tokens: f64,
    at: Instant,
    burst: f64,
    every: Duration,
}

impl PingBudget {
    /// `burst` at once, one more each `every`.
    pub fn new(burst: u32, every: Duration) -> Self {
        Self {
            tokens: f64::from(burst),
            at: Instant::now(),
            burst: f64::from(burst),
            every,
        }
    }

    /// Takes one ping; false when over the budget.
    pub fn allow(&mut self, now: Instant) -> bool {
        let refill = now.saturating_duration_since(self.at).as_secs_f64() / self.every.as_secs_f64().max(1e-3);
        self.tokens = (self.tokens + refill).min(self.burst);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// How long a card tier is locked at each step of its failures: 1 × the
/// step, 2 ×, 3 ×, and 4 × or more (`docs/protocol.md`, "Brute-force
/// protection").
const CARD_LOCKS_MS: [u64; 4] = [60_000, 15 * 60_000, 60 * 60_000, 24 * 60 * 60_000];
/// Failures before a tier's first lock, times the tier's multiple.
const CARD_STEP: u32 = 5;
/// How long a tier is remembered after its last failure or lock, whichever
/// ends later.
const CARD_FORGET_MS: u64 = 24 * 60 * 60_000;
/// Failures on one card, from anywhere, within [`CARD_BURST_WINDOW_MS`] that
/// put the whole card in a cooldown.
const CARD_BURST: usize = 30;
const CARD_BURST_WINDOW_MS: u64 = 15 * 60_000;
/// The card-wide cooldown.
const CARD_COOLDOWN_MS: u64 = 15 * 60_000;
/// The most cards, and tiers per card, the guard remembers.
pub(crate) const CARD_MAX_CARDS: usize = 10_000;
pub(crate) const CARD_MAX_TIERS: usize = 2_048;

#[derive(Debug, Clone, Copy, Default)]
struct TierRecord {
    fails: u32,
    locked_until: u64,
    last_fail: u64,
}

impl TierRecord {
    fn forgettable(&self, now: u64) -> bool {
        // Counted from the end of its last lock too: a tier locked for a
        // day must not be forgotten the moment that lock ends.
        now >= self.locked_until.max(self.last_fail).saturating_add(CARD_FORGET_MS)
    }
}

#[derive(Debug, Default)]
struct CardRecord {
    /// When each failure within the burst window came, oldest first.
    recent: std::collections::VecDeque<u64>,
    cooldown_until: u64,
    tiers: HashMap<(IpAddr, u8), TierRecord>,
    touched: u64,
}

impl CardRecord {
    fn prune(&mut self, now: u64) {
        while self
            .recent
            .front()
            .is_some_and(|at| now.saturating_sub(*at) >= CARD_BURST_WINDOW_MS)
        {
            self.recent.pop_front();
        }
        self.tiers.retain(|_, tier| !tier.forgettable(now));
    }

    fn forgettable(&self, now: u64) -> bool {
        self.recent.is_empty() && now >= self.cooldown_until && self.tiers.is_empty()
    }

    /// What is left of the longest lock that holds `ip` back, in ms.
    fn held_for(&self, ip: IpAddr, now: u64) -> Option<u64> {
        let mut until = self.cooldown_until;
        for (key, _) in tiers(ip) {
            if let Some(tier) = self.tiers.get(&key) {
                until = until.max(tier.locked_until);
            }
        }
        (until > now).then(|| until - now)
    }

    /// Counts one failure from `ip`. Answers, for each tier whose lock it
    /// moved, the lock before and after, so a refund can lift it again.
    fn fail(&mut self, ip: IpAddr, now: u64) -> Vec<LockChange> {
        let mut changes = Vec::new();
        self.recent.push_back(now);
        if self.recent.len() >= CARD_BURST {
            self.cooldown_until = now + CARD_COOLDOWN_MS;
            self.recent.clear();
        }
        for (key, times) in tiers(ip) {
            if !self.tiers.contains_key(&key) && self.tiers.len() >= CARD_MAX_TIERS {
                self.evict_tier(now);
            }
            let tier = self.tiers.entry(key).or_default();
            tier.fails = tier.fails.saturating_add(1);
            tier.last_fail = now;
            let step = CARD_STEP * u32::try_from(times).unwrap_or(u32::MAX);
            if tier.fails % step == 0 || tier.fails >= 4 * step {
                let level = (tier.fails / step).clamp(1, 4) as usize;
                let before = tier.locked_until;
                tier.locked_until = before.max(now + CARD_LOCKS_MS[level - 1]);
                if tier.locked_until != before {
                    changes.push(LockChange {
                        key,
                        before,
                        after: tier.locked_until,
                    });
                }
            }
        }
        changes
    }

    /// Takes back a failure counted ahead of the hub's answer that turned
    /// out not to be one, lifting a lock it alone set (one no later
    /// failure has moved since). A card-wide cooldown it started stays.
    fn refund(&mut self, attempt: &UnlockAttempt) {
        if let Some(i) = self.recent.iter().position(|t| *t == attempt.at) {
            self.recent.remove(i);
        }
        for (key, _) in tiers(attempt.ip) {
            if let Some(tier) = self.tiers.get_mut(&key) {
                tier.fails = tier.fails.saturating_sub(1);
            }
        }
        for change in &attempt.locks {
            if let Some(tier) = self.tiers.get_mut(&change.key)
                && tier.locked_until == change.after
            {
                tier.locked_until = change.before;
            }
        }
    }

    /// Forgets the tier that failed longest ago, an unlocked one first.
    fn evict_tier(&mut self, now: u64) {
        let pick = |locked: bool| {
            self.tiers
                .iter()
                .filter(|(_, t)| (t.locked_until > now) == locked)
                .min_by_key(|(_, t)| t.last_fail)
                .map(|(k, _)| *k)
        };
        if let Some(key) = pick(false).or_else(|| pick(true)) {
            self.tiers.remove(&key);
        }
    }
}

/// A tier's lock as one failure moved it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LockChange {
    key: (IpAddr, u8),
    before: u64,
    after: u64,
}

/// An unlock passed to the hub, counted as a failure until the hub says
/// otherwise ([`CardGuard::settle`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockAttempt {
    card: String,
    ip: IpAddr,
    at: u64,
    locks: Vec<LockChange>,
}

/// How the hub said an unlock went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockOutcome {
    /// `x-pill-card-auth: ok`: the caller's tiers are cleared.
    Ok,
    /// `x-pill-card-auth: fail`: the failure stands.
    Fail,
    /// Nothing said (no such card, an error): not a failure after all.
    Unknown,
}

/// Brute-force protection for card passwords: progressive lockouts per
/// card and address tier, and a card-wide cooldown after a burst of
/// failures from anywhere. In memory, bounded; times are ms on the
/// relay's monotonic clock.
pub struct CardGuard {
    cards: Mutex<HashMap<String, CardRecord>>,
    max_cards: usize,
}

impl Default for CardGuard {
    fn default() -> Self {
        Self::new(CARD_MAX_CARDS)
    }
}

impl CardGuard {
    /// A guard remembering at most `max_cards` cards.
    pub fn new(max_cards: usize) -> Self {
        Self {
            cards: Mutex::new(HashMap::new()),
            max_cards: max_cards.max(1),
        }
    }

    /// Whether an unlock of `card` from `ip` may go to the hub. If so, it
    /// counts as a failure until [`settle`](Self::settle)d, so parallel
    /// guesses cannot slip past a lock; if not, how long until it may
    /// (ms, more than 0).
    pub fn attempt(&self, card: &str, ip: IpAddr, now: u64) -> Result<UnlockAttempt, u64> {
        let mut cards = self.cards.lock().expect("card guard lock");
        if !cards.contains_key(card) && cards.len() >= self.max_cards {
            cards.retain(|_, record| {
                record.prune(now);
                !record.forgettable(now)
            });
            if cards.len() >= self.max_cards {
                // Still full: forget the card touched longest ago, one that
                // holds no lock first.
                let pick = |locked: bool| {
                    cards
                        .iter()
                        .filter(|(_, r)| {
                            (r.cooldown_until > now || r.tiers.values().any(|t| t.locked_until > now)) == locked
                        })
                        .min_by_key(|(_, r)| r.touched)
                        .map(|(k, _)| k.clone())
                };
                if let Some(oldest) = pick(false).or_else(|| pick(true)) {
                    cards.remove(&oldest);
                }
            }
        }
        let record = cards.entry(card.to_owned()).or_default();
        record.prune(now);
        record.touched = now;
        if let Some(wait) = record.held_for(ip, now) {
            return Err(wait);
        }
        let locks = record.fail(ip, now);
        Ok(UnlockAttempt {
            card: card.to_owned(),
            ip,
            at: now,
            locks,
        })
    }

    /// Records how an attempt went.
    pub fn settle(&self, attempt: UnlockAttempt, outcome: UnlockOutcome) {
        let mut cards = self.cards.lock().expect("card guard lock");
        let Some(record) = cards.get_mut(&attempt.card) else {
            return;
        };
        match outcome {
            UnlockOutcome::Fail => {}
            UnlockOutcome::Unknown => record.refund(&attempt),
            UnlockOutcome::Ok => {
                if let Some(i) = record.recent.iter().position(|t| *t == attempt.at) {
                    record.recent.remove(i);
                }
                for (key, _) in tiers(attempt.ip) {
                    record.tiers.remove(&key);
                }
            }
        }
    }

    /// Cards remembered now.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.cards.lock().expect("card guard lock").len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bursts_then_refills() {
        let limiter = RateLimiter::new(Rate::new(60, 3), 100);
        let t0 = Instant::now();
        assert!(limiter.check_at(&1, t0));
        assert!(limiter.check_at(&1, t0));
        assert!(limiter.check_at(&1, t0));
        assert!(!limiter.check_at(&1, t0));
        // Another key has its own bucket.
        assert!(limiter.check_at(&2, t0));
        // 60 a minute: one a second.
        assert!(!limiter.check_at(&1, t0 + Duration::from_millis(500)));
        assert!(limiter.check_at(&1, t0 + Duration::from_millis(1600)));
        assert!(!limiter.check_at(&1, t0 + Duration::from_millis(1700)));
    }

    #[test]
    fn unlimited_always_passes() {
        let limiter = RateLimiter::new(Rate::UNLIMITED, 1);
        for _ in 0..1000 {
            assert!(limiter.check(&"x"));
        }
        assert_eq!(limiter.len(), 0);
    }

    #[test]
    fn memory_is_bounded() {
        let limiter = RateLimiter::new(Rate::new(1, 1), 10);
        let t0 = Instant::now();
        for i in 0..1000 {
            limiter.check_at(&i, t0);
            assert!(limiter.len() <= 10);
        }
    }

    #[test]
    fn a_full_limiter_forgets_only_its_oldest_keys() {
        // Regression: a flood of new keys used to wipe every bucket, handing
        // a limited address a fresh burst.
        let limiter = RateLimiter::new(Rate::new(1, 2), 100);
        let t0 = Instant::now();
        // The victim spends its burst first...
        assert!(limiter.check_at(&0u32, t0));
        assert!(limiter.check_at(&0u32, t0));
        assert!(!limiter.check_at(&0u32, t0));
        // ...then a flood of keys fills the table, each more recent.
        for i in 1..100u32 {
            limiter.check_at(&i, t0 + Duration::from_millis(u64::from(i)));
        }
        assert_eq!(limiter.len(), 100);
        let later = t0 + Duration::from_millis(200);
        // The victim is touched again, so it is no longer the oldest.
        assert!(!limiter.check_at(&0u32, later));
        for i in 100..120u32 {
            limiter.check_at(&i, later);
            assert!(limiter.len() <= 100);
            // Never more than a tenth is forgotten at once.
            assert!(limiter.len() >= 90);
        }
        // The victim's empty bucket survived the flood.
        assert!(!limiter.check_at(&0u32, later));
    }

    #[test]
    fn ipv6_addresses_count_by_their_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb:cccc:dddd:eeee".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(ip_key(a), ip_key(b));
        assert_ne!(ip_key(a), ip_key(other));
        assert_eq!(ip_key(a), "2001:db8:1:2::".parse::<IpAddr>().unwrap());
        // IPv4 stays whole, also when mapped into IPv6.
        let v4: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(ip_key(v4), v4);
        assert_eq!(ip_key("::ffff:203.0.113.7".parse().unwrap()), v4);
        assert_ne!(ip_key(v4), ip_key("203.0.113.8".parse().unwrap()));

        let limiter = ConcurrencyLimiter::new(1);
        let _held = limiter.acquire(a).unwrap();
        assert!(limiter.acquire(b).is_none(), "same /64");
        assert!(limiter.acquire(other).is_some(), "another /64");
    }

    #[test]
    fn pings_are_budgeted() {
        let mut budget = PingBudget::new(3, Duration::from_secs(1));
        let t0 = Instant::now();
        assert!(budget.allow(t0) && budget.allow(t0) && budget.allow(t0));
        assert!(!budget.allow(t0));
        assert!(budget.allow(t0 + Duration::from_millis(1100)));
        assert!(!budget.allow(t0 + Duration::from_millis(1200)));
    }

    #[test]
    fn ipv6_is_also_capped_per_56_and_48() {
        // An attacker rotating /64s inside one /48: each /64 may hold the
        // base limit, but the /56 holds twice and the /48 four times that.
        let limiter = ConcurrencyLimiter::new(2);
        let in_56 = |n: u16| -> IpAddr { format!("2001:db8:7:{n:x}::1").parse().unwrap() };
        let mut held = Vec::new();
        // Two /64s inside 2001:db8:7:0::/56 fill that /56 (2 x 2).
        for n in 0..2 {
            for _ in 0..2 {
                held.push(limiter.acquire(in_56(n)).expect("within the /64 and /56"));
            }
            assert!(limiter.acquire(in_56(n)).is_none(), "the /64 is full");
        }
        assert!(limiter.acquire(in_56(2)).is_none(), "a fresh /64, but the /56 is full");
        // Another /56 of the same /48 has room until the /48 (4 x 2) is full.
        let other_56 = |n: u16| -> IpAddr { format!("2001:db8:7:{:x}::1", 0x100 + n).parse().unwrap() };
        for n in 0..2 {
            for _ in 0..2 {
                held.push(limiter.acquire(other_56(n)).expect("within the /48"));
            }
        }
        assert_eq!(held.len(), 8);
        let third_56: IpAddr = "2001:db8:7:200::1".parse().unwrap();
        assert!(limiter.acquire(third_56).is_none(), "the /48 is full");
        // A refused attempt counted nothing anywhere.
        assert_eq!(limiter.count(third_56), 0);
        assert_eq!(limiter.count(in_56(2)), 0);
        // Another /48 is untouched.
        assert!(limiter.acquire("2001:db8:8::1".parse().unwrap()).is_some());
        // Dropping guards gives back every prefix they counted under.
        held.pop();
        assert!(limiter.acquire(third_56).is_some(), "room in the /48 again");
        held.clear();
        assert_eq!(limiter.keys(), 0, "nothing left behind");
        assert!(limiter.acquire(in_56(2)).is_some());
    }

    #[test]
    fn prefix_keys_do_not_collide_across_lengths() {
        // 2001:db8:1:100::/64 and 2001:db8:1:100::/56 are written alike; they
        // must still count apart.
        let limiter = ConcurrencyLimiter::new(1);
        let a: IpAddr = "2001:db8:1:100::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:101::1".parse().unwrap();
        let _a = limiter.acquire(a).unwrap();
        let _b = limiter.acquire(b).expect("another /64 in the same /56 (limit 2)");
        assert!(limiter.acquire("2001:db8:1:102::1".parse().unwrap()).is_none());
    }

    #[test]
    fn concurrency_is_counted_and_released() {
        let limiter = ConcurrencyLimiter::new(2);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let a = limiter.acquire(ip).unwrap();
        let b = limiter.acquire(ip).unwrap();
        assert!(limiter.acquire(ip).is_none());
        assert!(limiter.acquire("10.0.0.2".parse().unwrap()).is_some());
        drop(a);
        assert_eq!(limiter.count(ip), 1);
        let _c = limiter.acquire(ip).unwrap();
        drop(b);
        assert_eq!(limiter.count(ip), 1);
    }

    const MIN: u64 = 60_000;

    fn v4(n: u8) -> IpAddr {
        IpAddr::from([198, 51, 100, n])
    }

    /// Fails `n` unlocks from `ip`, each settled as `fail`, at `now`;
    /// panics if any is held back.
    fn fail_n(guard: &CardGuard, ip: IpAddr, n: u32, now: u64) {
        for _ in 0..n {
            let attempt = guard.attempt("card", ip, now).expect("let through");
            guard.settle(attempt, UnlockOutcome::Fail);
        }
    }

    #[test]
    fn card_lockouts_grow_with_each_five_failures() {
        let guard = CardGuard::default();
        let ip = v4(1);
        let mut now = 1_000;
        // 5 failures: 60 s.
        fail_n(&guard, ip, 5, now);
        assert_eq!(guard.attempt("card", ip, now), Err(MIN));
        assert_eq!(guard.attempt("card", ip, now + MIN - 1), Err(1));
        // Another address is untouched; another card too.
        assert!(guard.attempt("card", v4(2), now).is_ok());
        assert!(guard.attempt("other", ip, now).is_ok());
        now += MIN;
        // 10: 15 min.
        fail_n(&guard, ip, 5, now);
        assert_eq!(guard.attempt("card", ip, now), Err(15 * MIN));
        now += 15 * MIN;
        // 15: an hour.
        fail_n(&guard, ip, 5, now);
        assert_eq!(guard.attempt("card", ip, now), Err(60 * MIN));
        now += 60 * MIN;
        // 20, and every failure after: a day.
        fail_n(&guard, ip, 5, now);
        assert_eq!(guard.attempt("card", ip, now), Err(24 * 60 * MIN));
        now += 24 * 60 * MIN;
        fail_n(&guard, ip, 1, now);
        assert_eq!(guard.attempt("card", ip, now), Err(24 * 60 * MIN));
    }

    #[test]
    fn failures_short_of_a_step_lock_nothing_and_ok_clears_them() {
        let guard = CardGuard::default();
        let ip = v4(3);
        fail_n(&guard, ip, 4, 0);
        let attempt = guard.attempt("card", ip, 0).unwrap();
        guard.settle(attempt, UnlockOutcome::Ok);
        // Cleared: four more failures still lock nothing.
        fail_n(&guard, ip, 4, 0);
        assert!(guard.attempt("card", ip, 0).is_ok());
    }

    #[test]
    fn an_unknown_outcome_lifts_the_lock_it_set() {
        // Four real failures, then an answer that says nothing: counted
        // (and locking) while in flight, then taken back, lock and all.
        let guard = CardGuard::default();
        let ip = v4(6);
        fail_n(&guard, ip, 4, 0);
        let attempt = guard.attempt("card", ip, 0).unwrap();
        assert_eq!(guard.attempt("card", ip, 0), Err(MIN), "locked while in flight");
        guard.settle(attempt, UnlockOutcome::Unknown);
        let fifth = guard.attempt("card", ip, 0).expect("the lock is lifted");
        guard.settle(fifth, UnlockOutcome::Fail);
        assert_eq!(guard.attempt("card", ip, 0), Err(MIN), "a real fifth failure locks");
    }

    #[test]
    fn an_unknown_outcome_is_not_a_failure() {
        let guard = CardGuard::default();
        let ip = v4(4);
        for _ in 0..20 {
            let attempt = guard.attempt("card", ip, 0).unwrap();
            guard.settle(attempt, UnlockOutcome::Unknown);
        }
        // Each was counted while in flight and taken back after.
        assert!(guard.attempt("card", ip, 0).is_ok());
    }

    #[test]
    fn parallel_guesses_cannot_slip_past_a_lock() {
        // Five unlocks in flight at once: the sixth is held back before any
        // answer comes.
        let guard = CardGuard::default();
        let ip = v4(5);
        let held: Vec<_> = (0..5).map(|_| guard.attempt("card", ip, 0).unwrap()).collect();
        assert_eq!(guard.attempt("card", ip, 0), Err(MIN));
        for attempt in held {
            guard.settle(attempt, UnlockOutcome::Fail);
        }
        assert_eq!(guard.attempt("card", ip, 0), Err(MIN));
    }

    #[test]
    fn ipv6_tiers_lock_at_their_multiples() {
        // Rotating /64s inside one /56: each /64 locks at 5, the /56 at 10.
        let guard = CardGuard::default();
        let a: IpAddr = "2001:db8:1:100::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:101::1".parse().unwrap();
        let c: IpAddr = "2001:db8:1:102::1".parse().unwrap();
        fail_n(&guard, a, 5, 0);
        assert_eq!(guard.attempt("card", a, 0), Err(MIN), "the /64");
        fail_n(&guard, b, 5, 0);
        assert_eq!(guard.attempt("card", c, 0), Err(MIN), "a fresh /64, but its /56 has 10");
        // Another /56 of the same /48 is free until the /48 has 20.
        let d: IpAddr = "2001:db8:1:200::1".parse().unwrap();
        assert!(guard.attempt("card", d, 0).is_ok());
    }

    #[test]
    fn a_burst_from_everywhere_cools_the_whole_card_down() {
        let guard = CardGuard::default();
        // 29 failures from 29 addresses within 15 minutes: nobody locked.
        for n in 0..29u8 {
            fail_n(&guard, v4(n), 1, u64::from(n) * 1000);
        }
        assert!(guard.attempt("card", v4(200), 29_000).is_ok());
        // That was the 30th (counted while in flight): the card cools down
        // for 15 minutes, for everyone, even if its answer never comes.
        assert_eq!(guard.attempt("card", v4(201), 29_000), Err(15 * MIN));
        assert_eq!(guard.attempt("card", v4(202), 29_000 + 15 * MIN - 1), Err(1));
        assert!(guard.attempt("card", v4(202), 29_000 + 15 * MIN).is_ok());
        // Other cards are untouched.
        assert!(guard.attempt("other", v4(201), 29_000).is_ok());
    }

    #[test]
    fn failures_spread_past_the_window_never_cool_a_card_down() {
        let guard = CardGuard::default();
        for n in 0..60u32 {
            fail_n(&guard, v4((n % 250) as u8), 1, u64::from(n) * 60_000);
        }
        assert!(guard.attempt("card", v4(251), 60 * 60_000).is_ok());
    }

    #[test]
    fn tiers_are_forgotten_a_day_after_their_last_failure() {
        let guard = CardGuard::default();
        let ip = v4(9);
        fail_n(&guard, ip, 4, 0);
        let day = 24 * 60 * MIN;
        // Four more after a day start from zero: no lock.
        fail_n(&guard, ip, 4, day);
        assert!(guard.attempt("card", ip, day).is_ok());
    }

    #[test]
    fn the_guard_is_bounded() {
        let guard = CardGuard::new(10);
        for n in 0..100 {
            let attempt = guard.attempt(&format!("card{n}"), v4(1), 0).unwrap();
            guard.settle(attempt, UnlockOutcome::Fail);
            assert!(guard.len() <= 10);
        }
        // Tiers per card too.
        let guard = CardGuard::default();
        for n in 0..(CARD_MAX_TIERS as u32 + 10) {
            let ip = IpAddr::from(n.to_be_bytes());
            let attempt = guard
                .attempt("card", ip, u64::from(n))
                .unwrap_or_else(|_| panic!("{n}"));
            guard.settle(attempt, UnlockOutcome::Unknown);
        }
        let cards = guard.cards.lock().unwrap();
        assert!(cards["card"].tiers.len() <= CARD_MAX_TIERS);
    }
}
