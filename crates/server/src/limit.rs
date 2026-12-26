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
/// The most cards per hub, tiers per card, and tiers and cards together
/// over every hub the guard remembers.
pub(crate) const CARD_MAX_CARDS_PER_HUB: usize = 1_000;
pub(crate) const CARD_MAX_TIERS: usize = 2_048;
pub(crate) const CARD_MAX_UNITS: usize = 250_000;
/// How long an unlock is held back when the guard is full and nothing in it
/// may be forgotten (every card locked, or under active guessing): it fails
/// closed, never lifting a lock to make room.
const CARD_FULL_WAIT_MS: u64 = CARD_LOCKS_MS[0];
/// Records the guard looks at again on every unlock, to forget those with
/// nothing left that no unlock touches.
const CARD_SWEEP_PER_ATTEMPT: usize = 4;
/// Hubs the first pass of a relay-wide eviction looks at (the top hubs):
/// the few holding the most units, picked in one pass with no sort and no
/// allocation per hub. The rotating ring pass after it
/// ([`Guarded::evict_rotating`]) is not bound by it: it walks every hub's
/// records.
const CARD_EVICT_HUBS: usize = 16;
/// Cards one relay-wide eviction may inspect in all. Past it the unlock
/// fails closed ([`CARD_FULL_WAIT_MS`]): with the guard full of locked cards,
/// an unlock never scans every record while holding the guard's lock.
const CARD_EVICT_BUDGET: usize = 4_096;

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
    /// Which record this is, for the sweep queue ([`Guarded::sweep`]): a
    /// record forgotten and made again is a new one.
    generation: u64,
    /// When its last lock (a tier's, or the card-wide cooldown) ends, kept
    /// as they change ([`Self::refresh_lock`]), so eviction can tell a
    /// locked record without reading its tiers.
    lock_until: u64,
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
            if tier.fails.is_multiple_of(step) || tier.fails >= 4 * step {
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
        self.refresh_lock();
        changes
    }

    /// Works out [`Self::lock_until`] again after its locks changed.
    fn refresh_lock(&mut self) {
        self.lock_until = self
            .tiers
            .values()
            .map(|t| t.locked_until)
            .fold(self.cooldown_until, u64::max);
    }

    /// Whether eviction may take it: no lock, and no failure inside the
    /// burst window (a card under active guessing keeps its count).
    fn evictable(&self, now: u64) -> bool {
        !self.locked(now)
            && !self
                .recent
                .back()
                .is_some_and(|at| now.saturating_sub(*at) < CARD_BURST_WINDOW_MS)
    }

    /// Takes back a failure counted ahead of the hub's answer that turned
    /// out not to be one, lifting a lock it alone set (one no later
    /// failure has moved since), and forgetting a tier left with nothing.
    /// A card-wide cooldown it started stays.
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
        // Answers without a verdict (a random token's 404) leave nothing
        // behind.
        for (key, _) in tiers(attempt.ip) {
            if self
                .tiers
                .get(&key)
                .is_some_and(|t| t.fails == 0 && t.locked_until <= attempt.at)
            {
                self.tiers.remove(&key);
            }
        }
        self.refresh_lock();
    }

    /// Whether anything in it holds an unlock back now.
    fn locked(&self, now: u64) -> bool {
        self.lock_until > now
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
    hub: String,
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

/// One hub's cards, and how many tiers they hold.
#[derive(Default)]
struct HubCards {
    cards: HashMap<String, CardRecord>,
    tiers: usize,
}

impl HubCards {
    /// What it holds against the relay-wide bound: tiers and cards.
    fn units(&self) -> usize {
        self.tiers + self.cards.len()
    }

    /// The evictable card touched longest ago, other than `except`: one
    /// with no lock and no failure inside the burst window. Checks are O(1)
    /// a card ([`CardRecord::evictable`]), never a read of every tier.
    fn oldest_evictable(&self, except: Option<&str>, now: u64) -> Option<String> {
        let mut unbounded = usize::MAX;
        self.oldest_evictable_within(except, now, &mut unbounded)
    }

    /// As [`Self::oldest_evictable`], inspecting at most `budget` cards (each
    /// one inspected is taken off it): the oldest among those inspected.
    fn oldest_evictable_within(&self, except: Option<&str>, now: u64, budget: &mut usize) -> Option<String> {
        let mut best: Option<(&String, u64)> = None;
        for (key, record) in &self.cards {
            if *budget == 0 {
                break;
            }
            *budget -= 1;
            if Some(key.as_str()) != except
                && record.evictable(now)
                && best.is_none_or(|(_, touched)| record.touched < touched)
            {
                best = Some((key, record.touched));
            }
        }
        best.map(|(key, _)| key.clone())
    }
}

/// What the guard remembers: each hub's cards apart, with running counts so
/// no bound needs a scan of every record.
#[derive(Default)]
struct Guarded {
    hubs: HashMap<String, HubCards>,
    tiers: usize,
    records: usize,
    /// Every record, to be looked at again: (hub, card, generation). A ring,
    /// not strictly oldest first: [`Self::sweep`] and
    /// [`Self::evict_rotating`] both pop from the front and queue each record
    /// they keep at the back, so the front is the record looked at longest
    /// ago by either. A stale entry (its record gone or made again) is
    /// dropped when it comes up.
    queue: std::collections::VecDeque<(String, String, u64)>,
    next_generation: u64,
}

impl Guarded {
    fn units(&self) -> usize {
        self.tiers + self.records
    }

    /// Runs `change` on a record, keeping every count right, and forgets the
    /// record if it is left with nothing. Answers what `change` did.
    fn update<T>(&mut self, hub: &str, card: &str, now: u64, change: impl FnOnce(&mut CardRecord) -> T) -> Option<T> {
        let cards = self.hubs.get_mut(hub)?;
        let record = cards.cards.get_mut(card)?;
        let before = record.tiers.len();
        let out = change(record);
        let after = record.tiers.len();
        let forgettable = record.forgettable(now);
        cards.tiers = cards.tiers + after - before;
        self.tiers = self.tiers + after - before;
        if forgettable {
            self.remove(hub, card);
        }
        Some(out)
    }

    fn remove(&mut self, hub: &str, card: &str) {
        let Some(cards) = self.hubs.get_mut(hub) else { return };
        if let Some(record) = cards.cards.remove(card) {
            cards.tiers -= record.tiers.len();
            self.tiers -= record.tiers.len();
            self.records -= 1;
        }
        if cards.cards.is_empty() {
            self.hubs.remove(hub);
        }
    }

    fn insert(&mut self, hub: &str, card: &str) {
        self.next_generation += 1;
        let generation = self.next_generation;
        let record = CardRecord {
            generation,
            ..CardRecord::default()
        };
        self.hubs
            .entry(hub.to_owned())
            .or_default()
            .cards
            .insert(card.to_owned(), record);
        self.records += 1;
        self.queue.push_back((hub.to_owned(), card.to_owned(), generation));
    }

    /// Looks at the `n` records queued longest ago: forgets those with
    /// nothing left (a record nobody touches again would otherwise stay for
    /// good), queues the rest again.
    fn sweep(&mut self, now: u64, n: usize) {
        for _ in 0..n {
            let Some((hub, card, generation)) = self.queue.pop_front() else {
                return;
            };
            let current = self
                .hubs
                .get(&hub)
                .and_then(|c| c.cards.get(&card))
                .is_some_and(|r| r.generation == generation);
            if !current {
                continue;
            }
            self.update(&hub, &card, now, |record| record.prune(now));
            if self.hubs.get(&hub).is_some_and(|c| c.cards.contains_key(&card)) {
                self.queue.push_back((hub, card, generation));
            }
        }
    }

    /// Makes room in `hub`'s own share by forgetting its evictable card
    /// touched longest ago (records with nothing left are evictable too).
    /// Never another hub's, never a locked card or one under active
    /// guessing. Whether it made room. O(the hub's cards), never its tiers.
    fn evict_in_hub(&mut self, hub: &str, except: &str, now: u64) -> bool {
        let victim = self.hubs.get(hub).and_then(|c| c.oldest_evictable(Some(except), now));
        match victim {
            Some(key) => {
                self.remove(hub, &key);
                true
            }
            None => false,
        }
    }

    /// Makes room under the relay-wide bound, in two passes sharing one
    /// budget of [`CARD_EVICT_BUDGET`] cards inspected. First, among the
    /// [`CARD_EVICT_HUBS`] hubs holding the most units, the first (most units
    /// first) holding an evictable card gives up its evictable card touched
    /// longest ago; this pass may spend at most half the budget. Then a
    /// rotating scan of every record on every hub ([`Self::evict_rotating`])
    /// spends the rest, its place kept from one eviction to the next: hubs
    /// filled with locked cards can never starve eviction of evictable
    /// filler on smaller hubs. Which hub the request named plays no part (an
    /// attacker names any hub), and a locked card, or one under active
    /// guessing, is never taken. Bounded under the guard's lock: one pass
    /// over the hubs' counts (O(1) each), and at most the budget in cards
    /// inspected; none found within that, it fails closed. Whether it made
    /// room.
    fn evict_global(&mut self, hub: &str, except: &str, now: u64) -> bool {
        self.evict_global_within(hub, except, now, CARD_EVICT_HUBS, CARD_EVICT_BUDGET)
            .0
    }

    /// [`Self::evict_global`] with its bounds given: whether it made room,
    /// and how many cards it inspected.
    fn evict_global_within(
        &mut self,
        hub: &str,
        except: &str,
        now: u64,
        max_hubs: usize,
        budget: usize,
    ) -> (bool, usize) {
        // The top `max_hubs` by units, most first, kept as they come: never
        // a sort of every hub.
        let mut top: Vec<(usize, &String)> = Vec::with_capacity(max_hubs.min(self.hubs.len()));
        for (h, cards) in &self.hubs {
            let units = cards.units();
            if top.len() == max_hubs && top.last().is_none_or(|(least, _)| units <= *least) {
                continue;
            }
            let at = top.partition_point(|(u, _)| *u >= units);
            if top.len() == max_hubs {
                top.pop();
            }
            top.insert(at, (units, h));
        }
        let top_budget = budget / 2;
        let mut top_left = top_budget;
        let mut found = None;
        for (_, h) in top {
            if top_left == 0 {
                break;
            }
            let skip = (h.as_str() == hub).then_some(except);
            if let Some(key) = self.hubs[h].oldest_evictable_within(skip, now, &mut top_left) {
                found = Some((h.clone(), key));
                break;
            }
        }
        let mut left = budget - (top_budget - top_left);
        if let Some((h, key)) = found {
            self.remove(&h, &key);
            return (true, budget - left);
        }
        let made = self.evict_rotating(hub, except, now, &mut left);
        (made, budget - left)
    }

    /// Takes the first evictable record coming up in the sweep queue, a ring
    /// over every record of every hub: each one looked at and kept goes to
    /// the back, so the next eviction carries on where this one stopped,
    /// and every record comes up within one turn of the ring whatever its
    /// hub's size. Never `hub`'s `except`. Each entry popped (a stale one
    /// too) is taken off `budget`. Whether it made room.
    fn evict_rotating(&mut self, hub: &str, except: &str, now: u64, budget: &mut usize) -> bool {
        // At most one turn of the ring: past that, everything left has been
        // looked at.
        let mut turn = self.queue.len();
        while *budget > 0 && turn > 0 {
            turn -= 1;
            let Some((h, card, generation)) = self.queue.pop_front() else {
                return false;
            };
            *budget -= 1;
            let Some(record) = self.hubs.get(&h).and_then(|c| c.cards.get(&card)) else {
                continue;
            };
            if record.generation != generation {
                continue;
            }
            let protected = h == hub && card == except;
            if !protected && record.evictable(now) {
                self.remove(&h, &card);
                return true;
            }
            self.queue.push_back((h, card, generation));
        }
        false
    }
}

/// Brute-force protection for card passwords: progressive lockouts per
/// card and address tier, and a card-wide cooldown after a burst of
/// failures from anywhere. In memory, bounded per hub and in all; times are
/// ms on the relay's monotonic clock.
pub struct CardGuard {
    inner: Mutex<Guarded>,
    max_cards_per_hub: usize,
    max_units: usize,
}

impl Default for CardGuard {
    fn default() -> Self {
        Self::new(CARD_MAX_CARDS_PER_HUB, CARD_MAX_UNITS)
    }
}

impl CardGuard {
    /// A guard remembering at most `max_cards_per_hub` cards of each hub,
    /// and `max_units` tiers and cards together over every hub.
    pub fn new(max_cards_per_hub: usize, max_units: usize) -> Self {
        Self {
            inner: Mutex::new(Guarded::default()),
            max_cards_per_hub: max_cards_per_hub.max(1),
            max_units: max_units.max(8),
        }
    }

    /// Whether an unlock of `hub`'s `card` from `ip` may go to the hub. If
    /// so, it counts as a failure until [`settle`](Self::settle)d, so
    /// parallel guesses cannot slip past a lock; if not, how long until it
    /// may (ms, more than 0).
    pub fn attempt(&self, hub: &str, card: &str, ip: IpAddr, now: u64) -> Result<UnlockAttempt, u64> {
        let mut guarded = self.inner.lock().expect("card guard lock");
        let g = &mut *guarded;
        g.sweep(now, CARD_SWEEP_PER_ATTEMPT);
        let record = g.hubs.get(hub).and_then(|c| c.cards.get(card));
        // A held card answers at once, before any bound is even looked at.
        if let Some(wait) = record.and_then(|r| r.held_for(ip, now)) {
            return Err(wait);
        }
        let known = record.is_some();
        // What this failure may add: the card, and the caller's tiers it does
        // not hold yet.
        let need = usize::from(!known)
            + tiers(ip)
                .into_iter()
                .filter(|(key, _)| !record.is_some_and(|r| r.tiers.contains_key(key)))
                .count();
        if !known
            && g.hubs.get(hub).is_some_and(|c| c.cards.len() >= self.max_cards_per_hub)
            && !g.evict_in_hub(hub, card, now)
        {
            // Nothing evictable: hold the unlock back rather than lift a lock.
            return Err(CARD_FULL_WAIT_MS);
        }
        while g.units() + need > self.max_units {
            if !g.evict_global(hub, card, now) {
                return Err(CARD_FULL_WAIT_MS);
            }
        }
        if !g.hubs.get(hub).is_some_and(|c| c.cards.contains_key(card)) {
            g.insert(hub, card);
        }
        let result = g.update(hub, card, now, |record| {
            record.prune(now);
            record.touched = now;
            match record.held_for(ip, now) {
                Some(wait) => Err(wait),
                None => Ok(record.fail(ip, now)),
            }
        });
        let locks = result.expect("just made")?;
        Ok(UnlockAttempt {
            hub: hub.to_owned(),
            card: card.to_owned(),
            ip,
            at: now,
            locks,
        })
    }

    /// Records how an attempt went. A card left with nothing is forgotten.
    pub fn settle(&self, attempt: UnlockAttempt, outcome: UnlockOutcome) {
        let mut guarded = self.inner.lock().expect("card guard lock");
        guarded.update(&attempt.hub, &attempt.card, attempt.at, |record| match outcome {
            UnlockOutcome::Fail => {}
            UnlockOutcome::Unknown => record.refund(&attempt),
            UnlockOutcome::Ok => {
                if let Some(i) = record.recent.iter().position(|t| *t == attempt.at) {
                    record.recent.remove(i);
                }
                for (key, _) in tiers(attempt.ip) {
                    record.tiers.remove(&key);
                }
                record.refresh_lock();
            }
        });
    }

    /// Cards remembered now, over every hub.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        let g = self.inner.lock().expect("card guard lock");
        g.hubs.values().map(|c| c.cards.len()).sum()
    }

    /// Tiers remembered now, as counted, and as there really are.
    #[cfg(test)]
    fn tier_counts(&self) -> (usize, usize) {
        let g = self.inner.lock().expect("card guard lock");
        let real = g
            .hubs
            .values()
            .flat_map(|c| c.cards.values())
            .map(|r| r.tiers.len())
            .sum();
        let per_hub: usize = g.hubs.values().map(|c| c.tiers).sum();
        assert_eq!(per_hub, g.tiers, "per-hub counts add up");
        (g.tiers, real)
    }

    /// Cards and tiers together, as counted, and as there really are.
    #[cfg(test)]
    fn unit_counts(&self) -> (usize, usize) {
        let (tiers, real_tiers) = self.tier_counts();
        let g = self.inner.lock().expect("card guard lock");
        let real_records: usize = g.hubs.values().map(|c| c.cards.len()).sum();
        (tiers + g.records, real_tiers + real_records)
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
            let attempt = guard.attempt("hub", "card", ip, now).expect("let through");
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
        assert_eq!(guard.attempt("hub", "card", ip, now), Err(MIN));
        assert_eq!(guard.attempt("hub", "card", ip, now + MIN - 1), Err(1));
        // Another address is untouched; another card too.
        assert!(guard.attempt("hub", "card", v4(2), now).is_ok());
        assert!(guard.attempt("hub", "other", ip, now).is_ok());
        now += MIN;
        // 10: 15 min.
        fail_n(&guard, ip, 5, now);
        assert_eq!(guard.attempt("hub", "card", ip, now), Err(15 * MIN));
        now += 15 * MIN;
        // 15: an hour.
        fail_n(&guard, ip, 5, now);
        assert_eq!(guard.attempt("hub", "card", ip, now), Err(60 * MIN));
        now += 60 * MIN;
        // 20, and every failure after: a day.
        fail_n(&guard, ip, 5, now);
        assert_eq!(guard.attempt("hub", "card", ip, now), Err(24 * 60 * MIN));
        now += 24 * 60 * MIN;
        fail_n(&guard, ip, 1, now);
        assert_eq!(guard.attempt("hub", "card", ip, now), Err(24 * 60 * MIN));
    }

    #[test]
    fn failures_short_of_a_step_lock_nothing_and_ok_clears_them() {
        let guard = CardGuard::default();
        let ip = v4(3);
        fail_n(&guard, ip, 4, 0);
        let attempt = guard.attempt("hub", "card", ip, 0).unwrap();
        guard.settle(attempt, UnlockOutcome::Ok);
        // Cleared: four more failures still lock nothing.
        fail_n(&guard, ip, 4, 0);
        assert!(guard.attempt("hub", "card", ip, 0).is_ok());
    }

    #[test]
    fn an_unknown_outcome_lifts_the_lock_it_set() {
        // Four real failures, then an answer that says nothing: counted
        // (and locking) while in flight, then taken back, lock and all.
        let guard = CardGuard::default();
        let ip = v4(6);
        fail_n(&guard, ip, 4, 0);
        let attempt = guard.attempt("hub", "card", ip, 0).unwrap();
        assert_eq!(guard.attempt("hub", "card", ip, 0), Err(MIN), "locked while in flight");
        guard.settle(attempt, UnlockOutcome::Unknown);
        let fifth = guard.attempt("hub", "card", ip, 0).expect("the lock is lifted");
        guard.settle(fifth, UnlockOutcome::Fail);
        assert_eq!(
            guard.attempt("hub", "card", ip, 0),
            Err(MIN),
            "a real fifth failure locks"
        );
    }

    #[test]
    fn an_unknown_outcome_is_not_a_failure() {
        let guard = CardGuard::default();
        let ip = v4(4);
        for _ in 0..20 {
            let attempt = guard.attempt("hub", "card", ip, 0).unwrap();
            guard.settle(attempt, UnlockOutcome::Unknown);
        }
        // Each was counted while in flight and taken back after.
        assert!(guard.attempt("hub", "card", ip, 0).is_ok());
    }

    #[test]
    fn parallel_guesses_cannot_slip_past_a_lock() {
        // Five unlocks in flight at once: the sixth is held back before any
        // answer comes.
        let guard = CardGuard::default();
        let ip = v4(5);
        let held: Vec<_> = (0..5).map(|_| guard.attempt("hub", "card", ip, 0).unwrap()).collect();
        assert_eq!(guard.attempt("hub", "card", ip, 0), Err(MIN));
        for attempt in held {
            guard.settle(attempt, UnlockOutcome::Fail);
        }
        assert_eq!(guard.attempt("hub", "card", ip, 0), Err(MIN));
    }

    #[test]
    fn ipv6_tiers_lock_at_their_multiples() {
        // Rotating /64s inside one /56: each /64 locks at 5, the /56 at 10.
        let guard = CardGuard::default();
        let a: IpAddr = "2001:db8:1:100::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:101::1".parse().unwrap();
        let c: IpAddr = "2001:db8:1:102::1".parse().unwrap();
        fail_n(&guard, a, 5, 0);
        assert_eq!(guard.attempt("hub", "card", a, 0), Err(MIN), "the /64");
        fail_n(&guard, b, 5, 0);
        assert_eq!(
            guard.attempt("hub", "card", c, 0),
            Err(MIN),
            "a fresh /64, but its /56 has 10"
        );
        // Another /56 of the same /48 is free until the /48 has 20.
        let d: IpAddr = "2001:db8:1:200::1".parse().unwrap();
        assert!(guard.attempt("hub", "card", d, 0).is_ok());
    }

    #[test]
    fn a_burst_from_everywhere_cools_the_whole_card_down() {
        let guard = CardGuard::default();
        // 29 failures from 29 addresses within 15 minutes: nobody locked.
        for n in 0..29u8 {
            fail_n(&guard, v4(n), 1, u64::from(n) * 1000);
        }
        assert!(guard.attempt("hub", "card", v4(200), 29_000).is_ok());
        // That was the 30th (counted while in flight): the card cools down
        // for 15 minutes, for everyone, even if its answer never comes.
        assert_eq!(guard.attempt("hub", "card", v4(201), 29_000), Err(15 * MIN));
        assert_eq!(guard.attempt("hub", "card", v4(202), 29_000 + 15 * MIN - 1), Err(1));
        assert!(guard.attempt("hub", "card", v4(202), 29_000 + 15 * MIN).is_ok());
        // Other cards are untouched.
        assert!(guard.attempt("hub", "other", v4(201), 29_000).is_ok());
    }

    #[test]
    fn failures_spread_past_the_window_never_cool_a_card_down() {
        let guard = CardGuard::default();
        for n in 0..60u32 {
            fail_n(&guard, v4((n % 250) as u8), 1, u64::from(n) * 60_000);
        }
        assert!(guard.attempt("hub", "card", v4(251), 60 * 60_000).is_ok());
    }

    #[test]
    fn tiers_are_forgotten_a_day_after_their_last_failure() {
        let guard = CardGuard::default();
        let ip = v4(9);
        fail_n(&guard, ip, 4, 0);
        let day = 24 * 60 * MIN;
        // Four more after a day start from zero: no lock.
        fail_n(&guard, ip, 4, day);
        assert!(guard.attempt("hub", "card", ip, day).is_ok());
    }

    #[test]
    fn the_guard_is_bounded() {
        // One card every 16 minutes: the oldest is out of its burst window,
        // unlocked, and so may go.
        let guard = CardGuard::new(10, CARD_MAX_UNITS);
        for n in 0..100 {
            let attempt = guard.attempt("hub", &format!("card{n}"), v4(1), n * 16 * MIN).unwrap();
            guard.settle(attempt, UnlockOutcome::Fail);
            assert!(guard.len() <= 10);
        }
        // A burst of new cards at once: the share is full of cards under
        // active guessing, so the eleventh is held back, never let in by
        // forgetting one of them.
        let guard = CardGuard::new(10, CARD_MAX_UNITS);
        for n in 0..10 {
            let attempt = guard.attempt("hub", &format!("card{n}"), v4(1), 0).unwrap();
            guard.settle(attempt, UnlockOutcome::Fail);
        }
        assert_eq!(guard.attempt("hub", "card10", v4(1), 0), Err(CARD_FULL_WAIT_MS));
        assert_eq!(guard.len(), 10);
        // Tiers per card too: 29 failures per 15 minutes (never a card
        // cooldown), each from a new address, past the cap.
        let guard = CardGuard::default();
        for n in 0..(CARD_MAX_TIERS as u32 + 10) {
            let ip = IpAddr::from(n.to_be_bytes());
            let now = u64::from(n / 29) * 15 * MIN + u64::from(n % 29);
            let attempt = guard.attempt("hub", "card", ip, now).unwrap_or_else(|_| panic!("{n}"));
            guard.settle(attempt, UnlockOutcome::Fail);
        }
        let (counted, real) = guard.tier_counts();
        assert_eq!(counted, real);
        assert!(real <= CARD_MAX_TIERS);
    }

    #[test]
    fn answers_without_a_verdict_leave_nothing_behind() {
        // Unlocks of random tokens (the hub answers 404, no verdict) must
        // not fill the guard.
        let guard = CardGuard::default();
        for n in 0..500u32 {
            let attempt = guard.attempt("hub", &format!("random{n}"), v4(7), 0).unwrap();
            guard.settle(attempt, UnlockOutcome::Unknown);
        }
        assert_eq!(guard.len(), 0);
        assert_eq!(guard.tier_counts(), (0, 0));
        // And an ok clears a card that holds nothing else.
        let attempt = guard.attempt("hub", "card", v4(7), 0).unwrap();
        guard.settle(attempt, UnlockOutcome::Ok);
        assert_eq!(guard.len(), 0);
    }

    #[test]
    fn one_hubs_cards_never_push_out_anothers() {
        let guard = CardGuard::new(10, CARD_MAX_UNITS);
        // A victim hub's card holds a lock.
        fail_n(&guard, v4(1), 5, 0);
        // An attacker's hub fills its own share many times over.
        for n in 0..100 {
            if let Ok(attempt) = guard.attempt("attacker", &format!("card{n}"), v4(2), 0) {
                guard.settle(attempt, UnlockOutcome::Fail);
            }
        }
        assert_eq!(
            guard.attempt("hub", "card", v4(1), 0),
            Err(MIN),
            "the victim's lock stands"
        );
        assert!(guard.len() <= 11);
    }

    #[test]
    fn tiers_and_cards_are_bounded_over_every_hub() {
        // IPv6 callers count three tiers each, plus their card: 60 units in
        // all hold 15 cards.
        let guard = CardGuard::new(CARD_MAX_CARDS_PER_HUB, 60);
        for n in 0..200u16 {
            let ip: IpAddr = format!("2001:db8:{n:x}::1").parse().unwrap();
            let hub = format!("hub{}", n % 7);
            let now = u64::from(n) * 15 * MIN;
            let attempt = guard.attempt(&hub, &format!("card{n}"), ip, now).unwrap();
            guard.settle(attempt, UnlockOutcome::Fail);
            let (counted, real) = guard.unit_counts();
            assert_eq!(counted, real, "{n}");
            assert!(real <= 60, "{n}: {real}");
        }
    }

    #[test]
    fn a_hub_full_of_locked_cards_pushes_out_only_its_own() {
        // The attacker's hub holds its whole share, every card locked; a
        // victim card on another hub is under way, unlocked, four failures
        // in. Unlocks of fresh tokens on the attacker's hub (answered with
        // no verdict) must never cost the victim its count.
        for (per_hub, units) in [(10, CARD_MAX_UNITS), (1_000, 22)] {
            let guard = CardGuard::new(per_hub, units);
            fail_n(&guard, v4(1), 4, 0);
            for n in 0..10 {
                for _ in 0..5 {
                    let attempt = guard.attempt("attacker", &format!("locked{n}"), v4(2), 0).unwrap();
                    guard.settle(attempt, UnlockOutcome::Fail);
                }
            }
            for n in 0..100 {
                if let Ok(attempt) = guard.attempt("attacker", &format!("fresh{n}"), v4(3), 0) {
                    guard.settle(attempt, UnlockOutcome::Unknown);
                }
            }
            // The victim's fifth failure still locks: its count survived.
            fail_n(&guard, v4(1), 1, 0);
            assert_eq!(guard.attempt("hub", "card", v4(1), 0), Err(MIN), "{per_hub}/{units}");
            let (counted, real) = guard.unit_counts();
            assert_eq!(counted, real);
            assert!(real <= units);
        }
    }

    #[test]
    fn cards_left_with_nothing_are_swept_even_if_never_touched_again() {
        // A failure then an ok from the same address leaves a card with no
        // tier but a burst entry: nothing left once the burst window passes,
        // yet no unlock of that card ever comes again.
        let guard = CardGuard::default();
        for n in 0..100 {
            let card = format!("typo{n}");
            let attempt = guard.attempt("hub", &card, v4(1), 0).unwrap();
            guard.settle(attempt, UnlockOutcome::Fail);
            let attempt = guard.attempt("hub", &card, v4(1), 1).unwrap();
            guard.settle(attempt, UnlockOutcome::Ok);
        }
        assert_eq!(guard.len(), 100);
        assert_eq!(guard.tier_counts(), (0, 0));
        // Other unlocks, past the burst window, sweep them a few at a time.
        for n in 0..40 {
            let attempt = guard.attempt("other", &format!("probe{n}"), v4(2), 16 * MIN).unwrap();
            guard.settle(attempt, UnlockOutcome::Unknown);
        }
        assert_eq!(guard.len(), 0);
        assert_eq!(guard.unit_counts(), (0, 0));
    }

    #[test]
    fn an_unlock_naming_the_victims_hub_never_lifts_its_lock() {
        // Review 2b's repro: the bound is full, the victim's card locked; an
        // unlock of a random token on the victim's own hub must not make
        // room by forgetting it.
        let guard = CardGuard::new(1_000, 22);
        fail_n(&guard, v4(1), 5, 0);
        for n in 0..10 {
            let attempt = guard.attempt("attacker", &format!("filler{n}"), v4(2), 0).unwrap();
            guard.settle(attempt, UnlockOutcome::Fail);
        }
        assert_eq!(guard.unit_counts(), (22, 22));
        if let Ok(attempt) = guard.attempt("hub", "random", v4(3), 0) {
            guard.settle(attempt, UnlockOutcome::Unknown);
        }
        assert_eq!(guard.attempt("hub", "card", v4(1), 0), Err(MIN), "the lock stands");
        // Later, with the filler out of its burst window, the random token
        // may push the filler out, never the lock.
        let later = 20 * MIN;
        let attempt = guard
            .attempt("hub", "random2", v4(3), later)
            .expect("room from the filler");
        guard.settle(attempt, UnlockOutcome::Unknown);
        fail_n(&guard, v4(1), 0, later);
        let (counted, real) = guard.unit_counts();
        assert_eq!(counted, real);
        assert!(real <= 22);
    }

    #[test]
    fn guessing_one_card_never_pushes_out_another_card_of_the_same_hub() {
        let guard = CardGuard::new(1_000, 22);
        // Card A, locked, and filler from elsewhere fill the bound.
        fail_n(&guard, v4(1), 5, 0);
        for n in 0..10 {
            let attempt = guard.attempt("attacker", &format!("filler{n}"), v4(2), 0).unwrap();
            guard.settle(attempt, UnlockOutcome::Fail);
        }
        // Guesses at card B of the same hub, now and later.
        for at in [0, 20 * MIN, 40 * MIN] {
            for n in 0..3u8 {
                if let Ok(attempt) = guard.attempt("hub", "b", v4(10 + n), at) {
                    guard.settle(attempt, UnlockOutcome::Fail);
                }
            }
        }
        // A's lock was set at 0 for 60 s; it is a day-old count now, but
        // its record must have been kept while locked: check right away.
        let guard2 = CardGuard::new(1_000, 22);
        fail_n(&guard2, v4(1), 5, 0);
        for n in 0..10 {
            let attempt = guard2.attempt("attacker", &format!("filler{n}"), v4(2), 0).unwrap();
            guard2.settle(attempt, UnlockOutcome::Fail);
        }
        for n in 0..3u8 {
            if let Ok(attempt) = guard2.attempt("hub", "b", v4(10 + n), 30_000) {
                guard2.settle(attempt, UnlockOutcome::Fail);
            }
        }
        assert_eq!(
            guard2.attempt("hub", "card", v4(1), 30_000),
            Err(30_000),
            "A stays locked"
        );
        for g in [&guard, &guard2] {
            let (counted, real) = g.unit_counts();
            assert_eq!(counted, real);
            assert!(real <= 22);
        }
    }

    #[test]
    fn a_card_under_active_guessing_keeps_its_count_against_thin_filler() {
        // Filler spread thin, one old card on each of 50 hubs (two units
        // each); a victim card under active guessing: three failures from
        // its guesser and one from each of three other addresses, so its hub
        // holds more units than any other and is always looked at first.
        // Unlocks of random tokens on many hubs, each a failure that stands,
        // force room to be made every time: only old filler may go, and what
        // keeps the victim is its burst window, never hub ordering.
        let guard = CardGuard::new(1_000, 105);
        for n in 0..50u8 {
            let attempt = guard.attempt(&format!("hub{n}"), "filler", v4(n), 0).unwrap();
            guard.settle(attempt, UnlockOutcome::Fail);
        }
        let now = 20 * MIN;
        let victim = v4(200);
        for ip in [victim, victim, victim, v4(201), v4(202), v4(203)] {
            let attempt = guard.attempt("victim", "card", ip, now).unwrap();
            guard.settle(attempt, UnlockOutcome::Fail);
        }
        assert_eq!(guard.unit_counts(), (105, 105), "full");
        for n in 0..40u8 {
            let attempt = guard
                .attempt(&format!("hub{}", n % 50), &format!("random{n}"), v4(150), now)
                .expect("room from old filler");
            guard.settle(attempt, UnlockOutcome::Fail);
            let (counted, real) = guard.unit_counts();
            assert_eq!(counted, real);
            assert_eq!(real, 105, "{n}: each one pushed out a filler card");
        }
        // 10 filler cards, 40 random ones and the victim's.
        assert_eq!(guard.len(), 51);
        // The victim's count survived: two more failures make five, a lock.
        for _ in 0..2 {
            let attempt = guard.attempt("victim", "card", victim, now).unwrap();
            guard.settle(attempt, UnlockOutcome::Fail);
        }
        assert_eq!(guard.attempt("victim", "card", victim, now), Err(MIN));
    }

    /// A record on `hub`, unlocked and out of its burst window (evictable)
    /// unless `locked_until` is later than the time asked.
    fn put_card(g: &mut Guarded, hub: &str, card: &str, touched: u64, locked_until: u64) {
        g.insert(hub, card);
        let record = g.hubs.get_mut(hub).unwrap().cards.get_mut(card).unwrap();
        record.touched = touched;
        record.lock_until = locked_until;
    }

    #[test]
    fn global_eviction_is_bounded_and_fails_closed() {
        let now = 10 * MIN;
        let locked = 2 * now;
        // A hub of 100 locked cards, the most units, and one evictable card
        // on a smaller hub. A budget spent on the locked cards fails closed:
        // half on the top hubs, half on the ring.
        let mut g = Guarded::default();
        for n in 0..100 {
            put_card(&mut g, "big", &format!("locked{n}"), 0, locked);
        }
        put_card(&mut g, "small", "open", 0, 0);
        assert_eq!(g.evict_global_within("x", "y", now, 16, 50), (false, 50));
        assert_eq!(g.units(), 101, "nothing taken");
        assert_eq!(g.queue.len(), 101, "every record still queued");
        // The ring kept its place: 25 locked cards looked at, 75 to go, then
        // the open card. 100 spent on the top hubs, 76 on the ring.
        assert_eq!(g.evict_global_within("x", "y", now, 16, 200), (true, 176));
        assert!(!g.hubs.contains_key("small"));
        assert_eq!(g.hubs["big"].cards.len(), 100, "never a locked card");

        // Among the top hubs, the one with the most units goes first, its
        // card touched longest ago, whichever hub the request named.
        let mut g = Guarded::default();
        for n in 0..3 {
            put_card(&mut g, "most", &format!("card{n}"), 100 + n, 0);
        }
        put_card(&mut g, "named", "card", 0, 0);
        assert!(g.evict_global_within("named", "new", now, 16, 64).0);
        assert!(!g.hubs["most"].cards.contains_key("card0"));
        assert!(g.hubs["named"].cards.contains_key("card"));

        // The ring never takes the card the request is for, nor goes round
        // more than once: two records, two taken off the budget.
        let mut g = Guarded::default();
        put_card(&mut g, "big", "locked", 0, locked);
        put_card(&mut g, "hub", "card", 0, 0);
        let mut budget = 100;
        assert!(!g.evict_rotating("hub", "card", now, &mut budget));
        assert_eq!(budget, 98, "one turn of the ring, no more");
        assert_eq!(g.units(), 2);
        assert_eq!(g.queue.len(), 2);
    }

    #[test]
    fn filler_on_small_hubs_is_evicted_when_the_biggest_hubs_hold_only_locked_cards() {
        // 20 hubs of 10 locked cards each fill every top-hub slot; filler
        // sits one card each on 50 smaller hubs. Only the top hubs looked
        // at, eviction failed closed here and the filler held the bound.
        let now = 10 * MIN;
        let locked = 2 * now;
        let mut g = Guarded::default();
        for h in 0..20 {
            for n in 0..10 {
                put_card(&mut g, &format!("hub{h}"), &format!("locked{n}"), 0, locked);
            }
        }
        for h in 0..50 {
            put_card(&mut g, &format!("small{h}"), "filler", 0, 0);
        }
        for n in 0..50 {
            assert!(g.evict_global("other", "new", now), "{n}: a filler card goes");
            assert_eq!(g.units(), 250 - n - 1);
        }
        assert!(!g.evict_global("other", "new", now), "only locked cards left");
        assert_eq!(g.units(), 200, "every locked card stands");

        // More locked cards than one eviction's budget, queued before the
        // filler: each call carries the ring on where the last one stopped,
        // so the filler is reached within a bounded number of calls.
        let mut g = Guarded::default();
        for h in 0..20 {
            for n in 0..300 {
                put_card(&mut g, &format!("hub{h}"), &format!("locked{n}"), 0, locked);
            }
        }
        for h in 0..50 {
            put_card(&mut g, &format!("small{h}"), "filler", 0, 0);
        }
        let ring = CARD_EVICT_BUDGET - CARD_EVICT_BUDGET / 2;
        let calls = 6_000usize.div_ceil(ring) + 1;
        let mut made = Vec::with_capacity(calls);
        for _ in 0..calls {
            let (ok, inspected) = g.evict_global_within("other", "new", now, CARD_EVICT_HUBS, CARD_EVICT_BUDGET);
            assert!(inspected <= CARD_EVICT_BUDGET);
            made.push(ok);
        }
        // Calls 1-2 spend their ring share on locked cards and fail closed;
        // call 3 carries on past the last locked card to the first filler,
        // call 4 takes the next, now first in the ring.
        assert_eq!(
            made,
            [false, false, true, true],
            "the ring carried over across {calls} calls"
        );
        assert_eq!(g.units(), 6_048);
        let locked_left: usize = (0..20).map(|h| g.hubs[&format!("hub{h}")].cards.len()).sum();
        assert_eq!(locked_left, 6_000, "never a locked card");
    }

    #[test]
    fn unlocks_go_through_when_the_biggest_hubs_hold_only_locked_cards() {
        // End to end: 20 hubs each hold 3 locked cards (a card and a tier
        // each, 6 units), outranking 40 single-filler hubs (2 units each).
        // The bound is full; a fresh unlock on another hub pushes out filler,
        // and every lock stands.
        let units = 20 * 6 + 40 * 2;
        let guard = CardGuard::new(1_000, units);
        // Filler first, at 0; the locked cards a burst window later, so the
        // filler is out of its window while every lock (a minute) holds.
        for h in 0..40u8 {
            let attempt = guard.attempt(&format!("small{h}"), "filler", v4(100 + h), 0).unwrap();
            guard.settle(attempt, UnlockOutcome::Fail);
        }
        let later = CARD_BURST_WINDOW_MS;
        for h in 0..20u8 {
            for n in 0..3 {
                for _ in 0..5 {
                    let attempt = guard
                        .attempt(&format!("hub{h}"), &format!("locked{n}"), v4(h), later)
                        .unwrap();
                    guard.settle(attempt, UnlockOutcome::Fail);
                }
            }
        }
        assert_eq!(guard.unit_counts(), (units, units), "full");
        for n in 0..10u8 {
            let attempt = guard
                .attempt("other", &format!("new{n}"), v4(200 + n), later)
                .expect("room from filler on small hubs");
            guard.settle(attempt, UnlockOutcome::Fail);
            let (counted, real) = guard.unit_counts();
            assert_eq!(counted, real);
            assert!(real <= units);
        }
        for h in 0..20u8 {
            for n in 0..3 {
                assert!(
                    guard
                        .attempt(&format!("hub{h}"), &format!("locked{n}"), v4(h), later)
                        .is_err(),
                    "hub{h}/locked{n} still locked"
                );
            }
        }
    }

    #[test]
    fn a_guard_full_of_locked_cards_on_many_hubs_fails_closed() {
        // 200 hubs, each one locked card (a card and a tier): the bound is
        // full and nothing may go. A new unlock is held back, every lock
        // stands.
        let guard = CardGuard::new(1_000, 400);
        for h in 0..200u32 {
            let hub = format!("hub{h}");
            for _ in 0..5 {
                let attempt = guard.attempt(&hub, "card", v4(1), 0).unwrap();
                guard.settle(attempt, UnlockOutcome::Fail);
            }
        }
        assert_eq!(guard.unit_counts(), (400, 400));
        assert_eq!(guard.attempt("hub0", "new", v4(2), 0), Err(CARD_FULL_WAIT_MS));
        assert_eq!(guard.attempt("other", "new", v4(2), 0), Err(CARD_FULL_WAIT_MS));
        for h in 0..200u32 {
            assert_eq!(guard.attempt(&format!("hub{h}"), "card", v4(1), 0), Err(MIN), "{h}");
        }
        assert_eq!(guard.unit_counts(), (400, 400));
    }
}
