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
}
