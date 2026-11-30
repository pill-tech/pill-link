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

/// How many things are open at once per address.
pub struct ConcurrencyLimiter {
    max: usize,
    open: Mutex<HashMap<IpAddr, usize>>,
}

/// One open thing; let go when dropped.
pub struct ConcurrencyGuard {
    limiter: Arc<ConcurrencyLimiter>,
    ip: IpAddr,
}

impl ConcurrencyLimiter {
    /// At most `max` at once per address.
    pub fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            max,
            open: Mutex::new(HashMap::new()),
        })
    }

    /// Counts one more for `ip` (by its [`ip_key`]), unless it is at its
    /// limit.
    pub fn acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConcurrencyGuard> {
        let ip = ip_key(ip);
        let mut open = self.open.lock().expect("concurrency lock");
        let count = open.entry(ip).or_insert(0);
        if *count >= self.max {
            return None;
        }
        *count += 1;
        Some(ConcurrencyGuard {
            limiter: self.clone(),
            ip,
        })
    }

    /// How many are open for `ip`.
    #[cfg(test)]
    pub fn count(&self, ip: IpAddr) -> usize {
        self.open
            .lock()
            .expect("concurrency lock")
            .get(&ip_key(ip))
            .copied()
            .unwrap_or(0)
    }
}

impl Drop for ConcurrencyGuard {
    fn drop(&mut self) {
        let mut open = self.limiter.open.lock().expect("concurrency lock");
        if let Some(count) = open.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.ip);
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
