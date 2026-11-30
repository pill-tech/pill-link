//! Rate and concurrency limits, kept in memory.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::config::Rate;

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
                // Still full: too many distinct keys at once. Start over
                // rather than grow without bound.
                tracing::warn!(keys = buckets.len(), "rate limiter full; resetting");
                buckets.clear();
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

    /// Counts one more for `ip`, unless it is at its limit.
    pub fn acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConcurrencyGuard> {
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
            .get(&ip)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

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
