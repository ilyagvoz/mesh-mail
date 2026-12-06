//! Reconnection pacing (design §8.7): per-peer exponential backoff with
//! full jitter, and a node-wide token bucket that bounds dial storms.

use std::time::{Duration, Instant};

use crate::rng::Rng;

/// Per-peer backoff: after a failed dial or a lost session, wait
/// `random(0, min(cap, base × 2^n))`, n = consecutive failures (Brooker,
/// "Exponential Backoff and Jitter", 2015).
#[derive(Clone, Debug)]
pub struct Backoff {
    base: Duration,
    cap: Duration,
    failures: u32,
}

impl Backoff {
    pub fn new(base: Duration, cap: Duration) -> Self {
        Self {
            base,
            cap,
            failures: 0,
        }
    }

    pub fn failures(&self) -> u32 {
        self.failures
    }

    /// Restores a remembered failure count (after a restart).
    pub fn set_failures(&mut self, n: u32) {
        self.failures = n;
    }

    /// Any successful contact, inbound or outbound, starts over.
    pub fn reset(&mut self) {
        self.failures = 0;
    }

    pub fn record_failure(&mut self) {
        self.failures = self.failures.saturating_add(1);
    }

    /// The ceiling for the current failure count. `cap_hint` lowers the cap
    /// further (half the shortest contact window seen with the peer), but
    /// never below 30 s or the base.
    pub fn ceiling(&self, cap_hint: Option<Duration>) -> Duration {
        let mut cap = self.cap;
        if let Some(h) = cap_hint {
            cap = cap.min(h.max(Duration::from_secs(30)));
        }
        cap = cap.max(self.base);
        let factor = 1u32.checked_shl(self.failures.min(31)).unwrap_or(u32::MAX);
        self.base.saturating_mul(factor).min(cap)
    }

    /// A delay drawn with full jitter.
    pub fn delay(&self, rng: &mut Rng, cap_hint: Option<Duration>) -> Duration {
        rng.duration_up_to(self.ceiling(cap_hint))
    }
}

/// A token bucket: `rate` tokens a second, holding at most `burst`.
#[derive(Clone, Debug)]
pub struct TokenBucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(rate_per_sec: f64, burst: u32) -> Self {
        Self {
            rate: rate_per_sec.max(f64::MIN_POSITIVE),
            burst: f64::from(burst.max(1)),
            tokens: f64::from(burst.max(1)),
            last: Instant::now(),
        }
    }

    /// Takes a token, or says how long until one is free.
    pub fn take(&mut self, now: Instant) -> Result<(), Duration> {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            Err(Duration::from_secs_f64((1.0 - self.tokens) / self.rate))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ceiling_doubles_up_to_the_cap_and_resets() {
        let mut b = Backoff::new(Duration::from_secs(2), Duration::from_secs(900));
        assert_eq!(b.ceiling(None), Duration::from_secs(2));
        b.record_failure();
        assert_eq!(b.ceiling(None), Duration::from_secs(4));
        for _ in 0..40 {
            b.record_failure();
        }
        assert_eq!(b.ceiling(None), Duration::from_secs(900));
        assert_eq!(
            b.ceiling(Some(Duration::from_secs(5))),
            Duration::from_secs(30),
            "a short contact window lowers the cap, not below 30 s"
        );
        b.reset();
        assert_eq!(b.ceiling(None), Duration::from_secs(2));
    }

    #[test]
    fn jittered_delays_stay_under_the_ceiling() {
        let mut rng = Rng::new(1);
        let mut b = Backoff::new(Duration::from_millis(100), Duration::from_secs(2));
        for _ in 0..5 {
            b.record_failure();
        }
        let ceiling = b.ceiling(None);
        let delays: Vec<_> = (0..200).map(|_| b.delay(&mut rng, None)).collect();
        assert!(delays.iter().all(|d| *d <= ceiling));
        assert!(delays.iter().any(|d| *d < ceiling / 2), "full jitter");
    }

    #[test]
    fn bucket_limits_bursts() {
        let start = Instant::now();
        let mut t = TokenBucket::new(10.0, 3);
        for _ in 0..3 {
            t.take(start).unwrap();
        }
        let wait = t.take(start).unwrap_err();
        assert!(wait <= Duration::from_millis(101));
        t.take(start + Duration::from_millis(150)).unwrap();
    }
}
