//! Retry timing toward the home node (design §8.7): backoff is per peer, not
//! per item, with full jitter. After `n` consecutive failures the next try
//! waits a random time in `0..=min(cap, base × 2^n)`. Any success resets `n`
//! and lets the queue drain at once.

use serde::{Deserialize, Serialize};

use crate::clock::Rng;
use crate::params::Params;

/// Persistent retry state for one peer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Backoff {
    /// Consecutive failed contacts.
    pub failures: u32,
    /// Earliest time (ms) the next attempt may start; 0 means now.
    pub next_attempt_ms: u64,
}

impl Backoff {
    /// Whether an attempt may start at `now_ms`.
    pub fn due(&self, now_ms: u64) -> bool {
        now_ms >= self.next_attempt_ms
    }

    /// The upper bound of the wait after `failures` failures.
    pub fn ceiling_ms(params: &Params, failures: u32) -> u64 {
        let base = u64::try_from(params.backoff_base.as_millis()).unwrap_or(u64::MAX);
        let cap = u64::try_from(params.backoff_cap.as_millis()).unwrap_or(u64::MAX);
        let factor = 1u64.checked_shl(failures.min(63)).unwrap_or(u64::MAX);
        base.saturating_mul(factor).min(cap)
    }

    /// Records a failed contact. `retry_after_ms` is a floor the node asked
    /// for (status 4 or 11); the wait never goes below it.
    pub fn record_failure(
        &mut self,
        params: &Params,
        rng: &mut dyn Rng,
        now_ms: u64,
        retry_after_ms: Option<u64>,
    ) -> u64 {
        self.failures = self.failures.saturating_add(1);
        let ceiling = Self::ceiling_ms(params, self.failures);
        let wait = rng.below_or_eq(ceiling).max(retry_after_ms.unwrap_or(0));
        self.next_attempt_ms = now_ms.saturating_add(wait);
        wait
    }

    /// Records a successful contact.
    pub fn record_success(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::SeededRng;
    use std::time::Duration;

    #[test]
    fn ceiling_doubles_then_caps() {
        let params = Params::default();
        assert_eq!(Backoff::ceiling_ms(&params, 0), 2_000);
        assert_eq!(Backoff::ceiling_ms(&params, 1), 4_000);
        assert_eq!(Backoff::ceiling_ms(&params, 5), 64_000);
        assert_eq!(Backoff::ceiling_ms(&params, 9), 900_000);
        assert_eq!(Backoff::ceiling_ms(&params, 200), 900_000);
    }

    #[test]
    fn waits_grow_stay_in_bounds_and_reset_on_success() {
        let params = Params {
            backoff_base: Duration::from_millis(100),
            backoff_cap: Duration::from_secs(10),
            ..Params::default()
        };
        let mut rng = SeededRng::new(7);
        let mut backoff = Backoff::default();
        let mut sum_early = 0;
        let mut sum_late = 0;
        for round in 0..2000u64 {
            backoff.record_success();
            for n in 1..=8u32 {
                let wait = backoff.record_failure(&params, &mut rng, round, None);
                assert!(wait <= Backoff::ceiling_ms(&params, n));
                assert_eq!(backoff.next_attempt_ms, round + wait);
                if n == 1 {
                    sum_early += wait;
                }
                if n == 8 {
                    sum_late += wait;
                }
            }
        }
        // Average wait after 8 failures is far above the one after 1.
        assert!(sum_late > sum_early * 20, "{sum_late} vs {sum_early}");
        backoff.record_success();
        assert_eq!(backoff, Backoff::default());
        assert!(backoff.due(0));
    }

    #[test]
    fn retry_after_is_a_floor() {
        let params = Params::default();
        let mut rng = SeededRng::new(1);
        let mut backoff = Backoff::default();
        let wait = backoff.record_failure(&params, &mut rng, 1_000, Some(30_000));
        assert!(wait >= 30_000);
        assert!(!backoff.due(1_000 + 29_999));
        assert!(backoff.due(1_000 + wait));
    }
}
