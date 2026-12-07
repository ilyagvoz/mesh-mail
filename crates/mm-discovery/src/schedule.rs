//! When to send beacons (design §7.2): every 5 s for the first minute after
//! a start or an interface change, then doubling up to 60 s, each interval
//! with ±20% random jitter. A fixed per-host offset delays the first beacon
//! so nodes started together do not beacon in step.

use std::time::Duration;

use mm_admission::rng::Rng;

use crate::params::DiscoveryParams;

/// The beacon timer of one node.
#[derive(Clone, Debug)]
pub struct BeaconSchedule {
    /// Fixed per host, below the fast interval.
    offset: Duration,
    /// Time since the last (re)start, as the caller counts it.
    since_start: Duration,
    /// The un-jittered interval in use once the fast phase is over.
    interval: Duration,
    first: bool,
}

/// A uniform fraction in [0, 1).
fn unit(rng: &mut dyn Rng) -> f64 {
    let mut b = [0u8; 8];
    rng.fill(&mut b);
    (u64::from_le_bytes(b) >> 11) as f64 / (1u64 << 53) as f64
}

impl BeaconSchedule {
    /// `host_seed` fixes the per-host offset (the node id's first bytes).
    pub fn new(host_seed: u64, p: &DiscoveryParams) -> Self {
        let fast = p.beacon_fast.as_millis().max(1) as u64;
        Self {
            offset: Duration::from_millis(host_seed % fast),
            since_start: Duration::ZERO,
            interval: p.beacon_fast,
            first: true,
        }
    }

    /// After an interface change: fast beacons again.
    pub fn restart(&mut self, p: &DiscoveryParams) {
        self.since_start = Duration::ZERO;
        self.interval = p.beacon_fast;
        self.first = true;
    }

    /// The wait before the next beacon.
    pub fn next_delay(&mut self, rng: &mut dyn Rng, p: &DiscoveryParams) -> Duration {
        if self.first {
            self.first = false;
            return self.offset;
        }
        let base = if self.since_start < p.beacon_fast_for {
            p.beacon_fast
        } else {
            self.interval = (self.interval * 2).min(p.beacon_slow).max(p.beacon_fast);
            self.interval
        };
        let j = p.beacon_jitter.clamp(0.0, 0.9);
        let factor = 1.0 - j + 2.0 * j * unit(rng);
        let d = base.mul_f64(factor);
        self.since_start += d;
        d
    }
}

#[cfg(test)]
mod tests {
    use mm_admission::rng::SeededRng;

    use super::*;

    #[test]
    fn fast_for_a_minute_then_doubling_to_a_minute_with_jitter() {
        let p = DiscoveryParams::default();
        let mut rng = SeededRng::new(3);
        let mut s = BeaconSchedule::new(1234, &p);
        assert_eq!(s.next_delay(&mut rng, &p), Duration::from_millis(1234));
        let mut t = Duration::ZERO;
        let mut gaps = Vec::new();
        while t < Duration::from_secs(600) {
            let d = s.next_delay(&mut rng, &p);
            t += d;
            gaps.push((t, d));
        }
        for (at, d) in &gaps {
            if *at <= Duration::from_secs(55) {
                assert!(
                    *d >= Duration::from_secs(4) && *d <= Duration::from_secs(6),
                    "{d:?}"
                );
            }
            assert!(*d <= Duration::from_secs(72), "{d:?}");
        }
        let late: Vec<_> = gaps
            .iter()
            .filter(|(at, _)| *at > Duration::from_secs(300))
            .collect();
        assert!(late.iter().all(|(_, d)| *d >= Duration::from_secs(48)));
        // The interval grows through 10, 20 and 40 s before it settles.
        assert!(
            gaps.iter()
                .any(|(_, d)| *d >= Duration::from_secs(8) && *d <= Duration::from_secs(12))
        );
        assert!(
            gaps.iter()
                .any(|(_, d)| *d >= Duration::from_secs(32) && *d <= Duration::from_secs(48))
        );

        s.restart(&p);
        assert_eq!(s.next_delay(&mut rng, &p), Duration::from_millis(1234));
        let d = s.next_delay(&mut rng, &p);
        assert!(d <= Duration::from_secs(6));
    }

    #[test]
    fn hosts_started_together_are_offset() {
        let p = DiscoveryParams::default();
        let mut rng = SeededRng::new(4);
        let a = BeaconSchedule::new(1000, &p).next_delay(&mut rng, &p);
        let b = BeaconSchedule::new(3500, &p).next_delay(&mut rng, &p);
        assert_ne!(a, b);
        assert!(a < p.beacon_fast && b < p.beacon_fast);
    }
}
