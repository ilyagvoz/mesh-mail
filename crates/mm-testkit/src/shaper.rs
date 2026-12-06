//! The fault model of one direction of one link, as a pure state machine.
//!
//! The relay feeds it each packet with the current time and gets back when
//! (and how many times) to deliver it, or why it was dropped. Nothing here
//! touches a socket or a clock, so every fault can be tested exactly, with a
//! virtual clock, in microseconds.

use std::time::{Duration, Instant};

use crate::profile::LinkProfile;
use crate::rng::Rng;

/// Why the relay dropped a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DropReason {
    /// Random (independent) loss.
    Loss,
    /// Bursty (Gilbert–Elliott) loss.
    Burst,
    /// The bandwidth-capped queue was full.
    QueueFull,
    /// The link was down: cut, partitioned, flapping or a node offline.
    LinkDown,
    /// Nothing was listening at the far end (node stopped or not started).
    NoListener,
}

impl std::fmt::Display for DropReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Loss => "random loss",
            Self::Burst => "burst loss",
            Self::QueueFull => "queue full",
            Self::LinkDown => "link down",
            Self::NoListener => "no listener",
        })
    }
}

/// When to deliver one packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Drop(DropReason),
    Deliver(Delivery),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Delivery {
    pub at: Instant,
    /// A second copy, when the packet was duplicated.
    pub duplicate_at: Option<Instant>,
    /// The packet was held back to be overtaken.
    pub reordered: bool,
    /// TCP only: how many simulated retransmissions it took.
    pub retransmits: u32,
}

/// Per-packet random draws, always taken in the same order and number, so a
/// packet's random fate depends only on the seed and its position in the
/// link's stream, never on timing.
struct Draws {
    loss: f64,
    burst_transition: f64,
    burst_loss: f64,
    jitter: f64,
    reorder: f64,
    duplicate: f64,
    duplicate_jitter: f64,
}

#[derive(Debug)]
pub(crate) struct Shaper {
    rng: Rng,
    /// Separate stream for TCP retransmissions, so they don't shift `rng`.
    retransmit_rng: Rng,
    in_bad_state: bool,
    /// When the capped "wire" next falls idle.
    wire_free_at: Option<Instant>,
}

impl Shaper {
    pub fn new(seed: u64) -> Self {
        Self {
            rng: Rng::new(seed),
            retransmit_rng: Rng::new(seed ^ 0x7463_7072_6574_7278),
            in_bad_state: false,
            wire_free_at: None,
        }
    }

    fn draw(&mut self) -> Draws {
        let r = &mut self.rng;
        Draws {
            loss: r.next_f64(),
            burst_transition: r.next_f64(),
            burst_loss: r.next_f64(),
            jitter: r.next_f64(),
            reorder: r.next_f64(),
            duplicate: r.next_f64(),
            duplicate_jitter: r.next_f64(),
        }
    }

    /// Bytes waiting for the capped wire at `now`.
    pub fn backlog_bytes(&self, profile: &LinkProfile, now: Instant) -> u64 {
        match (profile.bandwidth_bytes_per_sec, self.wire_free_at) {
            (Some(rate), Some(free)) if free > now => {
                ((free - now).as_secs_f64() * rate as f64).round() as u64
            }
            _ => 0,
        }
    }

    /// How long the capped wire stays busy after `now`.
    pub fn backlog_time(&self, now: Instant) -> Duration {
        self.wire_free_at
            .map_or(Duration::ZERO, |free| free.saturating_duration_since(now))
    }

    /// Decide the fate of a `len`-byte packet arriving at `now`. `ordered`
    /// is true for TCP streams: loss becomes retransmission delay. Order
    /// within a stream is the caller's to keep (the relay writes each
    /// stream's chunks first in, first out), so streams sharing a link block
    /// only behind their own retransmissions, never each other's.
    pub fn on_packet(
        &mut self,
        profile: &LinkProfile,
        now: Instant,
        len: usize,
        ordered: bool,
    ) -> Verdict {
        let d = self.draw();

        // Burst state moves once per packet, whatever happens to it.
        let mut burst_drop = false;
        if let Some(b) = profile.burst_loss {
            if self.in_bad_state {
                if d.burst_transition < b.exit_bad {
                    self.in_bad_state = false;
                }
            } else if d.burst_transition < b.enter_bad {
                self.in_bad_state = true;
            }
            burst_drop = self.in_bad_state && d.burst_loss < b.loss_in_bad;
        } else {
            self.in_bad_state = false;
        }
        let random_drop = d.loss < profile.loss;

        // Bottleneck queue: tail drop when full (datagrams only; a TCP
        // sender is paced by the relay instead).
        let departs = match profile.bandwidth_bytes_per_sec {
            // A zero-capacity link carries nothing. The TCP relay waits for
            // capacity before it gets here; a datagram is lost.
            Some(0) if !ordered => return Verdict::Drop(DropReason::QueueFull),
            Some(rate) if rate > 0 => {
                if !ordered
                    && let Some(limit) = profile.effective_queue_limit()
                    && self.backlog_bytes(profile, now) + len as u64 > limit
                {
                    return Verdict::Drop(DropReason::QueueFull);
                }
                let start = self.wire_free_at.map_or(now, |f| f.max(now));
                let done = start + Duration::from_secs_f64(len as f64 / rate as f64);
                self.wire_free_at = Some(done);
                done
            }
            _ => now,
        };

        // Jitter varies the propagation delay only, never below zero, so a
        // packet still spends its full time on the capped wire.
        let mut at = departs + propagation(profile, d.jitter);

        if ordered {
            // A lost segment is resent after a retransmission timeout, with
            // backoff; everything behind it waits (head-of-line blocking).
            let mut retransmits = 0;
            let mut lost = random_drop || burst_drop;
            let mut rto = retransmit_timeout(profile);
            while lost && retransmits < 8 {
                at += rto;
                rto *= 2;
                retransmits += 1;
                lost = self.retransmit_rng.next_f64()
                    < profile
                        .loss
                        .max(profile.burst_loss.map_or(0.0, |b| b.average_loss()));
            }
            return Verdict::Deliver(Delivery {
                at,
                duplicate_at: None,
                reordered: false,
                retransmits,
            });
        }

        if burst_drop {
            return Verdict::Drop(DropReason::Burst);
        }
        if random_drop {
            return Verdict::Drop(DropReason::Loss);
        }

        let reordered = d.reorder < profile.reorder;
        if reordered {
            at += profile.reorder_delay;
        }
        let duplicate_at = (d.duplicate < profile.duplicate)
            .then(|| departs + propagation(profile, d.duplicate_jitter));
        Verdict::Deliver(Delivery {
            at,
            duplicate_at,
            reordered,
            retransmits: 0,
        })
    }
}

/// Latency varied uniformly by up to the jitter either way (`u` in
/// `[0, 1)`), and never below zero.
fn propagation(profile: &LinkProfile, u: f64) -> Duration {
    let base = profile.latency.as_secs_f64();
    let offset = (u * 2.0 - 1.0) * profile.jitter.as_secs_f64();
    Duration::from_secs_f64((base + offset).max(0.0))
}

/// A TCP-like retransmission timeout: twice the round trip plus four times
/// the jitter, and at least 200 ms (Linux's floor).
fn retransmit_timeout(profile: &LinkProfile) -> Duration {
    (profile.latency * 4 + profile.jitter * 4).max(Duration::from_millis(200))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::BurstLoss;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// Feed `n` packets of `len` bytes, one every `gap`, and collect verdicts.
    fn run(profile: &LinkProfile, seed: u64, n: usize, len: usize, gap: Duration) -> Vec<Verdict> {
        let mut s = Shaper::new(seed);
        let t0 = Instant::now();
        (0..n)
            .map(|i| s.on_packet(profile, t0 + gap * i as u32, len, false))
            .collect()
    }

    fn dropped(v: &[Verdict]) -> usize {
        v.iter().filter(|v| matches!(v, Verdict::Drop(_))).count()
    }

    #[test]
    fn perfect_link_delivers_everything_at_once() {
        let mut s = Shaper::new(1);
        let now = Instant::now();
        let v = s.on_packet(&LinkProfile::perfect(), now, 1200, false);
        assert_eq!(
            v,
            Verdict::Deliver(Delivery {
                at: now,
                duplicate_at: None,
                reordered: false,
                retransmits: 0
            })
        );
    }

    #[test]
    fn latency_and_jitter_stay_in_bounds_and_spread() {
        let p = LinkProfile::perfect()
            .with_latency(ms(100))
            .with_jitter(ms(30));
        let mut s = Shaper::new(9);
        let t0 = Instant::now();
        let mut delays = Vec::new();
        for _ in 0..2000 {
            let Verdict::Deliver(d) = s.on_packet(&p, t0, 100, false) else {
                panic!("no loss configured")
            };
            delays.push((d.at - t0).as_secs_f64() * 1000.0);
        }
        let min = delays.iter().cloned().fold(f64::MAX, f64::min);
        let max = delays.iter().cloned().fold(f64::MIN, f64::max);
        let mean = delays.iter().sum::<f64>() / delays.len() as f64;
        assert!(min >= 70.0 && max <= 130.0, "{min}..{max}");
        assert!(min < 75.0 && max > 125.0, "jitter should fill its range");
        assert!((mean - 100.0).abs() < 3.0, "mean {mean}");
    }

    #[test]
    fn bandwidth_cap_paces_departures() {
        // 10 KB/s, 100 packets of 1000 bytes all at once: the last arrives
        // ten seconds later, and they come out evenly spaced.
        let p = LinkProfile::perfect()
            .with_bandwidth(10_000)
            .with_queue_limit(1 << 20);
        let mut s = Shaper::new(3);
        let t0 = Instant::now();
        let ats: Vec<Instant> = (0..100)
            .map(|_| match s.on_packet(&p, t0, 1000, false) {
                Verdict::Deliver(d) => d.at,
                v => panic!("{v:?}"),
            })
            .collect();
        assert_eq!(ats[0] - t0, ms(100));
        assert_eq!(*ats.last().unwrap() - t0, Duration::from_secs(10));
        assert_eq!(s.backlog_bytes(&p, t0), 100_000);
    }

    #[test]
    fn full_queue_tail_drops() {
        // 1 KB/s with a 5 KB queue: of 20 KB sent at once, 5 KB get through.
        let p = LinkProfile::perfect()
            .with_bandwidth(1000)
            .with_queue_limit(5000);
        let v = run(&p, 4, 20, 1000, Duration::ZERO);
        assert_eq!(dropped(&v), 15);
        assert!(
            v[5..]
                .iter()
                .all(|v| *v == Verdict::Drop(DropReason::QueueFull))
        );
        // Sent slower than the cap, nothing drops.
        assert_eq!(dropped(&run(&p, 4, 20, 1000, ms(1001))), 0);
    }

    #[test]
    fn random_loss_matches_its_rate() {
        let p = LinkProfile::perfect().with_loss(0.2);
        let v = run(&p, 5, 20_000, 100, Duration::ZERO);
        let rate = dropped(&v) as f64 / v.len() as f64;
        assert!((rate - 0.2).abs() < 0.01, "{rate}");
    }

    #[test]
    fn burst_loss_comes_in_runs() {
        let p = LinkProfile::perfect().with_burst_loss(BurstLoss::new(0.1, 5.0));
        let v = run(&p, 6, 50_000, 100, Duration::ZERO);
        let lost: Vec<bool> = v.iter().map(|v| matches!(v, Verdict::Drop(_))).collect();
        let rate = lost.iter().filter(|l| **l).count() as f64 / lost.len() as f64;
        let runs = lost.windows(2).filter(|w| w[1] && !w[0]).count().max(1);
        let mean_run = lost.iter().filter(|l| **l).count() as f64 / runs as f64;
        assert!((rate - 0.1).abs() < 0.02, "rate {rate}");
        // Independent loss at 10% gives runs of about 1.1.
        assert!((4.0..6.0).contains(&mean_run), "mean run {mean_run}");
    }

    #[test]
    fn reorder_and_duplicate_happen_at_their_rates() {
        let p = LinkProfile::perfect()
            .with_latency(ms(10))
            .with_reorder(0.1, ms(50))
            .with_duplicate(0.05);
        let v = run(&p, 7, 10_000, 100, ms(1));
        let (mut re, mut dup) = (0, 0);
        for v in &v {
            let Verdict::Deliver(d) = v else { panic!() };
            re += usize::from(d.reordered);
            dup += usize::from(d.duplicate_at.is_some());
        }
        assert!((900..1100).contains(&re), "{re}");
        assert!((400..600).contains(&dup), "{dup}");
    }

    #[test]
    fn same_seed_same_fate_whatever_the_timing() {
        let p = LinkProfile::perfect()
            .with_loss(0.1)
            .with_burst_loss(BurstLoss::new(0.05, 3.0))
            .with_jitter(ms(20));
        let fates = |seed, gap| -> Vec<bool> {
            run(&p, seed, 1000, 100, gap)
                .iter()
                .map(|v| matches!(v, Verdict::Drop(_)))
                .collect()
        };
        assert_eq!(fates(11, ms(1)), fates(11, ms(37)));
        assert_ne!(fates(11, ms(1)), fates(12, ms(1)));
    }

    #[test]
    fn jitter_beyond_latency_never_skips_the_wire() {
        // 1 KB/s, no latency, 10 s of jitter: still a second on the wire.
        let p = LinkProfile::perfect()
            .with_bandwidth(1000)
            .with_jitter(Duration::from_secs(10));
        for seed in 0..50 {
            let mut s = Shaper::new(seed);
            let t0 = Instant::now();
            let Verdict::Deliver(d) = s.on_packet(&p, t0, 1000, false) else {
                panic!()
            };
            assert!(d.at >= t0 + Duration::from_secs(1), "seed {seed}");
            assert!(
                d.duplicate_at
                    .is_none_or(|a| a >= t0 + Duration::from_secs(1))
            );
        }
    }

    #[test]
    fn zero_capacity_carries_no_datagrams() {
        let p = LinkProfile::perfect().with_bandwidth(0);
        let v = run(&p, 1, 10, 100, ms(1));
        assert!(v.iter().all(|v| *v == Verdict::Drop(DropReason::QueueFull)));
    }

    #[test]
    fn tcp_turns_loss_into_ordered_delay() {
        let p = LinkProfile::perfect().with_latency(ms(20)).with_loss(0.3);
        let mut s = Shaper::new(8);
        let t0 = Instant::now();
        let mut retransmitted = 0;
        for i in 0..500u32 {
            let sent = t0 + ms(1) * i;
            let Verdict::Deliver(d) = s.on_packet(&p, sent, 1000, true) else {
                panic!("TCP never drops")
            };
            assert!(d.duplicate_at.is_none() && !d.reordered);
            if d.retransmits > 0 {
                assert!(d.at >= sent + ms(20) + ms(200), "waits at least one RTO");
                retransmitted += 1;
            }
        }
        assert!((100..200).contains(&retransmitted), "{retransmitted}");
    }
}
