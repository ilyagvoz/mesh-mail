//! A peer link's rate, as this node estimates it (design §14.6, row 44).
//!
//! Where the operator has not set `link_rate_kbps` for a peer, the node
//! times the peer's answers (see `mm_net::rate`) and keeps, per peer and
//! across sessions and restarts, an estimate of the rate at which it
//! receives from the peer. The dial rules (§8.7) use it to tell a sign-in
//! that is slow on a narrow link from one that is stuck after a drop.
//!
//! This module holds the bookkeeping, free of I/O: what a session's
//! samples do to the estimate, when it goes stale, what the peer stated,
//! when a probe may go, and the rate R the dial rules use.

use std::time::Duration;

/// The lowest R (kbit/s): a peer that answers slowly or states a low rate
/// can make this node no more careful than this.
pub const MIN_R: f64 = 2.4;

/// The highest R (kbit/s), meaning "fast": its uses in §8.7 change
/// nothing.
pub const FAST: f64 = mm_net::rate::FAST_KBPS;

/// Bytes of one full-size datagram, for the airtime added to the path
/// floor's upper bound (§14.6).
const DATAGRAM_BITS: f64 = 1200.0 * 8.0;

/// The timers of the estimate (design §16.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateTimers {
    /// `link_est_life`: how long an estimate, and the rate the peer last
    /// stated, stand without a newer one.
    pub life: Duration,
    /// `probe_retry`: the least wait between two LinkProbes to one peer,
    /// at first; it doubles after each probe up to `probe_retry_max`, and
    /// returns to this once an estimate has stood `probe_retry_max`.
    pub probe_retry: Duration,
    pub probe_retry_max: Duration,
}

/// What the node knows of one peer link's rate. Times are the node
/// clock's milliseconds. Kept in the peer's row of the store (§18.1).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PeerRate {
    /// The estimate (kbit/s), when it was last set or confirmed, and when
    /// it was first set after there was none.
    pub est: Option<f64>,
    pub est_at: u64,
    pub est_since: u64,
    /// A value from a session with one sample, held for the next
    /// session's value (§14.6), and that session's id (`None` once loaded
    /// from the store: then any session is the next one).
    pub held: Option<f64>,
    pub held_session: Option<u64>,
    /// The rate the peer last stated in its Hello, with when.
    pub stated: Option<u64>,
    pub stated_at: u64,
    /// The path floor: the minimum RTT of the latest settled session
    /// (µs), and that session's id while it lives.
    pub floor_us: Option<u64>,
    pub floor_session: Option<u64>,
    /// The host this node last reached the peer at by its own dial.
    pub last_host: Option<String>,
    /// When the last probe went, and the wait after it (0: none yet, or
    /// back to the start).
    pub last_probe: Option<u64>,
    pub probe_wait_ms: u64,
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

impl PeerRate {
    /// The estimate, if it has not gone stale by age.
    pub fn current(&self, now: u64, t: &RateTimers) -> Option<f64> {
        self.est
            .filter(|_| now.saturating_sub(self.est_at) < ms(t.life))
    }

    /// The rate the dial rules use (§14.6): the lower of the estimate and
    /// the rate the peer stated, within [`MIN_R`] and [`FAST`]. With no
    /// current estimate there is none, whatever the peer stated.
    pub fn r(&self, now: u64, t: &RateTimers) -> Option<f64> {
        let own = self.current(now, t)?;
        let stated = self
            .stated
            .filter(|_| now.saturating_sub(self.stated_at) < ms(t.life))
            .map(|s| s as f64);
        let r = stated.map_or(own, |s| own.min(s));
        Some(r.clamp(MIN_R, FAST))
    }

    /// The rate this node states in its Hello to the peer: its own
    /// estimate, whole kbit/s, at least 1.
    pub fn to_state(&self, now: u64, t: &RateTimers) -> Option<u64> {
        self.current(now, t).map(|e| (e.round() as u64).max(1))
    }

    fn set(&mut self, v: f64, now: u64, t: &RateTimers) {
        if self.current(now, t).is_none() {
            self.est_since = now;
        }
        self.est = Some(v);
        self.est_at = now;
        self.held = None;
        self.held_session = None;
        if now.saturating_sub(self.est_since) >= ms(t.probe_retry_max) {
            // An estimate that stood a day: probes start over at the
            // shortest wait once it is gone.
            self.probe_wait_ms = 0;
        }
    }

    /// Session `session` has given `samples` (kbit/s). Its value is their
    /// median, the lower of the middle two. A value lowers the estimate at
    /// once. To set a first estimate or raise one it must rest on two or
    /// more samples; a one-sample value is held, and the next session's
    /// value sets the estimate to the lower of the two (§14.6).
    pub fn on_samples(&mut self, session: u64, samples: &[f64], now: u64, t: &RateTimers) {
        let Some(v) = mm_net::rate::lower_median(samples) else {
            return;
        };
        let current = self.current(now, t);
        if samples.len() >= 2 || current.is_some_and(|e| v < e) {
            self.set(v, now, t);
            return;
        }
        match (self.held, self.held_session) {
            (Some(h), held_by) if held_by != Some(session) => self.set(h.min(v), now, t),
            _ => {
                self.held = Some(v);
                self.held_session = Some(session);
            }
        }
    }

    /// The peer's Hello stated `kbps` (or nothing, which clears it). Each
    /// Hello replaces what the last one stated.
    pub fn on_stated(&mut self, kbps: Option<u64>, now: u64) {
        self.stated = kbps;
        self.stated_at = now;
    }

    /// Drops the estimate, the held value and what the peer stated: the
    /// path changed.
    fn stale(&mut self) {
        self.est = None;
        self.held = None;
        self.held_session = None;
        self.stated = None;
    }

    /// A settled session `session` (Ready, and up at least two keep-alive
    /// intervals) has minimum RTT `min_rtt`. If another session set the
    /// path floor, the path changed when `min_rtt` is above twice the
    /// floor plus one full datagram's airtime at the estimate, or below
    /// half the floor: the estimate goes stale. Either way `min_rtt`
    /// becomes the floor. True if the estimate went stale.
    pub fn on_settled(
        &mut self,
        session: u64,
        min_rtt: Duration,
        now: u64,
        t: &RateTimers,
    ) -> bool {
        let rtt = u64::try_from(min_rtt.as_micros()).unwrap_or(u64::MAX);
        let mut changed = false;
        if let Some(floor) = self.floor_us
            && self.floor_session != Some(session)
        {
            let airtime = self
                .current(now, t)
                .map_or(0.0, |e| DATAGRAM_BITS / e * 1000.0);
            let upper = 2.0 * floor as f64 + airtime;
            if (rtt as f64) > upper || rtt < floor / 2 {
                changed = self.est.is_some() || self.held.is_some() || self.stated.is_some();
                self.stale();
            }
        }
        self.floor_us = Some(rtt);
        self.floor_session = Some(session);
        changed
    }

    /// A session this node dialled reached the peer at `host` (IP, or an
    /// IPv6 /64; never the port). Another host than the last one dialled
    /// means another path: the estimate goes stale. Sessions the peer
    /// dialled never count, as relays and NATs change their source. True
    /// if the estimate went stale.
    pub fn on_dialled(&mut self, host: String) -> bool {
        let changed = self.last_host.as_ref().is_some_and(|h| *h != host)
            && (self.est.is_some() || self.held.is_some() || self.stated.is_some());
        if self.last_host.as_ref().is_some_and(|h| *h != host) {
            self.stale();
        }
        self.last_host = Some(host);
        changed
    }

    /// Whether a LinkProbe may go to the peer now: there is no current
    /// estimate, and the wait since the last probe has passed.
    pub fn may_probe(&self, now: u64, t: &RateTimers) -> bool {
        self.current(now, t).is_none()
            && self
                .last_probe
                .is_none_or(|at| now.saturating_sub(at) >= self.probe_wait_ms)
    }

    /// How long until a LinkProbe may go: `None` while an estimate
    /// stands, else the time left of the probe wait (zero: now).
    pub fn probe_due(&self, now: u64, t: &RateTimers) -> Option<Duration> {
        if self.current(now, t).is_some() {
            return None;
        }
        let at = self
            .last_probe
            .map_or(0, |at| at.saturating_add(self.probe_wait_ms));
        Some(Duration::from_millis(at.saturating_sub(now)))
    }

    /// What a session's probe loop does next (§14.6), where the session
    /// has given `samples` so far. While an estimate stands it waits until
    /// the estimate would go stale by age. With none, a session with two
    /// or more samples has outlived them (they aged, or the path changed):
    /// it clears them, so its answers are timed again. Then it probes once
    /// the probe wait has passed, marking the probe sent.
    pub fn probe_step(&mut self, samples: usize, now: u64, t: &RateTimers) -> ProbeStep {
        if self.current(now, t).is_some() {
            let left = ms(t.life).saturating_sub(now.saturating_sub(self.est_at));
            return ProbeStep {
                clear: false,
                wait: Duration::from_millis(left.max(1)),
            };
        }
        let clear = samples >= 2;
        let wait = self.probe_due(now, t).unwrap_or_default();
        if wait.is_zero() {
            self.probed(now, t);
        }
        ProbeStep { clear, wait }
    }

    /// A probe went: the next waits the probe wait, which starts at
    /// `probe_retry` and doubles after each probe, up to
    /// `probe_retry_max`.
    pub fn probed(&mut self, now: u64, t: &RateTimers) {
        self.probe_wait_ms = if self.probe_wait_ms == 0 {
            ms(t.probe_retry)
        } else {
            self.probe_wait_ms
                .saturating_mul(2)
                .min(ms(t.probe_retry_max))
        };
        self.last_probe = Some(now);
    }
}

/// See [`PeerRate::probe_step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeStep {
    /// Clear the session's samples first.
    pub clear: bool,
    /// Wait this long and ask again; zero: probe now.
    pub wait: Duration,
}

/// How long a sign-in that still hears the peer counts as slow, not
/// stuck, where R is at least 32 kbit/s (§8.7 (b)): 2 × (h + W × 8 / R),
/// with `h` the handshake time expected and `w` the bytes of a whole
/// sign-in both ways. `None` below 32 kbit/s: such a sign-in is never
/// joined. `None` at [`FAST`] too: "fast" changes nothing in §8.7, and a
/// sign-in that still hears the peer is joined only where R is known to
/// be under it.
pub fn stuck_after(r_kbps: f64, h: Duration, w: u64) -> Option<Duration> {
    if !(32.0..FAST).contains(&r_kbps) {
        return None;
    }
    let air = Duration::from_secs_f64(w as f64 * 8.0 / (r_kbps * 1000.0));
    Some((h + air) * 2)
}

/// Bytes of a whole sign-in both ways, the handshake included (§8.7 (b)):
/// 6 KB in mode 1, 8 KB in mode 4. A dial does not know which mode its
/// authenticator will use, so it takes mode 4's, the longer wait.
pub const SIGN_IN_BYTES: u64 = 8_000;

#[cfg(test)]
mod tests {
    use super::*;

    const T: RateTimers = RateTimers {
        life: Duration::from_secs(7 * 24 * 3600),
        probe_retry: Duration::from_secs(600),
        probe_retry_max: Duration::from_secs(24 * 3600),
    };
    const HOUR: u64 = 3600 * 1000;

    #[test]
    fn one_sample_is_held_and_two_set_the_estimate() {
        let mut p = PeerRate::default();
        // A probe-only session: held, no estimate yet.
        p.on_samples(1, &[9.4], 0, &T);
        assert_eq!(p.r(0, &T), None);
        assert_eq!(p.held, Some(9.4));
        // Its second look at the same session's value changes nothing.
        p.on_samples(1, &[9.4], 10, &T);
        assert_eq!(p.r(10, &T), None);
        // The next session's value: the lower of the two.
        p.on_samples(2, &[11.0], 20, &T);
        assert_eq!(p.r(20, &T), Some(9.4));
        assert_eq!(p.held, None);
        // A session with two samples sets it, up or down: the median.
        p.on_samples(3, &[20.0, 30.0, 40.0], 30, &T);
        assert_eq!(p.current(30, &T), Some(30.0));
        p.on_samples(4, &[12.0, 16.0], 40, &T);
        assert_eq!(p.current(40, &T), Some(12.0));
    }

    #[test]
    fn one_sample_lowers_at_once_but_never_raises() {
        let mut p = PeerRate::default();
        p.on_samples(1, &[10.0, 10.0], 0, &T);
        p.on_samples(2, &[6.0], 1, &T);
        assert_eq!(p.current(1, &T), Some(6.0));
        p.on_samples(3, &[300.0], 2, &T);
        assert_eq!(p.current(2, &T), Some(6.0));
        assert_eq!(p.held, Some(300.0));
        // A held high value raises only with the next session's, and to
        // the lower of the two.
        p.on_samples(4, &[100.0], 3, &T);
        assert_eq!(p.current(3, &T), Some(100.0));
    }

    #[test]
    fn a_held_value_from_the_store_counts_for_any_session() {
        let mut p = PeerRate {
            held: Some(9.0),
            held_session: None,
            ..Default::default()
        };
        p.on_samples(1, &[12.0], 0, &T);
        assert_eq!(p.current(0, &T), Some(9.0));
    }

    #[test]
    fn r_is_the_lower_of_estimate_and_stated_within_bounds() {
        let mut p = PeerRate::default();
        // A stated rate alone gives no R.
        p.on_stated(Some(50), 0);
        assert_eq!(p.r(0, &T), None);
        p.on_samples(1, &[100.0, 100.0], 0, &T);
        assert_eq!(p.r(0, &T), Some(50.0));
        // A higher stated rate is ignored.
        p.on_stated(Some(900), 1);
        assert_eq!(p.r(1, &T), Some(100.0));
        // A Hello without one clears it.
        p.on_stated(None, 2);
        assert_eq!(p.r(2, &T), Some(100.0));
        p.on_stated(Some(1), 3);
        assert_eq!(p.r(3, &T), Some(MIN_R));
        p.on_stated(None, 4);
        p.on_samples(2, &[5000.0, 5000.0], 4, &T);
        assert_eq!(p.r(4, &T), Some(FAST));
        assert_eq!(p.to_state(4, &T), Some(5000));
    }

    #[test]
    fn the_estimate_and_the_stated_rate_go_stale_by_age() {
        let mut p = PeerRate::default();
        p.on_samples(1, &[9.0, 9.0], 0, &T);
        p.on_stated(Some(8), 0);
        let life = ms(T.life);
        assert_eq!(p.r(life - 1, &T), Some(8.0));
        assert_eq!(p.r(life, &T), None);
        assert_eq!(p.to_state(life, &T), None);
        // A newer estimate stands again, but the stated rate is as old.
        p.on_samples(2, &[9.0, 9.0], life, &T);
        assert_eq!(p.r(life, &T), Some(9.0));
    }

    #[test]
    fn a_settled_session_on_another_path_makes_it_stale() {
        let mut p = PeerRate::default();
        p.on_samples(1, &[9.6, 9.6], 0, &T);
        p.on_stated(Some(9), 0);
        // The first settled session sets the floor: 2 s.
        assert!(!p.on_settled(1, Duration::from_millis(2000), 0, &T));
        // The same session falling further only moves the floor.
        assert!(!p.on_settled(1, Duration::from_millis(500), 0, &T));
        assert_eq!(p.floor_us, Some(500_000));
        // A later session within twice the floor plus a datagram's
        // airtime at 9.6 kbit/s (1 s): same path.
        assert!(!p.on_settled(2, Duration::from_millis(1990), 0, &T));
        assert_eq!(p.current(0, &T), Some(9.6));
        // Above: the path changed.
        p.floor_us = Some(500_000);
        assert!(p.on_settled(3, Duration::from_millis(2010), 0, &T));
        assert_eq!(p.r(0, &T), None);
        assert_eq!(p.stated, None);
        // Below half the floor too.
        p.on_samples(4, &[9.6, 9.6], 0, &T);
        assert!(!p.on_settled(5, Duration::from_millis(1006), 0, &T));
        p.floor_us = Some(2_000_000);
        assert!(p.on_settled(6, Duration::from_millis(999), 0, &T));
        assert_eq!(p.current(0, &T), None);
    }

    #[test]
    fn only_another_dialled_host_makes_it_stale() {
        let mut p = PeerRate::default();
        assert!(!p.on_dialled("192.0.2.1".into()));
        p.on_samples(1, &[9.6, 9.6], 0, &T);
        assert!(!p.on_dialled("192.0.2.1".into()));
        assert_eq!(p.current(0, &T), Some(9.6));
        assert!(p.on_dialled("198.51.100.7".into()));
        assert_eq!(p.current(0, &T), None);
    }

    #[test]
    fn probes_back_off_to_eight_a_day_and_start_over_after_a_day() {
        let mut p = PeerRate::default();
        let mut sent = Vec::new();
        let mut now = 0;
        while now < 24 * HOUR {
            if p.may_probe(now, &T) {
                p.probed(now, &T);
                sent.push(now);
            }
            now += 60_000;
        }
        assert_eq!(sent.len(), 8, "{sent:?}");
        let last = *sent.last().unwrap();
        assert_eq!(
            p.probe_due(last + 1000, &T),
            Some(Duration::from_millis(p.probe_wait_ms - 1000))
        );
        assert_eq!(sent[1] - sent[0], 10 * 60_000);
        assert_eq!(sent[2] - sent[1], 20 * 60_000);
        // The wait never grows past a day.
        for d in 1..12 {
            p.probed(now + d * 24 * HOUR, &T);
        }
        assert_eq!(p.probe_wait_ms, 24 * HOUR);
        // No probe while an estimate stands.
        p.on_samples(1, &[9.0, 9.0], now, &T);
        assert!(!p.may_probe(now + 30 * HOUR, &T));
        assert_eq!(p.probe_due(now, &T), None);
        // One that stood a day sets the wait back to the start.
        p.on_samples(2, &[9.0, 9.0], now + 24 * HOUR, &T);
        assert_eq!(p.probe_wait_ms, 0);
        p.probed(now + 30 * 24 * HOUR, &T);
        assert_eq!(p.probe_wait_ms, 10 * 60_000);
    }

    #[test]
    fn a_session_waits_out_the_estimate_then_measures_afresh() {
        let mut p = PeerRate::default();
        // No estimate, no samples: probe now.
        let step = p.probe_step(0, 0, &T);
        assert_eq!(
            step,
            ProbeStep {
                clear: false,
                wait: Duration::ZERO
            }
        );
        assert_eq!(p.last_probe, Some(0));
        // One sample in: the probe wait first.
        let step = p.probe_step(1, 1000, &T);
        assert_eq!(
            (step.clear, step.wait),
            (false, Duration::from_millis(599_000))
        );
        // Two samples set the estimate: wait until it would go stale.
        p.on_samples(1, &[9.0, 9.0], 2000, &T);
        let step = p.probe_step(2, 2000, &T);
        assert_eq!(
            step,
            ProbeStep {
                clear: false,
                wait: T.life
            }
        );
        // Once it has, the session's old samples are cleared, and it
        // probes again.
        let later = 2000 + ms(T.life);
        let step = p.probe_step(16, later, &T);
        assert_eq!(
            step,
            ProbeStep {
                clear: true,
                wait: Duration::ZERO
            }
        );
        assert_eq!(p.last_probe, Some(later));
    }

    #[test]
    fn a_heard_sign_in_is_stuck_only_at_32_kbit_and_above() {
        let h = Duration::from_millis(3500);
        assert_eq!(stuck_after(31.9, h, SIGN_IN_BYTES), None);
        // "Fast" (512, the highest R) changes nothing (§14.6): no limit.
        assert_eq!(stuck_after(FAST, h, SIGN_IN_BYTES), None);
        assert_eq!(stuck_after(2000.0, h, SIGN_IN_BYTES), None);
        assert!(stuck_after(511.0, h, SIGN_IN_BYTES).is_some());
        // #35's flapping link: 32 KiB/s, a 3.5 s handshake: about 7.5 s.
        let b = stuck_after(262.0, h, SIGN_IN_BYTES).unwrap();
        assert!(
            b > Duration::from_millis(7400) && b < Duration::from_millis(7600),
            "{b:?}"
        );
        // Read low by pacing, 40 kbit/s: about 10 s.
        let b = stuck_after(40.0, h, SIGN_IN_BYTES).unwrap();
        assert!(
            b > Duration::from_millis(10_150) && b < Duration::from_millis(10_250),
            "{b:?}"
        );
    }
}
