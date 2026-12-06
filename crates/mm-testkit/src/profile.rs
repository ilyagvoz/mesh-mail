//! What a link does to the traffic crossing it.

use std::time::Duration;

/// Bursty loss on the Gilbert–Elliott model: the link flips between a good
/// and a bad state, and drops packets mostly while bad. Real radio, Wi-Fi and
/// congested links lose packets in runs like this, which hurts protocols far
/// more than the same average rate spread evenly.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BurstLoss {
    /// Chance per packet of moving from good to bad.
    pub enter_bad: f64,
    /// Chance per packet of moving from bad back to good. The mean burst is
    /// `1 / exit_bad` packets long.
    pub exit_bad: f64,
    /// Chance of loss while bad.
    pub loss_in_bad: f64,
}

impl BurstLoss {
    /// Bursts averaging `mean_burst` packets, with about `average_loss` of all
    /// packets lost overall. `loss_in_bad` is 1: every packet in a burst goes.
    pub fn new(average_loss: f64, mean_burst: f64) -> Self {
        let exit_bad = (1.0 / mean_burst.max(1.0)).clamp(0.0, 1.0);
        let p = average_loss.clamp(0.0, 0.99);
        // Stationary share of time in bad = enter / (enter + exit) = p.
        let enter_bad = (p * exit_bad / (1.0 - p)).clamp(0.0, 1.0);
        Self {
            enter_bad,
            exit_bad,
            loss_in_bad: 1.0,
        }
    }

    /// The long-run share of packets this model drops.
    pub fn average_loss(&self) -> f64 {
        let total = self.enter_bad + self.exit_bad;
        if total == 0.0 {
            return 0.0;
        }
        self.enter_bad / total * self.loss_in_bad
    }
}

/// What a TCP connection through a link sees when the link goes down.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TcpOnDown {
    /// Bytes stop flowing and resume when the link comes back, like a cut
    /// cable: the endpoints notice only through their own timeouts.
    #[default]
    Stall,
    /// Every connection over the link is closed at once, like a NAT or
    /// middlebox dropping its state.
    Reset,
}

/// The conditions a simulated link imposes on traffic in one direction.
///
/// Each direction of each pair of nodes has its own profile, so asymmetric
/// links (fast down, slow up) are easy. Datagrams (UDP, so QUIC) feel every
/// fault. TCP is a reliable stream, so on TCP a lost packet shows as a
/// retransmission delay (with head-of-line blocking), and reordering and
/// duplication, which TCP hides from applications, are not applied.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LinkProfile {
    /// One-way delay added to every packet.
    pub latency: Duration,
    /// Each packet's delay varies uniformly by up to this much either side of
    /// `latency` (never below zero). On datagrams, jitter reorders packets.
    pub jitter: Duration,
    /// Throughput cap in bytes per second; `None` means unlimited.
    pub bandwidth_bytes_per_sec: Option<u64>,
    /// Bytes that may wait for the capped link before new datagrams are
    /// dropped (tail drop, as at a real bottleneck). `None` means one second
    /// of traffic at the cap, and at least 64 KiB.
    pub queue_limit_bytes: Option<u64>,
    /// Chance that a packet is lost, independently of the others (0..=1).
    pub loss: f64,
    /// Bursty loss on top of `loss`.
    pub burst_loss: Option<BurstLoss>,
    /// Chance that a datagram is held back by `reorder_delay`, so later ones
    /// overtake it.
    pub reorder: f64,
    /// Extra delay for a reordered datagram.
    pub reorder_delay: Duration,
    /// Chance that a datagram is delivered twice.
    pub duplicate: f64,
    /// What TCP connections see when the link goes down.
    pub tcp_on_down: TcpOnDown,
    /// Whether the link is up at all.
    pub up: bool,
}

impl LinkProfile {
    /// No delay, no loss, no cap.
    pub const fn perfect() -> Self {
        Self {
            latency: Duration::ZERO,
            jitter: Duration::ZERO,
            bandwidth_bytes_per_sec: None,
            queue_limit_bytes: None,
            loss: 0.0,
            burst_loss: None,
            reorder: 0.0,
            reorder_delay: Duration::ZERO,
            duplicate: 0.0,
            tcp_on_down: TcpOnDown::Stall,
            up: true,
        }
    }

    /// A slow, lossy, high-latency link, like a poor satellite or mesh radio
    /// hop: 800 ms each way with 100 ms jitter, 4 KiB/s, 5% random loss.
    pub const fn degraded() -> Self {
        Self {
            latency: Duration::from_millis(800),
            jitter: Duration::from_millis(100),
            bandwidth_bytes_per_sec: Some(4 * 1024),
            loss: 0.05,
            ..Self::perfect()
        }
    }

    /// A geostationary satellite hop: 300 ms each way, 30 ms jitter,
    /// 64 KiB/s, 1% loss in short bursts.
    pub fn satellite() -> Self {
        Self {
            latency: Duration::from_millis(300),
            jitter: Duration::from_millis(30),
            bandwidth_bytes_per_sec: Some(64 * 1024),
            burst_loss: Some(BurstLoss::new(0.01, 3.0)),
            ..Self::perfect()
        }
    }

    /// A congested mobile link: 150 ms each way, 80 ms jitter, 32 KiB/s,
    /// 3% bursty loss, some reordering and duplication.
    pub fn mobile() -> Self {
        Self {
            latency: Duration::from_millis(150),
            jitter: Duration::from_millis(80),
            bandwidth_bytes_per_sec: Some(32 * 1024),
            burst_loss: Some(BurstLoss::new(0.03, 4.0)),
            reorder: 0.02,
            reorder_delay: Duration::from_millis(50),
            duplicate: 0.01,
            ..Self::perfect()
        }
    }

    /// The same link, cut.
    pub const fn down(self) -> Self {
        Self { up: false, ..self }
    }

    pub const fn with_latency(self, latency: Duration) -> Self {
        Self { latency, ..self }
    }

    pub const fn with_jitter(self, jitter: Duration) -> Self {
        Self { jitter, ..self }
    }

    pub const fn with_bandwidth(self, bytes_per_sec: u64) -> Self {
        Self {
            bandwidth_bytes_per_sec: Some(bytes_per_sec),
            ..self
        }
    }

    pub const fn with_queue_limit(self, bytes: u64) -> Self {
        Self {
            queue_limit_bytes: Some(bytes),
            ..self
        }
    }

    pub const fn with_loss(self, loss: f64) -> Self {
        Self { loss, ..self }
    }

    pub const fn with_burst_loss(self, burst: BurstLoss) -> Self {
        Self {
            burst_loss: Some(burst),
            ..self
        }
    }

    pub const fn with_reorder(self, chance: f64, delay: Duration) -> Self {
        Self {
            reorder: chance,
            reorder_delay: delay,
            ..self
        }
    }

    pub const fn with_duplicate(self, chance: f64) -> Self {
        Self {
            duplicate: chance,
            ..self
        }
    }

    pub const fn with_tcp_on_down(self, tcp_on_down: TcpOnDown) -> Self {
        Self {
            tcp_on_down,
            ..self
        }
    }

    /// The queue limit in force: the explicit one, or one second at the cap
    /// (at least 64 KiB). `None` when the link has no cap.
    pub fn effective_queue_limit(&self) -> Option<u64> {
        let rate = self.bandwidth_bytes_per_sec?;
        Some(self.queue_limit_bytes.unwrap_or(rate.max(64 * 1024)))
    }

    /// How long `bytes` take to arrive over this link, ignoring loss and
    /// jitter. `None` when the link is down.
    pub fn delivery_time(&self, bytes: u64) -> Option<Duration> {
        if !self.up {
            return None;
        }
        let transfer = match self.bandwidth_bytes_per_sec {
            Some(rate) if rate > 0 => Duration::from_secs_f64(bytes as f64 / rate as f64),
            Some(_) => return None,
            None => Duration::ZERO,
        };
        Some(self.latency + transfer)
    }
}

impl Default for LinkProfile {
    fn default() -> Self {
        Self::perfect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_time_adds_latency_and_transfer() {
        let link = LinkProfile::degraded();
        assert_eq!(
            link.delivery_time(8 * 1024),
            Some(Duration::from_millis(800) + Duration::from_secs(2))
        );
        assert_eq!(
            LinkProfile::perfect().delivery_time(1 << 30),
            Some(Duration::ZERO)
        );
        assert_eq!(link.down().delivery_time(1), None);
    }

    #[test]
    fn burst_loss_hits_its_average() {
        let b = BurstLoss::new(0.05, 4.0);
        assert!((b.average_loss() - 0.05).abs() < 1e-9);
        assert!((b.exit_bad - 0.25).abs() < 1e-9);
    }

    #[test]
    fn queue_limit_defaults_to_a_second_at_the_cap() {
        assert_eq!(LinkProfile::perfect().effective_queue_limit(), None);
        let slow = LinkProfile::perfect().with_bandwidth(1000);
        assert_eq!(slow.effective_queue_limit(), Some(64 * 1024));
        let fast = LinkProfile::perfect().with_bandwidth(1 << 20);
        assert_eq!(fast.effective_queue_limit(), Some(1 << 20));
        assert_eq!(fast.with_queue_limit(10).effective_queue_limit(), Some(10));
    }
}
