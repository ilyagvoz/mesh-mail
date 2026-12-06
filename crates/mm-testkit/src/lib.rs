//! Test harness for running several nodes and clients in one process, with a
//! relay that injects network faults between them. Placeholder skeleton.

use std::time::Duration;

/// The conditions a simulated link imposes on traffic crossing it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkProfile {
    /// One-way delay added to every packet.
    pub latency: Duration,
    /// Throughput cap in bytes per second; `None` means unlimited.
    pub bandwidth_bytes_per_sec: Option<u64>,
    /// Share of packets dropped, in whole percent (0..=100).
    pub loss_percent: u8,
    /// Whether the link is up at all.
    pub up: bool,
}

impl LinkProfile {
    /// No delay, no loss, no cap.
    pub const fn perfect() -> Self {
        Self {
            latency: Duration::ZERO,
            bandwidth_bytes_per_sec: None,
            loss_percent: 0,
            up: true,
        }
    }

    /// A slow, lossy, high-latency link, like a poor satellite or mesh radio hop.
    pub const fn degraded() -> Self {
        Self {
            latency: Duration::from_millis(800),
            bandwidth_bytes_per_sec: Some(4 * 1024),
            loss_percent: 5,
            up: true,
        }
    }

    /// The same link, cut.
    pub const fn down(self) -> Self {
        Self { up: false, ..self }
    }

    /// How long `bytes` take to arrive over this link, ignoring loss.
    /// `None` when the link is down.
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
}
