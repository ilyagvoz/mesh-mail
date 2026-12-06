//! The topology and links of design §19.3, and the outage timelines.

use std::time::Duration;

use mm_testkit::rng::Rng;
use mm_testkit::{BurstLoss, LinkProfile};

/// The genesis nodes, each run by its own operator.
pub const GENESIS: [&str; 3] = ["N1", "N2", "N3"];
/// The node that joins later.
pub const JOINER: &str = "N4";
/// The LAN segment shared by N2, N4 and the rogues.
pub const LAN: &str = "lan1";
/// Operators: one per genesis node, and a fourth for N4.
pub const OPERATORS: [&str; 4] = ["op1", "op2", "op3", "op4"];

/// A user: name, home node, devices. User A1 has two devices to cover
/// per-device receipts (19.3 runs that as an extra run; here it is folded
/// into the main one).
pub const USERS: [(&str, &str, &[&str]); 6] = [
    ("a1", "N1", &["A1", "A1b"]),
    ("a2", "N1", &["A2"]),
    ("b1", "N2", &["B1"]),
    ("b2", "N2", &["B2"]),
    ("c1", "N3", &["C1"]),
    ("c2", "N3", &["C2"]),
];
/// The user on the joiner.
pub const JOINER_USER: (&str, &str, &[&str]) = ("d1", "N4", &["D1"]);

/// P1: 9.6 kbit/s, 600 ms RTT, 2% loss.
pub fn p1() -> LinkProfile {
    LinkProfile {
        latency: Duration::from_millis(300),
        bandwidth_bytes_per_sec: Some(1_200),
        loss: 0.02,
        ..LinkProfile::perfect()
    }
}

/// P2: 64 kbit/s, 1.2 s RTT, 1% loss.
pub fn p2() -> LinkProfile {
    LinkProfile {
        latency: Duration::from_millis(600),
        bandwidth_bytes_per_sec: Some(8_000),
        loss: 0.01,
        ..LinkProfile::perfect()
    }
}

/// P3: 256 kbit/s, 3 s RTT, 5% loss in bursts.
pub fn p3() -> LinkProfile {
    LinkProfile {
        latency: Duration::from_millis(1_500),
        bandwidth_bytes_per_sec: Some(32_000),
        burst_loss: Some(BurstLoss::new(0.05, 4.0)),
        ..LinkProfile::perfect()
    }
}

/// The shared LAN segment: fast and clean.
pub fn lan() -> LinkProfile {
    LinkProfile {
        latency: Duration::from_millis(1),
        ..LinkProfile::perfect()
    }
}

/// The slowest bandwidth in the run (P1), bytes per second.
pub const SLOWEST_BYTES_PER_SEC: u64 = 1_200;
/// The longest round trip in the run (P3).
pub const LONGEST_RTT: Duration = Duration::from_secs(3);

/// The inter-node links of the genesis mesh, with their profiles.
pub fn backbone() -> [(&'static str, &'static str, LinkProfile); 3] {
    [("N1", "N2", p1()), ("N2", "N3", p3()), ("N1", "N3", p2())]
}

/// A random outage timeline for one link over `window`: up 2–10 min, down
/// 1–30 min, each scaled by `scale` (real seconds per protocol second), as
/// steps for [`mm_testkit::Schedule::Script`]. It starts up, ends up, and has
/// at least one outage.
pub fn outage_script(rng: &mut Rng, window: Duration, scale: f64) -> Vec<(Duration, bool)> {
    let pick = |rng: &mut Rng, lo_min: f64, hi_min: f64| {
        let minutes = lo_min + (hi_min - lo_min) * rng.next_f64();
        Duration::from_secs_f64(minutes * 60.0 * scale)
    };
    let mut steps = Vec::new();
    let mut t = pick(rng, 2.0, 10.0);
    while t < window || steps.is_empty() {
        // Down at t; clip so the link is up again when the window ends.
        let down = pick(rng, 1.0, 30.0);
        let back = (t + down).min(window.max(t + Duration::from_millis(100)));
        steps.push((t, false));
        steps.push((back, true));
        t = back + pick(rng, 2.0, 10.0);
    }
    steps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_match_the_design() {
        // Bandwidth in bytes/s = kbit/s * 1000 / 8; RTT = 2 x latency.
        assert_eq!(p1().bandwidth_bytes_per_sec, Some(9_600 / 8));
        assert_eq!(p2().bandwidth_bytes_per_sec, Some(64_000 / 8));
        assert_eq!(p3().bandwidth_bytes_per_sec, Some(256_000 / 8));
        assert_eq!(p1().latency * 2, Duration::from_millis(600));
        assert_eq!(p2().latency * 2, Duration::from_millis(1_200));
        assert_eq!(p3().latency * 2, LONGEST_RTT);
        let burst = p3().burst_loss.unwrap();
        assert!((burst.average_loss() - 0.05).abs() < 1e-9);
    }

    #[test]
    fn outage_scripts_alternate_and_end_up() {
        for seed in 0..50 {
            let mut rng = Rng::new(seed);
            let window = Duration::from_secs(120);
            let s = outage_script(&mut rng, window, 1.0 / 60.0);
            assert!(s.len() >= 2 && s.len().is_multiple_of(2), "{s:?}");
            for (i, (at, up)) in s.iter().enumerate() {
                assert_eq!(*up, i % 2 == 1);
                if i > 0 {
                    assert!(*at > s[i - 1].0, "{s:?}");
                }
            }
            let (end, up) = *s.last().unwrap();
            assert!(up && end <= window.max(Duration::from_secs(1)), "{s:?}");
            // Outages at 1/60 scale: up 2–10 s and down at most 30 s.
            assert!(s[0].0 >= Duration::from_secs(2) && s[0].0 <= Duration::from_secs(10));
            for pair in s.chunks(2) {
                assert!(pair[1].0 - pair[0].0 <= Duration::from_secs(30));
            }
        }
    }
}
