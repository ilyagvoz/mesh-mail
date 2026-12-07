//! Timing a peer's answers to estimate the rate its link carries (design
//! §14.6, row 44).
//!
//! The estimate is measured at the receiver, from bytes the peer sent and
//! the path delivered: the peer decides when they leave, but cannot make
//! them arrive faster than the path carries them. QUIC's sender-side
//! figures (window over RTT, BBR's pacing rate) are computed from the
//! peer's acknowledgements and are not used.
//!
//! quinn gives no arrival time per datagram, only running counts of the
//! datagrams and bytes a connection received. So a flight is timed by
//! *looks*: each time the answer's stream wakes the reader, and on a short
//! tick between, the counts are read with the time. [`judge`] then decides
//! from the looks whether the flight gives a sample.

use std::time::Duration;

/// The rate that means "fast" (kbit/s): an estimate this high changes
/// nothing in the dial rules (§8.7).
pub const FAST_KBPS: f64 = 512.0;

/// Below this minimum RTT, three datagrams of a flight seen at one look
/// say "fast" (§14.6). With a longer round trip they give no sample.
pub const FAST_MIN_RTT: Duration = Duration::from_millis(20);

/// The two rates of a sample must agree within this factor.
pub const AGREEMENT: f64 = 1.5;

/// A datagram of at least this many bytes counts as full-size: QUIC's
/// smallest path MTU is 1200 bytes, less a margin for the UDP payload a
/// short header leaves.
pub const FULL_DATAGRAM: u64 = 1000;

/// One look at a connection's receive counts while an answer arrives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Look {
    /// Time since the flight's timing started.
    pub at: Duration,
    /// The connection's count of datagrams received.
    pub datagrams: u64,
    /// The connection's count of UDP payload bytes received.
    pub bytes: u64,
    /// Bytes of the answer's stream read so far, in order.
    pub answer: u64,
}

/// Why a flight gave no sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Void {
    /// Two or more datagrams arrived between two looks while the flight's
    /// first three were timed: their arrival times are not known, and a
    /// burst handed on after the narrow part of the path can read 50
    /// times too fast.
    Bunched,
    /// A look saw more answer bytes than datagram bytes: a gap was filled
    /// by a resend.
    Gap,
    /// A full-size datagram that carried no answer bytes arrived among the
    /// three: another stream's data, or the answer out of order.
    Interleaved,
    /// One of the first two datagrams was not full-size, or the third
    /// shorter than half that.
    Small,
    /// The answer ended before it spanned three datagrams.
    Short,
    /// The two rates disagreed by more than [`AGREEMENT`].
    Disagree,
}

/// What a flight gave.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Flight {
    /// Not decided yet: the flight's first three datagrams have not all
    /// arrived.
    Pending,
    /// A rate in kbit/s.
    Sample(f64),
    /// Three datagrams at one look on a path with a minimum RTT under
    /// [`FAST_MIN_RTT`]: [`FAST_KBPS`].
    Fast,
    /// No sample.
    Void(Void),
}

impl Flight {
    /// The rate this flight gives, if any.
    pub fn kbps(self) -> Option<f64> {
        match self {
            Self::Sample(k) => Some(k),
            Self::Fast => Some(FAST_KBPS),
            _ => None,
        }
    }
}

/// Judges a flight from its looks, oldest first. The first look must be
/// taken before any of the answer arrived (when the request is sent).
/// `ended`: the answer's stream has ended. `min_rtt`: the session's
/// minimum RTT. `mtu`: the path's current MTU.
///
/// Design §14.6: t0 is the look at which the datagram carrying the
/// answer's first byte arrived, t1 and t2 those of the next two carrying
/// its bytes. Each must be a look where the datagram count rose by
/// exactly one, so the bytes that look added are that datagram's own: b1
/// and b2 for the datagrams at t1 and t2. The rates b1/(t1 − t0) and
/// b2/(t2 − t1) must agree within 1.5, and the sample is
/// (b1 + b2) × 8 / (t2 − t0).
///
/// Only the answer's own datagrams count. The connection's receive counts
/// also count datagrams that carry none of it (a keep-alive, an ACK), and
/// any datagram with the connection's ID, from any address, before it is
/// decrypted: so junk from a third party that saw the ID would count too.
/// Counting the bytes between the marks would let that junk raise a
/// sample. A datagram of no answer bytes so adds nothing; a full-size one
/// voids the flight ([`Void::Interleaved`]).
pub fn judge(looks: &[Look], ended: bool, min_rtt: Duration, mtu: u16) -> Flight {
    let Some(first) = looks.iter().position(|l| l.answer > 0) else {
        return if ended {
            Flight::Void(Void::Short)
        } else {
            Flight::Pending
        };
    };
    if first == 0 {
        // No look before the answer: its first datagram's arrival is not
        // bounded from below.
        return Flight::Void(Void::Bunched);
    }
    // Each mark: the look, and the bytes of the one datagram it saw.
    let mut marks: Vec<(Look, u64)> = Vec::with_capacity(3);
    for w in looks[first - 1..].windows(2) {
        let (p, l) = (w[0], w[1]);
        let dd = l.datagrams.saturating_sub(p.datagrams);
        let db = l.bytes.saturating_sub(p.bytes);
        let ds = l.answer.saturating_sub(p.answer);
        if ds > 0 && dd == 0 {
            // Bytes of a datagram already counted, read late: no arrival.
            continue;
        }
        if ds == 0 {
            if !marks.is_empty() && db >= FULL_DATAGRAM {
                return Flight::Void(Void::Interleaved);
            }
            continue;
        }
        if dd >= 2 {
            let three = dd >= 3 && ds > 2 * u64::from(mtu);
            return if marks.is_empty() && three && min_rtt < FAST_MIN_RTT {
                Flight::Fast
            } else {
                Flight::Void(Void::Bunched)
            };
        }
        if ds > db {
            return Flight::Void(Void::Gap);
        }
        // The first two must be full-size. The third may be the answer's
        // tail: a probe is sized by this side's path MTU, and the peer's
        // may be larger, so its last datagram can be short. Its airtime
        // is still its bytes over the rate; only a very short one is too
        // close to the jitter to time.
        let least = if marks.len() < 2 {
            FULL_DATAGRAM
        } else {
            FULL_DATAGRAM / 2
        };
        if db < least {
            return Flight::Void(Void::Small);
        }
        marks.push((l, db));
        if marks.len() == 3 {
            break;
        }
    }
    if marks.len() < 3 {
        return if ended {
            Flight::Void(Void::Short)
        } else {
            Flight::Pending
        };
    }
    let (t0, (t1, b1), (t2, b2)) = (marks[0].0.at, marks[1], marks[2]);
    let (t1, t2) = (t1.at, t2.at);
    let (dt1, dt2) = (t1.saturating_sub(t0), t2.saturating_sub(t1));
    if dt1.is_zero() || dt2.is_zero() {
        return Flight::Void(Void::Bunched);
    }
    let r1 = b1 as f64 / dt1.as_secs_f64();
    let r2 = b2 as f64 / dt2.as_secs_f64();
    if r1.max(r2) > AGREEMENT * r1.min(r2) {
        return Flight::Void(Void::Disagree);
    }
    let secs = t2.saturating_sub(t0).as_secs_f64();
    Flight::Sample((b1 + b2) as f64 * 8.0 / secs / 1000.0)
}

/// A session's value: the median of its samples, the lower of the middle
/// two when there is an even number (§14.6).
pub fn lower_median(samples: &[f64]) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    let mut s = samples.to_vec();
    s.sort_by(f64::total_cmp);
    Some(s[(s.len() - 1) / 2])
}

/// The `size` of a LinkProbe (op 15, §8.5): 3 × the path MTU − 120 bytes,
/// at most [`MAX_PROBE`], so its answer spans three full datagrams.
pub fn probe_size(mtu: u16) -> u64 {
    (3 * u64::from(mtu)).saturating_sub(120).min(MAX_PROBE)
}

/// The largest LinkProbe `size` a node answers (§8.5).
pub const MAX_PROBE: u64 = 4500;

#[cfg(test)]
mod tests {
    use super::*;

    const RTT: Duration = Duration::from_millis(2000);

    /// Looks for a flight of `n` datagrams of `size` bytes, each carrying
    /// `size - 40` answer bytes, arriving `gap` apart after `start`, one
    /// look per arrival and a baseline look first.
    fn flight(n: usize, size: u64, start: Duration, gap: Duration) -> Vec<Look> {
        let mut looks = vec![Look {
            at: Duration::ZERO,
            datagrams: 10,
            bytes: 5000,
            answer: 0,
        }];
        for i in 0..n as u64 {
            looks.push(Look {
                at: start + gap * i as u32,
                datagrams: 11 + i,
                bytes: 5000 + size * (i + 1),
                answer: (size - 40) * (i + 1),
            });
        }
        looks
    }

    fn kbps(f: Flight) -> f64 {
        match f {
            Flight::Sample(k) => k,
            other => panic!("no sample: {other:?}"),
        }
    }

    #[test]
    fn three_paced_datagrams_give_the_link_rate() {
        // 1200 bytes a second is 9.6 kbit/s.
        let looks = flight(3, 1200, ms(2500), ms(1000));
        let k = kbps(judge(&looks, false, RTT, 1200));
        assert!((k - 9.6).abs() < 0.01, "{k}");
        // Two datagrams are not enough, until the answer ends.
        assert_eq!(judge(&looks[..3], false, RTT, 1200), Flight::Pending);
        assert_eq!(
            judge(&looks[..3], true, RTT, 1200),
            Flight::Void(Void::Short)
        );
    }

    #[test]
    fn a_bunch_at_one_look_gives_no_sample() {
        // A stall in this node: the second and third datagrams seen at one
        // look. Read as two looks it would be far too fast.
        let mut looks = flight(3, 1200, ms(2500), ms(1000));
        looks.remove(2);
        looks[2].at = ms(2510);
        assert_eq!(judge(&looks, false, RTT, 1200), Flight::Void(Void::Bunched));
        // The whole flight at one look, on a long path: no sample either.
        let mut whole = flight(3, 1200, ms(2500), ms(1));
        whole.drain(1..3);
        assert_eq!(judge(&whole, false, RTT, 1200), Flight::Void(Void::Bunched));
        // Only a short path makes that "fast".
        assert_eq!(judge(&whole, false, ms(5), 1200), Flight::Fast);
        assert_eq!(
            judge(&whole, false, ms(20), 1200),
            Flight::Void(Void::Bunched)
        );
    }

    #[test]
    fn the_first_datagram_needs_a_look_of_its_own() {
        // An acknowledgement arrived with the first answer datagram,
        // unseen between: two datagrams at t0.
        let mut looks = flight(3, 1200, ms(2500), ms(1000));
        for l in &mut looks[1..] {
            l.datagrams += 1;
            l.bytes += 50;
        }
        assert_eq!(judge(&looks, false, RTT, 1200), Flight::Void(Void::Bunched));
        // With no look before the answer's first datagram, its arrival is
        // not bounded from below.
        let late = flight(3, 1200, ms(2500), ms(1000))[1..].to_vec();
        assert!(late[0].answer > 0);
        assert_eq!(judge(&late, false, RTT, 1200), Flight::Void(Void::Bunched));
        // Seen at a tick of its own, it is no harm.
        let mut ticked = flight(3, 1200, ms(2500), ms(1000));
        for l in &mut ticked[1..] {
            l.datagrams += 1;
            l.bytes += 50;
        }
        ticked.insert(
            1,
            Look {
                at: ms(2000),
                datagrams: 11,
                bytes: 5050,
                answer: 0,
            },
        );
        let k = kbps(judge(&ticked, false, RTT, 1200));
        assert!((k - 9.6).abs() < 0.01, "{k}");
    }

    #[test]
    fn a_gap_filled_by_a_resend_gives_no_sample() {
        // The second datagram is lost; the third arrives (no answer bytes
        // can be read past the gap), then the resend fills the gap, and
        // the reader gets both datagrams' bytes at once.
        let looks = vec![
            Look {
                at: ms(0),
                datagrams: 10,
                bytes: 5000,
                answer: 0,
            },
            Look {
                at: ms(2500),
                datagrams: 11,
                bytes: 6200,
                answer: 1160,
            },
            Look {
                at: ms(3500),
                datagrams: 12,
                bytes: 7400,
                answer: 1160,
            },
            Look {
                at: ms(9000),
                datagrams: 13,
                bytes: 8600,
                answer: 3480,
            },
        ];
        // The out-of-order datagram is caught first.
        assert_eq!(
            judge(&looks, false, RTT, 1200),
            Flight::Void(Void::Interleaved)
        );
        // Had it come at the same look as the resend, the byte counts
        // catch the gap.
        let mut merged = looks.clone();
        merged.remove(2);
        merged[2].datagrams = 13;
        assert_eq!(
            judge(&merged, false, RTT, 1200),
            Flight::Void(Void::Bunched)
        );
        let gap = vec![
            looks[0],
            looks[1],
            Look {
                at: ms(9000),
                datagrams: 12,
                bytes: 7400,
                answer: 3480,
            },
        ];
        assert_eq!(judge(&gap, false, RTT, 1200), Flight::Void(Void::Gap));
    }

    #[test]
    fn small_datagrams_between_are_not_counted() {
        // A keep-alive between t0 and t1: the flight still gives a sample,
        // and its bytes do not count toward the rate.
        let mut looks = flight(3, 1200, ms(2500), ms(1000));
        looks.insert(
            2,
            Look {
                at: ms(3000),
                datagrams: 12,
                bytes: 6250,
                answer: 1160,
            },
        );
        for l in &mut looks[3..] {
            l.datagrams += 1;
            l.bytes += 50;
        }
        let k = kbps(judge(&looks, false, RTT, 1200));
        assert!((k - 9.6).abs() < 1e-9, "{k}");
    }

    /// Junk sent with the connection's ID from a third address counts in
    /// the connection's receive counts before it is decrypted (quinn
    /// 0.11). Between the datagrams of a 9.6 kbit/s answer, 300 datagrams
    /// of 999 bytes each, 3 ms apart and each at a look of its own, read
    /// 2407 kbit/s when the bytes between the marks counted. Only the
    /// answer's own datagrams count: the sample stays 9.6.
    #[test]
    fn junk_between_the_answers_datagrams_cannot_raise_a_sample() {
        let base = flight(3, 1200, ms(2500), ms(1000));
        let mut looks = vec![base[0], base[1]];
        let (mut d, mut b) = (base[1].datagrams, base[1].bytes);
        for k in 0..2u64 {
            for j in 1..=300u64 {
                d += 1;
                b += 999;
                looks.push(Look {
                    at: ms(2500 + 1000 * k + 3 * j),
                    datagrams: d,
                    bytes: b,
                    answer: base[1 + k as usize].answer,
                });
            }
            d += 1;
            b += 1200;
            looks.push(Look {
                at: ms(2500 + 1000 * (k + 1)),
                datagrams: d,
                bytes: b,
                answer: base[2 + k as usize].answer,
            });
        }
        let k = kbps(judge(&looks, false, RTT, 1200));
        assert!((k - 9.6).abs() < 1e-9, "{k}");
        // Junk of full size between them voids the flight.
        for l in &mut looks[2..] {
            l.bytes += 1;
        }
        assert_eq!(
            judge(&looks, false, RTT, 1200),
            Flight::Void(Void::Interleaved)
        );
    }

    #[test]
    fn rates_that_disagree_give_no_sample() {
        let mut looks = flight(3, 1200, ms(2500), ms(1000));
        // The third datagram took 1.6 times as long: a pause.
        looks[3].at = ms(2500 + 1000 + 1600);
        assert_eq!(
            judge(&looks, false, RTT, 1200),
            Flight::Void(Void::Disagree)
        );
        looks[3].at = ms(2500 + 1000 + 1400);
        assert!(judge(&looks, false, RTT, 1200).kbps().is_some());
    }

    #[test]
    fn a_short_datagram_is_no_part_of_a_sample() {
        let looks = flight(3, 600, ms(2500), ms(500));
        assert_eq!(judge(&looks, false, RTT, 1200), Flight::Void(Void::Small));
        // A short tail as the third is timed: 1326 + 1326 + 929 bytes, a
        // probe sized for a 1200-byte MTU on a path whose peer sends 1326.
        let looks = vec![
            Look {
                at: ms(0),
                datagrams: 24,
                bytes: 4832,
                answer: 0,
            },
            Look {
                at: ms(1085),
                datagrams: 25,
                bytes: 6158,
                answer: 1298,
            },
            Look {
                at: ms(2187),
                datagrams: 26,
                bytes: 7484,
                answer: 2594,
            },
            Look {
                at: ms(2974),
                datagrams: 27,
                bytes: 8413,
                answer: 3491,
            },
        ];
        let k = kbps(judge(&looks, true, RTT, 1200));
        assert!((9.0..10.0).contains(&k), "{k}");
        // But not a scrap.
        let mut scrap = looks.clone();
        scrap[3].bytes = scrap[2].bytes + 400;
        scrap[3].answer = scrap[2].answer + 380;
        assert_eq!(judge(&scrap, true, RTT, 1200), Flight::Void(Void::Small));
    }

    #[test]
    fn lower_median_and_probe_size() {
        assert_eq!(lower_median(&[]), None);
        assert_eq!(lower_median(&[7.0]), Some(7.0));
        assert_eq!(lower_median(&[9.0, 3.0]), Some(3.0));
        assert_eq!(lower_median(&[9.0, 3.0, 5.0]), Some(5.0));
        assert_eq!(lower_median(&[9.0, 3.0, 5.0, 8.0]), Some(5.0));
        assert_eq!(probe_size(1200), 3480);
        assert_eq!(probe_size(1500), 4380);
        assert_eq!(probe_size(9000), MAX_PROBE);
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }
}
