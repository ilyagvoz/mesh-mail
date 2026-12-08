//! Suspension by votes (§6.8) in time in step with the votes held.
//!
//! A thief of one operator key can sign suspension votes without end, and
//! each is stored. The allied rule asks whether a key is suspended at many
//! dates (each endorsement's, each vote's), and each answer used to read
//! every vote against the key, each vote's quota read its signer's whole
//! chain, and the count of distinct voters read every earlier vote again:
//! the square of the votes, or worse, for every judgement.
//!
//! Here what does not depend on the date asked is worked out once per
//! judge:
//!
//! - [`earlier_votes`]: for each of a key's votes, how many of its earlier
//!   listed votes fall in the 30-day quota window before it, all of them
//!   in one pass, so a vote's quota is a lookup.
//! - [`VoteRun`]: the votes against one subject of one kind, taken in
//!   `hlc` order, each judged once (whether it counts), with the dates
//!   from which a quorum of distinct voters stands kept sorted, so whether
//!   the subject is suspended at a date is a binary search.
//!
//! [`super::Judge::suspended_reference`] is the reference both are held
//! to, the way they were judged before.

use std::collections::HashMap;

use crate::ids::{Kid, Oid};

/// For each of one key's votes, given as `(cseq, hlc_ms, oid, listed)`,
/// how many listed votes at a lower `cseq` have `hlc_ms + window` above
/// its own `hlc_ms` (§6.8 `suspend_quota`): whether a vote is listed is
/// the caller's (its chain verdict and how undecided votes are taken).
/// Votes at one `cseq` (a fork) do not see each other. One sort and a
/// Fenwick tree over the listed votes' dates: the key's votes times their
/// logarithm, whatever order their dates take along the chain.
pub(super) fn earlier_votes(
    mut votes: Vec<(u64, u64, Oid, bool)>,
    window: u64,
) -> HashMap<Oid, u64> {
    votes.sort_by_key(|(cseq, h, oid, _)| (*cseq, *h, *oid));
    // The listed votes' dates, sorted and unique: the tree's positions.
    let mut dates: Vec<u64> = votes.iter().filter(|v| v.3).map(|v| v.1).collect();
    dates.sort_unstable();
    dates.dedup();
    let mut tree = Fenwick::new(dates.len());
    let mut taken: u64 = 0;
    let mut out = HashMap::with_capacity(votes.len());
    let mut i = 0;
    while i < votes.len() {
        let cseq = votes[i].0;
        let mut j = i;
        while j < votes.len() && votes[j].0 == cseq {
            let h = votes[j].1;
            // Taken ones with `date + window > h` lie above the first date
            // that is not: `saturating_add` keeps that test monotone.
            let first = dates.partition_point(|d| d.saturating_add(window) <= h);
            let below = tree.prefix(first);
            out.insert(votes[j].2, taken - below);
            j += 1;
        }
        for v in &votes[i..j] {
            if v.3 {
                let at = dates.partition_point(|d| *d < v.1);
                tree.add(at);
                taken += 1;
            }
        }
        i = j;
    }
    out
}

/// Counts at positions, with prefix sums in logarithmic time.
struct Fenwick(Vec<u64>);

impl Fenwick {
    fn new(n: usize) -> Self {
        Self(vec![0; n + 1])
    }

    fn add(&mut self, at: usize) {
        let mut i = at + 1;
        while i < self.0.len() {
            self.0[i] += 1;
            i += i & i.wrapping_neg();
        }
    }

    /// The count at positions below `end`.
    fn prefix(&self, end: usize) -> u64 {
        let mut i = end;
        let mut sum = 0;
        while i > 0 {
            sum += self.0[i];
            i -= i & i.wrapping_neg();
        }
        sum
    }
}

/// The votes against one subject of one kind, for one way of taking
/// undecided votes, judged in `hlc` order as far as asked (§6.8).
///
/// A vote counts or not whatever date the suspension is asked at: only
/// which votes are taken depends on it, those dated before the question's
/// `before`. Whether a vote counts asks whether its signer was suspended
/// when it voted, by votes strictly earlier than it, so the run is judged
/// in `hlc` order and only as far as a question needs: a question that
/// judging a vote leads back to this run asks about earlier dates only,
/// and the run answers it from what it has judged already.
///
/// The original rule: the subject is suspended at `at` by the counting
/// votes dated before `before` when, sorted by `(hlc, signer)`, some vote
/// `i` with `hlc_i ≤ at < hlc_i + period` has, among the votes up to it
/// dated within `period` before it, `quorum` distinct signers. Those
/// votes form a window that only moves on, so each vote's count of
/// distinct signers is kept as the run grows, and the dates at which it
/// reaches the quorum are kept in order. The best such date for a question
/// is the latest at or below `at` and below `before`, as its period ends
/// last: one binary search.
pub(super) struct VoteRun<V> {
    /// Every vote against the subject of the kind that may count whatever
    /// its signer: in time, not lifted, not by the subject's own operator.
    /// Sorted by `(hlc_ms, signer)`.
    votes: Vec<(u64, Kid, V)>,
    /// How many of `votes` are judged.
    judged: usize,
    /// The counting votes judged, in order.
    counting: Vec<(u64, Kid)>,
    /// The first of `counting` still within `period` before the last.
    left: usize,
    /// How many votes in that window each signer has.
    in_window: HashMap<Kid, usize>,
    /// The `hlc_ms` of each counting vote at which the window holds
    /// `quorum` distinct signers, in order (repeats kept once).
    quorate: Vec<u64>,
    quorum: u64,
    period: u64,
}

impl<V: Copy> VoteRun<V> {
    /// A run of `votes`, each `(hlc_ms, signer, vote)`, in any order.
    pub(super) fn new(mut votes: Vec<(u64, Kid, V)>, quorum: u64, period: u64) -> Self {
        // Which of two votes with one date and signer comes first changes
        // nothing.
        votes.sort_by_key(|(h, k, _)| (*h, *k));
        Self {
            votes,
            judged: 0,
            counting: Vec::new(),
            left: 0,
            in_window: HashMap::new(),
            quorate: Vec::new(),
            quorum,
            period,
        }
    }

    /// The next vote to judge, if it is dated before `before`.
    pub(super) fn next_before(&self, before: u64) -> Option<(usize, V)> {
        self.votes
            .get(self.judged)
            .filter(|(h, _, _)| *h < before)
            .map(|(_, _, s)| (self.judged, *s))
    }

    /// Records whether vote `at` (as [`Self::next_before`] gave it) counts.
    pub(super) fn judge(&mut self, at: usize, counts: bool) {
        assert_eq!(at, self.judged, "a suspension vote judged out of order");
        self.judged += 1;
        if !counts {
            return;
        }
        let (h, k, _) = self.votes[at];
        self.counting.push((h, k));
        *self.in_window.entry(k).or_default() += 1;
        // The window of the votes up to this one dated within `period`
        // before it; the test only fails for more as `h` grows.
        while self.left < self.counting.len() {
            let (vh, vk) = self.counting[self.left];
            if vh.saturating_add(self.period) > h {
                break;
            }
            if let Some(c) = self.in_window.get_mut(&vk) {
                *c -= 1;
                if *c == 0 {
                    self.in_window.remove(&vk);
                }
            }
            self.left += 1;
        }
        if self.in_window.len() as u64 >= self.quorum && self.quorate.last() != Some(&h) {
            self.quorate.push(h);
        }
    }

    /// Whether the subject is suspended at `at` by the counting votes dated
    /// before `before`. Every vote dated before `before` must be judged
    /// ([`Self::next_before`] gives none).
    pub(super) fn suspended(&self, at: u64, before: u64) -> bool {
        debug_assert!(self.next_before(before).is_none());
        let Some(last) = before.checked_sub(1) else {
            return false;
        };
        let top = at.min(last);
        let n = self.quorate.partition_point(|h| *h <= top);
        n > 0 && at < self.quorate[n - 1].saturating_add(self.period)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`earlier_votes`] against a scan of every earlier vote, on forks,
    /// dates that fall along the chain and dates near the window's edge.
    #[test]
    fn earlier_votes_count_as_a_scan_does() {
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let mut roll = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        for round in 0..200 {
            let window = 1 + roll(40);
            let n = roll(60) as usize;
            let votes: Vec<(u64, u64, Oid, bool)> = (0..n)
                .map(|i| {
                    let mut o = [0u8; 32];
                    o[..8].copy_from_slice(&(i as u64).to_be_bytes());
                    let h = if round % 7 == 0 {
                        u64::MAX - roll(50)
                    } else {
                        roll(120)
                    };
                    (roll(30), h, Oid(o), roll(3) != 0)
                })
                .collect();
            let got = earlier_votes(votes.clone(), window);
            for (c, h, oid, _) in &votes {
                let want = votes
                    .iter()
                    .filter(|(c2, h2, _, listed)| {
                        *listed && c2 < c && h2.saturating_add(window) > *h
                    })
                    .count() as u64;
                assert_eq!(got[oid], want, "round {round}");
            }
        }
    }

    /// [`VoteRun`] against the rule as written, on small runs where every
    /// date and cut-off can be asked: votes of three signers on a few
    /// dates, ties included, some not counting, periods from 0 to past the
    /// end of time, quorums from 1 to 3, judged as far as each question
    /// needs, in shuffled order.
    #[test]
    fn a_vote_run_answers_as_the_rule_does() {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut roll = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let kid = |i: u64| Kid([i as u8; 32]);
        for round in 0..400 {
            let period = match roll(5) {
                0 => 0,
                1 => u64::MAX - roll(3),
                _ => 1 + roll(6),
            };
            let quorum = 1 + roll(3);
            let n = roll(10) as usize;
            // (hlc, signer, counts)
            let votes: Vec<(u64, Kid, bool)> = (0..n)
                .map(|_| (roll(12), kid(roll(3)), roll(4) != 0))
                .collect();
            // The rule as written, over the counting votes before `before`.
            let rule = |at: u64, before: u64| {
                let mut c: Vec<(u64, Kid)> = votes
                    .iter()
                    .filter(|v| v.2 && v.0 < before)
                    .map(|v| (v.0, v.1))
                    .collect();
                c.sort();
                c.iter().enumerate().any(|(i, (h, _))| {
                    let distinct: std::collections::BTreeSet<Kid> = c[..=i]
                        .iter()
                        .filter(|(vh, _)| vh.saturating_add(period) > *h)
                        .map(|(_, k)| *k)
                        .collect();
                    distinct.len() as u64 >= quorum && *h <= at && at < h.saturating_add(period)
                })
            };
            let mut run = VoteRun::new(
                votes
                    .iter()
                    .enumerate()
                    .map(|(i, v)| (v.0, v.1, i))
                    .collect(),
                quorum,
                period,
            );
            let mut questions: Vec<(u64, u64)> = Vec::new();
            for at in (0..16).chain([u64::MAX - 1, u64::MAX]) {
                for before in (0..16).chain([u64::MAX]) {
                    questions.push((at, before));
                }
            }
            for i in (1..questions.len()).rev() {
                questions.swap(i, roll(i as u64 + 1) as usize);
            }
            for (at, before) in questions {
                while let Some((i, v)) = run.next_before(before) {
                    run.judge(i, votes[v].2);
                }
                assert_eq!(
                    run.suspended(at, before),
                    rule(at, before),
                    "round {round}: at {at}, before {before}, period {period}, quorum {quorum}, {votes:?}"
                );
            }
        }
    }
}
