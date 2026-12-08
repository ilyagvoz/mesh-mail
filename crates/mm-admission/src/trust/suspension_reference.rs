//! Suspension by votes judged once per judge ([`suspension::VoteRun`],
//! [`suspension::earlier_votes`]) against the reference: every vote read
//! afresh for each date asked, as before ([`Judge::suspended_reference`]).
//! Both must answer every question alike: every subject, kind, date and
//! cut-off, both ways of taking undecided votes, on the allied rule's
//! judge, its hold-back twin and judges dated for §6.8's test, on meshes
//! where operators vote against each other and against nodes, quotas and
//! quorums bite, votes are lifted, keys fork and are revoked, links are
//! missing and dates fall back along a chain.

use super::plan_reference::common::{DAY, Mesh, T0, hlc};
use super::*;
use crate::cbor::Value;
use crate::mint;
use crate::object::{Revocation, SuspensionLift, SuspensionVote};
use crate::sig::{Signer, SigningKey};

/// A small, seeded xorshift: the scenarios only need to vary.
struct Dice(u64);
impl Dice {
    fn roll(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n.max(1)
    }
}

/// What the comparisons met, for the check that the scenarios reach what
/// they are for.
#[derive(Default, Debug)]
struct Reached {
    questions: usize,
    /// Questions answered "suspended".
    suspended: usize,
    /// Of those, ones where the last quorate vote's period ends right
    /// after the date asked, or the date is the vote's own.
    at_edges: usize,
    /// Votes whose chain verdict is undecided, and excluded.
    undecided: usize,
    excluded: usize,
    /// Votes over their signer's quota.
    over_quota: usize,
    /// Votes lost because their signer was suspended when it voted.
    voter_suspended: usize,
    lifted: usize,
    lenient: usize,
    dated: usize,
}

impl std::ops::AddAssign for Reached {
    fn add_assign(&mut self, o: Self) {
        self.questions += o.questions;
        self.suspended += o.suspended;
        self.at_edges += o.at_edges;
        self.undecided += o.undecided;
        self.excluded += o.excluded;
        self.over_quota += o.over_quota;
        self.voter_suspended += o.voter_suspended;
        self.lifted += o.lifted;
        self.lenient += o.lenient;
        self.dated += o.dated;
    }
}

/// `f` on each of `items`, each on a thread of its own, in their order: so
/// a comparison over several seeds takes as long as its slowest seed, not
/// their sum, wherever cores are free.
fn side_by_side<T: Send, R: Send>(items: Vec<T>, f: impl Fn(T) -> R + Sync) -> Vec<R> {
    std::thread::scope(|s| {
        let f = &f;
        let runs: Vec<_> = items.into_iter().map(|i| s.spawn(move || f(i))).collect();
        runs.into_iter()
            .map(|r| r.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    })
}

fn vote(m: &mut Mesh, op: &str, subject: Kid, kind: u64, at: u64) -> SignedObject {
    let mesh = m.mesh;
    let o = m.ops.get_mut(op).unwrap();
    o.chain.last_hlc = 0;
    mint::suspension_vote(
        &o.key,
        &mut o.chain,
        mesh,
        SuspensionVote {
            subject,
            subject_kind: kind,
            reason: 2,
            evidence: vec![],
            note: String::new(),
        },
        at,
    )
    .unwrap()
}

/// A mesh where op1, op2, op3 and the uncertified op4 vote against each
/// other and against nodes (some with the wrong kind), under a small
/// `suspend_quota`, `suspension_period` and quorum, dated with small
/// steps and jumps past the period, and in some, op2's with steps back
/// and forks at one `cseq`;
/// the operators certify nodes (so some votes are by a node's own
/// operator), the root lifts some votes, op2 revokes itself in some and
/// the root revokes op2 in others. Some statements never arrive (missing
/// links, so undecided votes), and the rest arrive in shuffled order.
fn scenario(seed: u64) -> TrustSet {
    let mut d = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let quota = 1 + d.roll(8);
    let period = (2 + d.roll(12)) * DAY;
    let quorum = 2 + u64::from(d.roll(4) == 0);
    let mut m = Mesh::new_with(
        9_600 + seed,
        vec![
            (1, Value::Uint(quorum)),
            (4, Value::Uint(period)),
            (5, Value::Uint(quota)),
        ],
    );
    m.backdating = true;
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let mesh = m.mesh;
    let mut objs: Vec<SignedObject> = Vec::new();
    let mut nodes: Vec<Kid> = ["n1", "n2", "n3", "n4"]
        .iter()
        .map(|n| m.nodes[*n].key.kid())
        .collect();
    let mut votes: Vec<(Oid, Kid)> = Vec::new();
    let mut own: HashMap<&str, Vec<Oid>> = HashMap::new();
    let mut snapshots: HashMap<&str, Vec<mint::Chain>> = HashMap::new();
    // From when the genesis nodes' endorsements are signed (T0 − 1 day): a
    // statement dated below its key's last one is a fork.
    let mut ms = T0;
    let mut root_last = hlc(T0 - 29 * DAY) + 1;
    let mut last_at: HashMap<&str, u64> = HashMap::new();
    let steps = 60 + d.roll(100);
    for _ in 0..steps {
        let op = ["op1", "op2", "op2", "op3", "op4"][d.roll(5) as usize];
        ms = match d.roll(12) {
            0 => ms + (5 + d.roll(30)) * DAY,
            1 => ms.saturating_sub(d.roll(6) * DAY),
            2 => ms + period,
            3 => ms + period - 1,
            _ => ms + d.roll(DAY / 2),
        };
        ms = ms.clamp(T0, T0 + 200 * DAY);
        // A key's dates never fall along its chain, but for op2's in some
        // meshes: a fall forks the chain there (§3.2), and nothing of the
        // key above it counts.
        let forking = op == "op2" && seed % 4 == 3;
        let last = last_at.entry(op).or_insert(0);
        let mut at = hlc(ms) + d.roll(4);
        if !forking {
            at = at.max(*last + 1);
        }
        *last = at;
        let root_at = at.max(root_last + 1);
        if d.roll(6) == 0 {
            snapshots
                .entry(op)
                .or_default()
                .push(m.ops[op].chain.clone());
        }
        let obj = match d.roll(12) {
            0..=5 => {
                let (subject, kind) = match d.roll(8) {
                    // Mostly one of a few subjects, so that votes against
                    // one meet a quorum.
                    0..=2 => (
                        m.ops[["op1", "op3"][d.roll(2) as usize]].key.kid(),
                        revoke::OPERATOR,
                    ),
                    3 | 4 => (nodes[d.roll(2) as usize], revoke::NODE),
                    5 => {
                        let o = ["op1", "op2", "op3", "op4"][d.roll(4) as usize];
                        (m.ops[o].key.kid(), revoke::OPERATOR)
                    }
                    6 => (nodes[d.roll(nodes.len() as u64) as usize], revoke::NODE),
                    // The wrong kind for its subject.
                    _ => {
                        let o = ["op1", "op2", "op3"][d.roll(3) as usize];
                        (m.ops[o].key.kid(), revoke::NODE)
                    }
                };
                let v = vote(&mut m, op, subject, kind, at);
                votes.push((v.oid(), subject));
                v
            }
            // A node of this operator's.
            6 if op != "op4" => {
                let k = SigningKey::generate(&mut m.rng);
                nodes.push(k.kid());
                m.cert_for(&k, "x", op, (ms, ms + 300 * DAY), at)
            }
            // A fork: a vote at a `cseq` the key already used.
            7 if forking && snapshots.get(op).is_some_and(|s| !s.is_empty()) => {
                let s = snapshots.get_mut(op).unwrap();
                let mut chain = s.remove(d.roll(s.len() as u64) as usize);
                chain.last_hlc = 0;
                let o = &m.ops[op];
                let subject = nodes[d.roll(nodes.len() as u64) as usize];
                let v = mint::suspension_vote(
                    &o.key,
                    &mut chain,
                    mesh,
                    SuspensionVote {
                        subject,
                        subject_kind: revoke::NODE,
                        reason: 2,
                        evidence: vec![],
                        note: String::new(),
                    },
                    at,
                )
                .unwrap();
                votes.push((v.oid(), subject));
                v
            }
            // The root lifts some votes.
            8 if !votes.is_empty() => {
                let signer = m.root.signer(&[1, 3, 5]).unwrap();
                m.root_chain.last_hlc = 0;
                root_last = root_at;
                let (v, subject) = votes[d.roll(votes.len() as u64) as usize];
                mint::suspension_lift(
                    &signer,
                    &mut m.root_chain,
                    mesh,
                    SuspensionLift {
                        subject,
                        votes: vec![v],
                    },
                    root_at,
                )
                .unwrap()
            }
            // op2 revokes itself, at one of its statements or a made-up
            // one, in some meshes.
            9 if op == "op2" && seed % 3 == 2 && d.roll(3) == 0 => {
                let lg = match own.get(op) {
                    Some(v) if !v.is_empty() && d.roll(4) != 0 => {
                        v[d.roll(v.len() as u64) as usize]
                    }
                    _ => Oid([d.roll(255) as u8 + 1; 32]),
                };
                let kid = m.ops[op].key.kid();
                let o = m.ops.get_mut(op).unwrap();
                o.chain.last_hlc = 0;
                mint::revoke_chained(
                    &o.key,
                    &mut o.chain,
                    mesh,
                    Revocation {
                        subject: kid,
                        subject_kind: revoke::OPERATOR,
                        reason: revoke::COMPROMISE,
                        effective: ms,
                        last_good: Some(lg),
                        evidence: vec![],
                    },
                    at,
                )
                .unwrap()
            }
            _ => continue,
        };
        own.entry(op).or_default().push(obj.oid());
        objs.push(obj);
    }
    // The root revokes op2 at one of its statements, in some.
    if seed % 3 == 1
        && let Some(v) = own.get("op2").filter(|v| !v.is_empty())
    {
        let lg = v[d.roll(v.len() as u64) as usize];
        let signer = m.root.signer(&[1, 2, 3]).unwrap();
        m.root_chain.last_hlc = 0;
        objs.push(
            mint::revoke_chained(
                &signer,
                &mut m.root_chain,
                mesh,
                Revocation {
                    subject: m.ops["op2"].key.kid(),
                    subject_kind: revoke::OPERATOR,
                    reason: revoke::COMPROMISE,
                    effective: ms,
                    last_good: Some(lg),
                    evidence: vec![],
                },
                (root_last + 1).max(hlc(ms)),
            )
            .unwrap(),
        );
    }
    // Shuffled, and some never arrive.
    for i in (1..objs.len()).rev() {
        objs.swap(i, d.roll(i as u64 + 1) as usize);
    }
    for o in objs {
        if d.roll(14) != 0 {
            let _ = t.insert(o);
        }
    }
    t
}

/// Every vote held, whatever its subject.
fn all_votes<'a>(j: &Judge<'a>) -> Vec<&'a Statement> {
    let mut subjects: Vec<Kid> = j
        .view
        .layers()
        .flat_map(|l| l.votes.keys().copied())
        .collect();
    subjects.sort();
    subjects.dedup();
    subjects.iter().flat_map(|s| j.view.votes(s)).collect()
}

/// Every suspension question on `j`, in shuffled order, against the
/// reference on `r`, a judge of the same view, τ, clock state and leniency
/// that has answered nothing the bounded way: every subject voted against,
/// both kinds, both ways of taking undecided votes, at and before every
/// vote's date, the dates around it and its period's end, and τ.
fn same_suspensions(j: &Judge<'_>, r: &Judge<'_>, at: &str, d: &mut Dice, reached: &mut Reached) {
    let votes = all_votes(j);
    let period = j.params.suspension_period;
    let mut dates: Vec<u64> = vec![0, j.tau, u64::MAX];
    for v in &votes {
        let h = v.header.hlc_ms();
        for x in [
            h.saturating_sub(1),
            h,
            h + 1,
            h + period - 1,
            h + period,
            h + period + 1,
        ] {
            dates.push(x);
        }
    }
    dates.sort_unstable();
    dates.dedup();
    let mut subjects: Vec<Kid> = votes
        .iter()
        .filter_map(|v| match &v.body {
            Body::SuspensionVote(sv) => Some(sv.subject),
            _ => None,
        })
        .collect();
    subjects.sort();
    subjects.dedup();
    let mut questions: Vec<(Kid, u64, u64, u64, bool)> = Vec::new();
    for s in &subjects {
        for kind in [revoke::NODE, revoke::OPERATOR] {
            for uc in [true, false] {
                // Every date in the slow suite; in CI, some of them.
                let picks: Vec<u64> = if cfg!(feature = "slow-tests") || dates.len() <= 10 {
                    dates.clone()
                } else {
                    (0..10)
                        .map(|_| dates[d.roll(dates.len() as u64) as usize])
                        .collect()
                };
                for x in picks {
                    questions.push((*s, kind, x, x.saturating_add(1), uc));
                    questions.push((*s, kind, x, x, uc));
                    let other = dates[d.roll(dates.len() as u64) as usize];
                    questions.push((*s, kind, x, other, uc));
                }
            }
        }
    }
    for i in (1..questions.len()).rev() {
        questions.swap(i, d.roll(i as u64 + 1) as usize);
    }
    for (s, kind, x, before, uc) in questions {
        let got = j.suspended_by_votes_before(&s, kind, x, before, uc);
        let want = r.suspended_reference(&s, kind, x, before, uc);
        assert_eq!(
            got, want,
            "{at}: {s} kind {kind} at {x} before {before}, undecided counts {uc}"
        );
        reached.questions += 1;
        if want {
            reached.suspended += 1;
            // The date asked one before its period's end, or its own date.
            let edge = votes.iter().any(|v| {
                let h = v.header.hlc_ms();
                h == x || h + period - 1 == x
            });
            reached.at_edges += usize::from(edge);
        }
    }
    // Every vote's quota, both ways, and what kept it from counting.
    for v in &votes {
        let lifted = match &v.body {
            Body::SuspensionVote(sv) => j.lifted_votes(&sv.subject).contains(&v.oid()),
            _ => false,
        };
        reached.lifted += usize::from(lifted);
        match j.op_chain(v) {
            ChainVerdict::Undecided => reached.undecided += 1,
            ChainVerdict::Excluded => reached.excluded += 1,
            ChainVerdict::Counts => {}
        }
        for uc in [true, false] {
            let want =
                v.header.chain.is_some() && r.earlier_votes_scan(v, uc) < r.params.suspend_quota;
            assert_eq!(
                j.within_vote_quota(v, uc),
                want,
                "{at}: quota of {}",
                v.oid()
            );
            if !want && j.op_chain(v) == ChainVerdict::Counts {
                reached.over_quota += 1;
            }
        }
        let h = v.header.hlc_ms();
        if j.certification(&v.header.signer, h, rights::VOTE).is_some()
            && r.suspended_reference(&v.header.signer, revoke::OPERATOR, h, h, false)
        {
            reached.voter_suspended += 1;
        }
    }
}

/// `t` judged at `tau` in `clock` state: the allied rule's judge, its
/// hold-back twin, and judges dated at some votes' dates, each against a
/// twin built alike that answers by the reference.
fn compare(t: &TrustSet, tau: u64, clock: ClockState, d: &mut Dice, reached: &mut Reached) {
    let view = t.view();
    let at = format!("τ {tau}, {clock:?}");
    let j = t.judge(tau, clock);
    let r = t.judge(tau, clock);
    same_suspensions(&j, &r, &at, d, reached);
    // The judge's own questions, asked the bounded way as the allied rule
    // asks them, still agree: every node judged on both.
    let mut nodes: Vec<NodeId> = view
        .layers()
        .flat_map(|l| l.node_certs.keys().copied())
        .collect();
    nodes.sort();
    nodes.dedup();
    let fresh = t.judge(tau, clock);
    for n in &nodes {
        assert_eq!(fresh.node(n), j.node(n), "{at}: node {n}");
    }
    if let (Some(jl), Some(rl)) = (j.lenient(), r.lenient()) {
        reached.lenient += 1;
        same_suspensions(jl, rl, &format!("{at}, lenient"), d, reached);
    }
    // Judges dated at a few votes' dates, as §6.8's test dates them.
    let votes = all_votes(&j);
    for v in votes.iter().step_by(votes.len() / 2 + 1) {
        let h = v.header.hlc;
        same_suspensions(
            &j.as_of(h),
            &r.as_of(h),
            &format!("{at}, as of {h}"),
            d,
            reached,
        );
        reached.dated += 1;
    }
}

/// The bounded suspension gives what the reference gives, on seeded meshes
/// (24 in the slow suite, 4 in CI to keep its test step short: one of each
/// kind, seed 3 being one where op2's chain forks), at times from before the votes to long after, synced
/// and in a loose clock state (all three in the slow suite).
#[test]
fn bounded_suspensions_match_their_reference() {
    let slow = cfg!(feature = "slow-tests");
    let seeds: Vec<u64> = if slow {
        (0..24).collect()
    } else {
        vec![0, 1, 2, 3]
    };
    let taus = [T0 + 10 * DAY, T0 + 40 * DAY, T0 + 400 * DAY];
    // Each seed on a thread of its own.
    let runs = side_by_side(seeds, |seed| {
        let mut reached = Reached::default();
        let t = scenario(seed);
        let mut d = Dice(seed.wrapping_add(77) | 1);
        for tau in taus {
            for clock in [
                ClockState::Synced,
                ClockState::Unsynced,
                ClockState::Loose {
                    half_width_ms: 2 * DAY,
                },
            ] {
                if slow || clock != ClockState::Unsynced {
                    compare(&t, tau, clock, &mut d, &mut reached);
                }
            }
        }
        reached
    });
    let mut reached = Reached::default();
    for r in runs {
        reached += r;
    }
    eprintln!("{reached:?}");
    // The scenarios reach what they are for.
    assert!(
        reached.suspended > 0 && reached.at_edges > 0 && reached.suspended < reached.questions,
        "{reached:?}"
    );
    assert!(
        reached.undecided > 0 && reached.excluded > 0 && reached.over_quota > 0,
        "{reached:?}"
    );
    assert!(
        reached.voter_suspended > 0 && reached.lifted > 0,
        "{reached:?}"
    );
    assert!(reached.lenient > 0 && reached.dated > 0, "{reached:?}");
}

/// A thief of op2 votes again and again against node n1 and against op1,
/// which endorses NodeCerts, while op3 votes against both now and then, so
/// that the quorum is met in some periods, and op1 votes against n2 now
/// and then, losing its vote in those periods; and both ways of judging
/// agree on every question.
#[test]
fn a_thiefs_votes_are_judged_as_the_reference_does() {
    let mut m = Mesh::new_with(9_650, vec![(4, Value::Uint(3 * DAY)), (5, Value::Uint(3))]);
    m.backdating = true;
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let n1 = m.nodes["n1"].key.kid();
    let op1 = m.ops["op1"].key.kid();
    let mut objs = Vec::new();
    for i in 0..160u64 {
        let ms = T0 + i * (DAY / 4);
        let at = hlc(ms);
        objs.push(vote(&mut m, "op2", n1, revoke::NODE, at));
        objs.push(vote(&mut m, "op2", op1, revoke::OPERATOR, at + 1));
        if i % 9 == 0 {
            objs.push(vote(&mut m, "op3", n1, revoke::NODE, at + 2));
            objs.push(vote(&mut m, "op3", op1, revoke::OPERATOR, at + 3));
        }
        // op1 votes too, and loses its vote while op2 and op3 have it
        // suspended.
        if i % 7 == 0 {
            let n2 = m.nodes["n2"].key.kid();
            objs.push(vote(&mut m, "op1", n2, revoke::NODE, at + 4));
        }
        if i % 5 == 0 {
            let k = SigningKey::generate(&mut m.rng);
            let c = m.cert_for(&k, "x", "op3", (T0, T0 + 300 * DAY), at + 4);
            objs.push(m.endorse("op1", &c, at + 5));
            objs.push(m.endorse("op3", &c, at + 5));
            objs.push(c);
        }
    }
    for o in objs {
        let _ = t.insert(o);
    }
    // Each τ on a thread of its own, with dice of its own.
    let runs = side_by_side(
        vec![
            (T0 + DAY, 99u64),
            (T0 + 10 * DAY, 101),
            (T0 + 45 * DAY, 103),
        ],
        |(tau, seed)| {
            let mut reached = Reached::default();
            let mut d = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            compare(&t, tau, ClockState::Synced, &mut d, &mut reached);
            reached
        },
    );
    let mut reached = Reached::default();
    for r in runs {
        reached += r;
    }
    eprintln!("{reached:?}");
    assert!(
        reached.suspended > 0 && reached.over_quota > 0 && reached.voter_suspended > 0,
        "{reached:?}"
    );
}
