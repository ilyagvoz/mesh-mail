//! The judge that shares what the view decides ([`Shared`]) and judges
//! rule 3 lazily ([`tally`]) against the reference: a judge built the way
//! judges were before, every twin and dated judge with caches of its own
//! and each key's endorsements judged whole ([`Judge::reference`]). Both
//! must give every node, every NodeCert, every endorsement's count, every
//! dated test of a node Revocation and every keep plan alike, on meshes
//! with renewals, quotas that bite, suspensions, forks, revoked keys,
//! missing links and a Charter that changes the quota.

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
    nodes: usize,
    allied: usize,
    revoked: usize,
    /// Endorsements that count.
    counting: usize,
    /// Endorsements that pass every check but the quota.
    over_quota: usize,
    /// Renewals in the counting part of their chain outside the quota.
    renewals_outside: usize,
    /// Dated tests of a node Revocation that found the NodeCert vouched.
    vouched: usize,
    /// Dated tests made.
    dated: usize,
    lenient: usize,
    plans: usize,
}

impl std::ops::AddAssign for Reached {
    fn add_assign(&mut self, o: Self) {
        self.nodes += o.nodes;
        self.allied += o.allied;
        self.revoked += o.revoked;
        self.counting += o.counting;
        self.over_quota += o.over_quota;
        self.renewals_outside += o.renewals_outside;
        self.vouched += o.vouched;
        self.dated += o.dated;
        self.lenient += o.lenient;
        self.plans += o.plans;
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

/// A NodeCert of `key` by `op`, renewing `renews` if given.
fn cert(
    m: &mut Mesh,
    key: &SigningKey,
    op: &str,
    validity: (u64, u64),
    renews: Option<Oid>,
    at: u64,
) -> SignedObject {
    let mesh = m.mesh;
    let o = m.ops.get_mut(op).unwrap();
    o.chain.last_hlc = 0;
    let req = mint::join_request(key, &mesh, &o.key.kid(), "x", &mut m.rng);
    mint::node_cert(
        &o.key,
        &mut o.chain,
        mesh,
        &req,
        op,
        3,
        validity,
        renews,
        at,
    )
    .unwrap()
}

fn node_revocation(m: &mut Mesh, op: &str, subject: Kid, ms: u64, at: u64) -> SignedObject {
    let mesh = m.mesh;
    let o = m.ops.get_mut(op).unwrap();
    o.chain.last_hlc = 0;
    mint::revoke_chained(
        &o.key,
        &mut o.chain,
        mesh,
        Revocation {
            subject,
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: ms,
            last_good: None,
            evidence: vec![],
        },
        at,
    )
    .unwrap()
}

/// A mesh where op1, op2 and op3 sign NodeCerts (new nodes, more of the
/// same node, and renewals along `renews`), endorsements of them (kind 1
/// and kind 2), suspension votes against nodes and operators, and node
/// Revocations, under a small `endorse_quota` and `quota_window`, dated
/// with small steps, jumps past the window and steps back (forks by
/// `hlc`), with forks at one `cseq`; the root endorses some NodeCerts,
/// lifts some votes and, in some, changes the quota with a new Charter,
/// revokes op2, or op2 revokes itself. Some statements never arrive, and
/// the rest arrive in shuffled order.
fn scenario(seed: u64) -> TrustSet {
    let mut d = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let quota = 1 + d.roll(3);
    let window = (3 + d.roll(20)) * DAY;
    let mut m = Mesh::new_with(
        9_700 + seed,
        vec![(2, Value::Uint(quota)), (3, Value::Uint(window))],
    );
    m.backdating = true;
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let mesh = m.mesh;
    let mut objs: Vec<SignedObject> = Vec::new();
    // (NodeCert, its node key's index, its operator)
    let mut certs: Vec<(SignedObject, usize, &str)> = Vec::new();
    let mut keys: Vec<SigningKey> = Vec::new();
    let mut votes: Vec<(Oid, Kid)> = Vec::new();
    // (operator, NodeCert) endorsed.
    let mut endorsed: HashSet<(&str, Oid)> = HashSet::new();
    let mut own: HashMap<&str, Vec<Oid>> = HashMap::new();
    let mut snapshots: HashMap<&str, Vec<mint::Chain>> = HashMap::new();
    // From just after the operators are certified (T0 − 29 days).
    let mut ms = T0 - 28 * DAY;
    // The root's own chain never goes back in `hlc`, so it never forks.
    let mut root_last = hlc(T0 - 29 * DAY) + 1;
    let steps = 80 + d.roll(160);
    let charter_at = seed.is_multiple_of(3).then(|| d.roll(steps));
    for i in 0..steps {
        let op = match d.roll(5) {
            0 => "op1",
            1 => "op3",
            _ => "op2",
        };
        ms = match d.roll(14) {
            0 => ms + (20 + d.roll(60)) * DAY,
            1 => ms.saturating_sub(d.roll(10) * DAY),
            2 => ms + window,
            3 => ms + window / 2,
            _ => ms + d.roll(DAY),
        };
        ms = ms.clamp(T0 - 28 * DAY, T0 + 250 * DAY);
        let at = hlc(ms) + d.roll(4);
        let root_at = at.max(root_last + 1);
        if Some(i) == charter_at {
            // The root changes the quota from here on.
            let signer = m.root.signer(&[1, 2, 3]).unwrap();
            m.root_chain.last_hlc = 0;
            let params: Vec<(u64, Value)> = {
                let mut p: BTreeMap<u64, Value> = crate::params::Params::test_charter_entries()
                    .into_iter()
                    .collect();
                p.insert(2, Value::Uint(1 + d.roll(4)));
                p.insert(3, Value::Uint((3 + d.roll(30)) * DAY));
                p.into_iter().collect()
            };
            let genesis = m.genesis.clone();
            if let Ok(c) = mint::next_charter(
                &signer,
                &mut m.root_chain,
                mesh,
                &genesis,
                None,
                Some(params),
                root_at,
            ) {
                root_last = root_at;
                objs.push(c);
            }
        }
        if d.roll(6) == 0 {
            snapshots
                .entry(op)
                .or_default()
                .push(m.ops[op].chain.clone());
        }
        let validity = |d: &mut Dice| {
            let from = ms.saturating_sub(DAY);
            (from, from + (1 + d.roll(300)) * DAY)
        };
        let obj = match d.roll(16) {
            0..=2 => {
                if keys.is_empty() || d.roll(3) != 0 {
                    keys.push(SigningKey::generate(&mut m.rng));
                }
                let k = d.roll(keys.len() as u64) as usize;
                let v = validity(&mut d);
                let c = cert(&mut m, &keys[k], op, v, None, at);
                certs.push((c.clone(), k, op));
                c
            }
            // A renewal of a held NodeCert, same key, by this operator,
            // mostly one it endorsed, and mostly endorsed by it at once.
            3 | 4 if !certs.is_empty() => {
                let mine: Vec<usize> = (0..certs.len())
                    .filter(|i| endorsed.contains(&(op, certs[*i].0.oid())))
                    .collect();
                let pick = if mine.is_empty() || d.roll(3) == 0 {
                    d.roll(certs.len() as u64) as usize
                } else {
                    mine[d.roll(mine.len() as u64) as usize]
                };
                let (prev, k, _) = certs[pick].clone();
                let v = validity(&mut d);
                let c = cert(&mut m, &keys[k], op, v, Some(prev.oid()), at);
                certs.push((c.clone(), k, op));
                if d.roll(3) != 0 {
                    objs.push(c.clone());
                    endorsed.insert((op, c.oid()));
                    m.endorse(op, &c, at + 1)
                } else {
                    c
                }
            }
            5..=8 if !certs.is_empty() => {
                // The newest more often, so renewals are endorsed.
                let n = certs.len() as u64;
                let pick = if d.roll(2) == 0 {
                    n - 1 - d.roll(n.min(3))
                } else {
                    d.roll(n)
                };
                let c = certs[pick as usize].0.clone();
                endorsed.insert((op, c.oid()));
                m.endorse(op, &c, at)
            }
            9 => {
                let o = m.ops.get_mut(op).unwrap();
                o.chain.last_hlc = 0;
                let (subject, kind) = match d.roll(4) {
                    0 => (m.nodes["n1"].key.kid(), revoke::NODE),
                    1 if !keys.is_empty() => {
                        (keys[d.roll(keys.len() as u64) as usize].kid(), revoke::NODE)
                    }
                    _ => {
                        let other = ["op1", "op2", "op3"][d.roll(3) as usize];
                        (m.ops[other].key.kid(), revoke::OPERATOR)
                    }
                };
                let o = m.ops.get_mut(op).unwrap();
                let v = mint::suspension_vote(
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
                .unwrap();
                votes.push((v.oid(), subject));
                v
            }
            // Mostly of a node this operator certified.
            10 | 11 if !keys.is_empty() => {
                let own: Vec<usize> = certs.iter().filter(|c| c.2 == op).map(|c| c.1).collect();
                let k = if own.is_empty() || d.roll(4) == 0 {
                    d.roll(keys.len() as u64) as usize
                } else {
                    own[d.roll(own.len() as u64) as usize]
                };
                let subject = keys[k].kid();
                node_revocation(&mut m, op, subject, ms, at)
            }
            // A fork: a statement at a `cseq` the key already used; op1's
            // and op3's chains only in some meshes, so that what they sign
            // still counts in the rest.
            12 if (op == "op2" || seed % 4 == 3)
                && snapshots.get(op).is_some_and(|s| !s.is_empty())
                && !certs.is_empty() =>
            {
                let s = snapshots.get_mut(op).unwrap();
                let mut chain = s.remove(d.roll(s.len() as u64) as usize);
                chain.last_hlc = 0;
                let o = &m.ops[op];
                let c = certs[d.roll(certs.len() as u64) as usize].0.clone();
                mint::endorse(&o.key, &mut chain, mesh, &c, 3, at).unwrap()
            }
            // The root endorses a NodeCert, or lifts some votes.
            13 | 15 if !certs.is_empty() => {
                let signer = m.root.signer(&[1, 3, 5]).unwrap();
                m.root_chain.last_hlc = 0;
                root_last = root_at;
                if d.roll(3) != 0 || votes.is_empty() {
                    let c = certs[d.roll(certs.len() as u64) as usize].0.clone();
                    mint::endorse(&signer, &mut m.root_chain, mesh, &c, 0, root_at).unwrap()
                } else {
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
            }
            // op2 revokes itself, at one of its statements or a made-up
            // one.
            14 if op == "op2" && d.roll(4) == 0 => {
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
    if seed % 4 == 1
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
        if d.roll(16) != 0 {
            let _ = t.insert(o);
        }
    }
    t
}

/// Every endorsement's count in each operator key's chain, on `j` and on
/// its reference `r`.
fn same_counts(j: &Judge<'_>, r: &Judge<'_>, at: &str, reached: &mut Reached) {
    let mut keys: Vec<Kid> = j
        .view
        .layers()
        .flat_map(|l| l.chains.keys().copied())
        .collect();
    keys.sort();
    keys.dedup();
    for op in keys {
        if j.whole_root().keys.contains_key(&op) {
            continue;
        }
        let tallies = r.tallies(&op);
        for s in j.view.chain(&op) {
            let Body::Endorsement(en) = &s.body else {
                continue;
            };
            let want = tallies.get(&s.oid()).is_some_and(|t| t.counts);
            assert_eq!(
                j.counts_lazily(&op, &s.oid()),
                want,
                "{at}: the count of endorsement {} differs",
                s.oid()
            );
            let Some(tally) = tallies.get(&s.oid()) else {
                continue;
            };
            if tally.counts {
                reached.counting += 1;
            } else if tally.listed && r.endorsement_ok(s, en) {
                reached.over_quota += 1;
            }
            if en.kind == endorse_kind::RENEW
                && !tally.listed
                && r.op_chain(s) == ChainVerdict::Counts
            {
                reached.renewals_outside += 1;
            }
        }
    }
}

/// `t` judged at `tau` in `clock` state by [`TrustSet::judge`] and by the
/// reference: every node, NodeCert, endorsement count, dated test of a
/// node Revocation and (synced) keep plan.
fn compare(t: &TrustSet, tau: u64, clock: ClockState, reached: &mut Reached) {
    let view = t.view();
    let at = format!("τ {tau}, {clock:?}");
    let j = t.judge(tau, clock);
    let r = Judge::reference_judge(view, t.mesh, tau, clock);
    let mut nodes: Vec<NodeId> = view
        .layers()
        .flat_map(|l| l.node_certs.keys().copied())
        .collect();
    nodes.sort();
    nodes.dedup();
    for n in &nodes {
        let status = j.node(n);
        assert_eq!(status, r.node(n), "{at}: node {n}");
        reached.nodes += 1;
        match status {
            NodeStatus::Allied(_) => reached.allied += 1,
            NodeStatus::Revoked => reached.revoked += 1,
            _ => {}
        }
        for c in view.node_certs(n) {
            assert_eq!(
                j.cert(n, &c.oid()),
                r.cert(n, &c.oid()),
                "{at}: NodeCert {}",
                c.oid()
            );
        }
    }
    same_counts(&j, &r, &at, reached);
    assert_eq!(j.lenient().is_some(), r.lenient().is_some(), "{at}");
    let pairs: Vec<(&Judge<'_>, &Judge<'_>)> = match (j.lenient(), r.lenient()) {
        (Some(jl), Some(rl)) => {
            reached.lenient += 1;
            same_counts(jl, rl, &format!("{at}, lenient"), reached);
            vec![(&j, &r), (jl, rl)]
        }
        _ => vec![(&j, &r)],
    };
    // §6.8's test of every operator's node Revocation, as of its date.
    for (j, r) in pairs {
        for rv in view.all_revocations() {
            let Body::Revocation(x) = &rv.body else {
                continue;
            };
            if x.subject_kind != revoke::NODE || rv.header.signer == x.subject {
                continue;
            }
            let dated = format!("{at}, as of {}", rv.header.hlc);
            let (ja, ra) = (j.as_of(rv.header.hlc), r.as_of(rv.header.hlc));
            for c in view.node_certs(&x.subject) {
                let v = j.vouches(&x.subject, c, rv);
                assert_eq!(v, r.vouches(&x.subject, c, rv), "{dated}: {}", c.oid());
                assert_eq!(
                    j.vouchers_for(&x.subject, c, rv),
                    r.vouchers_for(&x.subject, c, rv),
                    "{dated}: {}",
                    c.oid()
                );
                let w = ja.vouched_at(&x.subject, c, rv.header.hlc_ms());
                assert_eq!(
                    w,
                    ra.vouched_at(&x.subject, c, rv.header.hlc_ms()),
                    "{dated}: {}",
                    c.oid()
                );
                reached.dated += 1;
                reached.vouched += usize::from(w);
            }
            // Every count as of that date, for the Revocations at every
            // third `cseq`, to keep the test short.
            if rv.header.chain.is_some_and(|p| p.cseq.is_multiple_of(3)) {
                same_counts(&ja, &ra, &dated, reached);
            }
        }
    }
    if clock == ClockState::Synced {
        let plan = t.plan_with(&j, tau);
        assert!(plan == t.plan_with(&r, tau), "{at}: keep plans differ");
        assert!(
            plan == t.plan_reference(&r, tau),
            "{at}: keep plan differs from the reference plan"
        );
        reached.plans += 1;
    }
}

const TAUS: [u64; 6] = [
    T0 - 60 * DAY,
    T0,
    T0 + 60 * DAY,
    T0 + 150 * DAY,
    T0 + 400 * DAY,
    T0 + 1000 * DAY,
];

/// The sharing judge gives what the reference gives, on seeded meshes (32
/// in the slow suite, 4 in CI to keep its test step short: one of each
/// kind, seed 6 being one where a missing link hides a fall in `hlc`, so
/// that dated judges' classes are cut short), at times from before the
/// chains to years after, in every clock state (in CI, synced and loose).
#[test]
fn the_sharing_judge_matches_its_reference() {
    let slow = cfg!(feature = "slow-tests");
    let seeds: Vec<u64> = if slow {
        (0..32).collect()
    } else {
        vec![0, 1, 3, 6]
    };
    // Each seed on a thread of its own, counting its own passes.
    let runs = side_by_side(seeds, |seed| {
        let mut reached = Reached::default();
        let before = super::tally::SWEPT.get();
        let t = scenario(seed);
        for tau in TAUS {
            for clock in [
                ClockState::Synced,
                ClockState::Unsynced,
                ClockState::Loose {
                    half_width_ms: 2 * DAY,
                },
            ] {
                if slow || clock != ClockState::Unsynced {
                    compare(&t, tau, clock, &mut reached);
                }
            }
        }
        let after = super::tally::SWEPT.get();
        (reached, [after[0] - before[0], after[1] - before[1]])
    });
    let mut reached = Reached::default();
    let mut swept = [0; 2];
    for (r, s) in runs {
        reached += r;
        swept = [swept[0] + s[0], swept[1] + s[1]];
    }
    // The scenarios reach what they are for.
    eprintln!("{reached:?}, renewals swept {swept:?}");
    assert!(reached.allied > 0 && reached.revoked > 0, "{reached:?}");
    assert!(
        reached.counting > 0 && reached.over_quota > 0 && reached.renewals_outside > 0,
        "{reached:?}"
    );
    assert!(
        reached.vouched > 0 && reached.dated > reached.vouched,
        "{reached:?}"
    );
    assert!(reached.lenient > 0 && reached.plans > 0, "{reached:?}");
    // Dated judges shared passes over renewals for classes that run to
    // their end, and for classes cut short by an inverted endorsement.
    assert!(swept[0] > 0 && swept[1] > 0, "{swept:?}");
}

/// A thief of op2 signs, for each of `n` fresh keys, a NodeCert, its
/// endorsement and a Revocation of the node, all within one quota window;
/// op1 and op3 endorse every fourth NodeCert, so some Revocations have
/// rule K's power; and, if `renewals`, op2 renews one node's NodeCert
/// again and again between them, each renewal endorsed by op2 (and some by
/// op1), so that whether each renewal is outside the quota turns on the
/// date.
fn thief(seed: u64, n: u64, renewals: bool) -> TrustSet {
    let mut m = Mesh::new_with(9_800 + seed, vec![(2, Value::Uint(3))]);
    m.backdating = true;
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let rogue = Source::Peer(m.nodes["n4"].key.kid());
    let renewed = SigningKey::generate(&mut m.rng);
    let mut objs: Vec<SignedObject> = Vec::new();
    let mut prev: Option<SignedObject> = None;
    for i in 0..n {
        let at = hlc(T0) + 8 * i;
        let k = SigningKey::generate(&mut m.rng);
        let c = cert(&mut m, &k, "op2", (T0, T0 + 300 * DAY), None, at);
        objs.push(m.endorse("op2", &c, at + 1));
        if i.is_multiple_of(4) {
            objs.push(m.endorse("op1", &c, at + 1));
            objs.push(m.endorse("op3", &c, at + 2));
        }
        objs.push(c);
        objs.push(node_revocation(&mut m, "op2", k.kid(), T0, at + 3));
        if renewals {
            let r = cert(
                &mut m,
                &renewed,
                "op2",
                (T0, T0 + 300 * DAY),
                prev.as_ref().map(SignedObject::oid),
                at + 4,
            );
            objs.push(m.endorse("op2", &r, at + 5));
            if i.is_multiple_of(3) {
                objs.push(m.endorse("op1", &r, at + 5));
            }
            objs.push(r.clone());
            prev = Some(r);
        }
    }
    for o in objs {
        let _ = t.insert_from(o, rogue);
    }
    t
}

/// The thief's shapes, with and without renewals, judged both ways.
#[test]
fn a_thiefs_node_revocations_are_judged_as_the_reference_does() {
    // Each shape on a thread of its own, counting its own passes.
    let runs = side_by_side(
        vec![(0, false), (1, true), (2, true)],
        |(seed, renewals)| {
            let mut reached = Reached::default();
            let before = super::tally::SWEPT.get();
            let t = thief(seed, 48, renewals);
            for tau in [T0 - DAY, T0, T0 + 30 * DAY] {
                compare(&t, tau, ClockState::Synced, &mut reached);
            }
            let after = super::tally::SWEPT.get();
            (reached, [after[0] - before[0], after[1] - before[1]])
        },
    );
    let mut reached = Reached::default();
    let mut swept = [0; 2];
    for (r, s) in runs {
        reached += r;
        swept = [swept[0] + s[0], swept[1] + s[1]];
    }
    eprintln!("{reached:?}, renewals swept {swept:?}");
    assert!(reached.vouched > 0 && reached.revoked > 0, "{reached:?}");
    assert!(reached.over_quota > 0, "{reached:?}");
    assert!(swept[0] > 0, "{swept:?}");
}

/// Dated judges share a pass over op2's renewals only up to the date of
/// the next endorsement dated after one higher in op2's chain: a fall in
/// `hlc` that a missing link hides from the rule that `hlc` must not fall
/// along a chain. Here op2's endorsement of NodeCert P, dated ten days
/// late, sits below the endorsement of P's renewal R, and a link between
/// them never arrives. At a node Revocation's date, before P's endorsement
/// is in time, R's endorsement is listed under the quota of 2, so op2's
/// endorsement X of NodeCert Q, above both, is over it; from P's
/// endorsement's date on, R's renewal is outside the quota and X counts.
/// Were the class not cut short there, the judge would take the pass of
/// its last date (no Charter or OperatorCert after these) and count X too
/// early. A judge dated within the tolerance before P's endorsement has it
/// in time, so it is of the later class: asked first, its pass must not
/// serve the judge dated before.
#[test]
fn an_inverted_endorsement_cuts_its_judges_class_short() {
    let (m, t, x, _) = inverted_case();
    let view = t.view();
    let op2 = m.ops["op2"].key.kid();
    let j = t.judge(T0, ClockState::Synced);
    let r = Judge::reference_judge(view, t.mesh, T0, ClockState::Synced);
    let before = super::tally::SWEPT.get();
    for (at, counts) in [
        (hlc(T0 + 20 * DAY - HOUR / 2), true),
        (hlc(T0 + 12 * DAY), false),
        (hlc(T0 + 21 * DAY), true),
    ] {
        let (ja, ra) = (j.as_of(at), r.as_of(at));
        let want = ra.tallies(&op2).get(&x).is_some_and(|t| t.counts);
        assert_eq!(want, counts, "as of {at}: the reference");
        assert_eq!(ja.counts_lazily(&op2, &x), want, "as of {at}");
        same_counts(&ja, &ra, &format!("as of {at}"), &mut Reached::default());
    }
    // The first date's class runs to its end, the second's is cut short
    // by P's endorsement.
    let swept = super::tally::SWEPT.get();
    assert!(
        swept[0] > before[0] && swept[1] > before[1],
        "{before:?} {swept:?}"
    );
}

const HOUR: u64 = 3_600_000;

/// The case of [`an_inverted_endorsement_cuts_its_judges_class_short`]:
/// the mesh, the trust set, X and the `hlc` (ms) of P's late endorsement.
fn inverted_case() -> (Mesh, TrustSet, Oid, u64) {
    let mut m = Mesh::new_with(9_900, vec![(2, Value::Uint(2)), (3, Value::Uint(3 * DAY))]);
    m.backdating = true;
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let validity = (T0, T0 + 300 * DAY);
    let (y, z, q) = (
        SigningKey::generate(&mut m.rng),
        SigningKey::generate(&mut m.rng),
        SigningKey::generate(&mut m.rng),
    );
    let p = cert(&mut m, &y, "op2", validity, None, hlc(T0 + 10 * DAY));
    let late = m.endorse("op2", &p, hlc(T0 + 20 * DAY));
    // The link that never arrives, after which `hlc` falls back.
    let _missing = cert(&mut m, &z, "op2", validity, None, hlc(T0 + 20 * DAY) + 1);
    let r = cert(
        &mut m,
        &y,
        "op2",
        validity,
        Some(p.oid()),
        hlc(T0 + 11 * DAY),
    );
    let renewal = m.endorse("op2", &r, hlc(T0 + 11 * DAY) + 1);
    let qc = cert(&mut m, &q, "op2", validity, None, hlc(T0 + 11 * DAY) + 2);
    let x = m.endorse("op2", &qc, hlc(T0 + 11 * DAY) + 3);
    let rev = node_revocation(&mut m, "op2", q.kid(), T0, hlc(T0 + 12 * DAY));
    let x_oid = x.oid();
    for o in [p, late, r, renewal, qc, x, rev] {
        assert!(t.insert(o).unwrap().is_stored());
    }
    (m, t, x_oid, T0 + 20 * DAY)
}

/// Dated judges share a pass over op2's renewals only with judges that
/// have the same OperatorCerts in time, the tolerance included. Here op2
/// endorses NodeCert P, renews it as R and endorses R, then endorses
/// NodeCert X of node q, all a few hours before the OperatorCerts' date
/// (one day after genesis). A judge dated within the tolerance before that
/// date has op2 certified, so P's endorsement counts, R's renewal is
/// outside the quota of 2 and X counts; a judge dated earlier has op2
/// certified at none of these. Asked first, the earlier judge's pass must
/// not serve the later one, which would then list R's renewal under the
/// quota and put X over it.
#[test]
fn an_operator_cert_in_time_by_the_tolerance_splits_a_class() {
    let (m, t, x, h) = tolerance_case();
    let view = t.view();
    let op2 = m.ops["op2"].key.kid();
    let early = hlc(h - 3 * HOUR);
    let edge = hlc(h - HOUR / 2);
    let genesis = view.get(&t.mesh).unwrap().header.hlc;
    let dates = [
        (early, Some(false)),
        (edge, Some(true)),
        (hlc(h + HOUR), Some(true)),
        (0, None),
        (genesis - 1, None),
        (genesis, None),
        (u64::MAX, None),
    ];
    for order in [false, true] {
        let j = t.judge(T0, ClockState::Synced);
        let r = Judge::reference_judge(view, t.mesh, T0, ClockState::Synced);
        let mut dates = dates.to_vec();
        if order {
            dates.reverse();
        }
        for (at, counts) in dates {
            let (ja, ra) = (j.as_of(at), r.as_of(at));
            let want = ra.tallies(&op2).get(&x).is_some_and(|t| t.counts);
            if let Some(c) = counts {
                assert_eq!(want, c, "as of {at}: the reference");
            }
            assert_eq!(ja.counts_lazily(&op2, &x), want, "as of {at}");
            same_counts(&ja, &ra, &format!("as of {at}"), &mut Reached::default());
        }
    }
}

/// The case of [`an_operator_cert_in_time_by_the_tolerance_splits_a_class`]:
/// the mesh, the trust set, X and the OperatorCerts' `hlc` (ms).
fn tolerance_case() -> (Mesh, TrustSet, Oid, u64) {
    let mut m = Mesh::new_with(9_910, vec![(2, Value::Uint(2)), (3, Value::Uint(3 * DAY))]);
    m.backdating = true;
    let mut t = m.trust(&[]);
    let h = T0 - 29 * DAY;
    let validity = (T0 - 30 * DAY, T0 + 270 * DAY);
    let (y, q) = (
        SigningKey::generate(&mut m.rng),
        SigningKey::generate(&mut m.rng),
    );
    let base = hlc(h - 5 * HOUR);
    let p = cert(&mut m, &y, "op2", validity, None, base);
    let pe = m.endorse("op2", &p, base + 1);
    let r = cert(&mut m, &y, "op2", validity, Some(p.oid()), base + 2);
    let renewal = m.endorse("op2", &r, base + 3);
    let qc = cert(&mut m, &q, "op2", validity, None, base + 4);
    let x = m.endorse("op2", &qc, base + 5);
    let x_oid = x.oid();
    for o in [p, pe, r, renewal, qc, x] {
        assert!(t.insert(o).unwrap().is_stored());
    }
    (m, t, x_oid, h)
}

/// The class of dates of a dated judge, at the ends of the date range and
/// on each side of every edge: the genesis Charter's date, the
/// OperatorCerts' date less the tolerance, and P's late endorsement's date
/// less the tolerance ([`inverted_case`]). Each class counts the Charters
/// in force (none before genesis), the OperatorCerts in time and the
/// inverted endorsements in time; its latest date is in it, and the next
/// `hlc` is not. And at each of these dates, asked in either order, the
/// sharing judge counts as the reference does.
#[test]
fn classes_of_dates_hold_at_their_edges_and_both_ends() {
    let (m, t, _, v) = inverted_case();
    let view = t.view();
    let op2 = m.ops["op2"].key.kid();
    let genesis = view.get(&t.mesh).unwrap().header.hlc;
    let oc = view
        .op_certs(&op2)
        .first()
        .map(|s| s.header.hlc_ms())
        .unwrap();
    let j = t.judge(T0, ClockState::Synced);
    let tol = j.tol;
    let mut dates = vec![
        0,
        1,
        genesis - 1,
        genesis,
        genesis + 1,
        u64::MAX - 1,
        u64::MAX,
    ];
    for ms in [oc - tol, v - tol] {
        dates.extend([hlc(ms) - 1, hlc(ms), hlc(ms) + 1]);
    }
    for &at in &dates {
        let ja = j.as_of(at);
        let ms = (at >> 16).saturating_add(tol);
        let want = (
            usize::from(at >= genesis),
            if oc <= ms { 3 } else { 0 },
            usize::from(v <= ms),
        );
        let (class, last) = ja.date_class_of(&op2).unwrap();
        assert_eq!(class, want, "as of {at}");
        assert!(last >= at, "as of {at}: {last}");
        let top = j.as_of(last).date_class_of(&op2).unwrap();
        assert_eq!(top, (class, last), "as of {at}: its latest date {last}");
        if let Some(next) = last.checked_add(1) {
            let after = j.as_of(next).date_class_of(&op2).unwrap().0;
            assert_ne!(after, class, "as of {at}: after its latest date {last}");
        }
    }
    for order in [false, true] {
        let j = t.judge(T0, ClockState::Synced);
        let r = Judge::reference_judge(view, t.mesh, T0, ClockState::Synced);
        let mut dates = dates.clone();
        if order {
            dates.reverse();
        }
        for at in dates {
            let (ja, ra) = (j.as_of(at), r.as_of(at));
            same_counts(&ja, &ra, &format!("as of {at}"), &mut Reached::default());
        }
    }
}

/// A judge dated before the genesis Charter's date and one dated in its
/// era are of different classes: the reference judges them under the same
/// parameters, but statements dated after genesis are in time only for
/// the latter. Here op2 certifies node a, endorses it and revokes it, all
/// dated before genesis (the tolerance of two days has the OperatorCerts
/// in time then); then, after genesis, op2 renews a NodeCert of another
/// node and certifies and endorses node q, which op1 also endorses, and
/// revokes q. Judged in either order, the earlier Revocation first or
/// last, every count, dated test, node and keep plan is the reference's.
#[test]
fn a_date_before_the_genesis_charter_is_a_class_of_its_own() {
    let seeds: Vec<u64> = if cfg!(feature = "slow-tests") {
        (9_950..9_966).collect()
    } else {
        vec![9_950, 9_951]
    };
    for seed in seeds {
        for early_first in [true, false] {
            before_genesis(seed, early_first);
        }
    }
}

fn before_genesis(seed: u64, early_first: bool) {
    let mut m = Mesh::new_with(
        seed,
        vec![
            (2, Value::Uint(3)),
            (3, Value::Uint(30 * DAY)),
            (10, Value::Uint(2 * DAY)),
        ],
    );
    m.backdating = true;
    let mut t = m.trust(&[]);
    let g = T0 - 30 * DAY;
    let validity = (T0 - 31 * DAY, T0 + 269 * DAY);
    let (a, y, q) = (
        SigningKey::generate(&mut m.rng),
        SigningKey::generate(&mut m.rng),
        SigningKey::generate(&mut m.rng),
    );
    let ca = cert(&mut m, &a, "op2", validity, None, hlc(g - 3 * HOUR));
    let x1 = m.endorse("op2", &ca, hlc(g - 3 * HOUR) + 1);
    let rev1 = node_revocation(&mut m, "op2", a.kid(), g - 3 * HOUR, hlc(g - HOUR));
    let base = hlc(T0 - 27 * DAY);
    let p = cert(&mut m, &y, "op2", validity, None, base);
    let pe = m.endorse("op2", &p, base + 1);
    let r = cert(&mut m, &y, "op2", validity, Some(p.oid()), base + 2);
    let renewal = m.endorse("op2", &r, base + 3);
    let qc = cert(&mut m, &q, "op2", validity, None, base + 4);
    let x2 = m.endorse("op2", &qc, base + 5);
    let rev2 = node_revocation(&mut m, "op2", q.kid(), T0 - 27 * DAY, hlc(T0 - 26 * DAY));
    let e1 = m.endorse("op1", &qc, base + 6);
    // A second NodeCert of q, op1's, that a quorum vouched for.
    let q1 = cert(&mut m, &q, "op1", validity, None, base + 7);
    let q1a = m.endorse("op1", &q1, base + 8);
    let q1b = m.endorse("op3", &q1, base + 9);
    let (rev1_oid, rev2_oid) = (rev1.oid(), rev2.oid());
    for o in [
        e1, q1, q1a, q1b, ca, x1, rev1, p, pe, r, renewal, qc, x2, rev2,
    ] {
        assert!(t.insert(o).unwrap().is_stored());
    }
    let view = t.view();
    let at = format!("seed {seed}, earlier Revocation first: {early_first}");
    let mut dated = [
        (hlc(g - HOUR), rev1_oid, a.kid()),
        (hlc(T0 - 26 * DAY), rev2_oid, q.kid()),
    ];
    if !early_first {
        dated.reverse();
    }
    // Endorsement counts as of each Revocation's date.
    let j = t.judge(T0, ClockState::Synced);
    let rj = Judge::reference_judge(view, t.mesh, T0, ClockState::Synced);
    for (date, ..) in dated {
        let (ja, ra) = (j.as_of(date), rj.as_of(date));
        same_counts(
            &ja,
            &ra,
            &format!("{at}, as of {date}"),
            &mut Reached::default(),
        );
    }
    // The dated tests of each Revocation, on fresh judges.
    let j = t.judge(T0, ClockState::Synced);
    let rj = Judge::reference_judge(view, t.mesh, T0, ClockState::Synced);
    for (_, rev, n) in dated {
        let rv = view.get(&rev).unwrap();
        for c in view.node_certs(&n) {
            assert_eq!(j.vouches(&n, c, rv), rj.vouches(&n, c, rv), "{at}: {n}");
        }
    }
    // The nodes, on fresh judges.
    let j = t.judge(T0, ClockState::Synced);
    let rj = Judge::reference_judge(view, t.mesh, T0, ClockState::Synced);
    for (_, _, n) in dated {
        assert_eq!(j.node(&n), rj.node(&n), "{at}: node {n}");
    }
    // And the keep plan.
    let j = t.judge(T0, ClockState::Synced);
    let rj = Judge::reference_judge(view, t.mesh, T0, ClockState::Synced);
    assert_eq!(
        t.plan_with(&j, T0),
        t.plan_reference(&rj, T0),
        "{at}: keep plan"
    );
    // The case is reached: op1's NodeCert of q, vouched for by a quorum,
    // does not save q from op2's Revocation of it.
    assert_eq!(rj.node(&q.kid()), NodeStatus::Revoked, "{at}");
}
