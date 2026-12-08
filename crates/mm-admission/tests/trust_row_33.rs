//! Design v1.4 row 33 in the trust store, from the review of pull request
//! #20: (a) an undecided vote counts toward a suspension where that can
//! only remove trust; (b) §6.8's test as of a Revocation's date reads the
//! Charter, the root keys and their chains' ends from the whole held
//! Charter chain; (c) kit key 7 carries an operator key's Revocations only
//! when they decide, is grouped by subject and leaves out whole groups,
//! largest first, naming them in new key 9; (d) every undecided revoked key
//! that no fetch would settle raises an alert; (e) to (g) the keep answer;
//! (h) minting checks a statement before it takes a chain position. Also
//! the review's smaller findings, and tests for five rules of #20 that had
//! none.
//!
//! The tests named `probe_` turn round the Architect's probes of that
//! review: each showed its fault on #20's code. Those from the Architect's
//! look at pull request #25 (rule (a) one level down, the hold-back gate
//! after a root-key change, key 9 passing the maker's own hold on, and
//! minting measuring the whole object) each showed its fault on #25's
//! first head. The third-last section closes the smaller
//! findings of the Architect's second look at #25, the second-last builds
//! (e) as settled after the look at pull request #30, with that look's
//! smaller findings, and the last builds the Charter in force in chain
//! order, as settled after the look at pull request #32, with that look's
//! two untested edges, and the two gaps in the root's Charter tool that the
//! look at pull request #34 found: each of their tests fails with its rule
//! reverted.

use crate::common;

use common::*;
use mm_admission::cbor::{self, Value};
use mm_admission::ids::Kid;
use mm_admission::mint::{self, Chain};
use mm_admission::object::{
    Body, MAX_OBJECT_BYTES, PendingAdmission, Revocation, SignedObject, SuspensionLift,
    SuspensionVote, revoke, rights,
};
use mm_admission::rng::SeededRng;
use mm_admission::root::ThresholdRoot;
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{
    ClockState, HELD_BACK, KIT_REVOCATIONS_MAX_BYTES, NodeStatus, Source, TrustSet,
};
use mm_admission::{Error, Inserted, JoinKit, Oid};

fn insert(t: &mut TrustSet, o: &SignedObject) {
    let r = t.insert(o.clone());
    assert!(r.as_ref().is_ok_and(|i| i.is_stored()), "{o:?}: {r:?}");
}

fn held_back(st: &NodeStatus) -> bool {
    *st == NodeStatus::NotAllied(HELD_BACK)
}

/// A fresh operator key the root certifies at `at` with `rights`.
fn operator_with(m: &mut Mesh, label: &str, rights: u64, at: u64) -> (SigningKey, SignedObject) {
    let key = SigningKey::generate(&mut m.rng);
    let signer = m.root.signer(&[2, 3, 4]).unwrap();
    let at = at.max(m.root_chain.last_hlc);
    let cert = mint::operator_cert(
        &signer,
        &mut m.root_chain,
        m.mesh,
        &key,
        label,
        rights,
        (T0 - DAY, T0 + 700 * DAY),
        at,
    )
    .unwrap();
    (key, cert)
}

fn new_operator(m: &mut Mesh, label: &str, at: u64) -> (SigningKey, SignedObject) {
    operator_with(
        m,
        label,
        rights::ENDORSE | rights::VOTE | rights::SPONSOR,
        at,
    )
}

fn suspend(subject: Kid, kind: u64) -> SuspensionVote {
    SuspensionVote {
        subject,
        subject_kind: kind,
        reason: 2,
        evidence: vec![],
        note: String::new(),
    }
}

fn vote_as(m: &mut Mesh, op: &str, subject: Kid, kind: u64, at: u64) -> SignedObject {
    let mesh = m.mesh;
    let o = m.ops.get_mut(op).unwrap();
    mint::suspension_vote(&o.key, &mut o.chain, mesh, suspend(subject, kind), at).unwrap()
}

fn node_revocation(subject: Kid, at_ms: u64) -> Revocation {
    Revocation {
        subject,
        subject_kind: revoke::NODE,
        reason: revoke::MISBEHAVIOUR,
        effective: at_ms,
        last_good: None,
        evidence: vec![],
    }
}

fn op_revocation(subject: Kid, last_good: Oid, reason: u64, at_ms: u64) -> Revocation {
    Revocation {
        subject,
        subject_kind: revoke::OPERATOR,
        reason,
        effective: at_ms,
        last_good: Some(last_good),
        evidence: vec![],
    }
}

/// `op` retires its own key with `last_good`.
fn retire(m: &mut Mesh, op: &str, last_good: Oid, at_ms: u64) -> SignedObject {
    let mesh = m.mesh;
    let o = m.ops.get_mut(op).unwrap();
    let kid = o.key.kid();
    mint::revoke_chained(
        &o.key,
        &mut o.chain,
        mesh,
        op_revocation(kid, last_good, revoke::RETIRED, at_ms),
        hlc(at_ms),
    )
    .unwrap()
}

/// The root revokes operator key `subject` with `last_good`.
fn root_revokes(m: &mut Mesh, subject: Kid, last_good: Oid, at_ms: u64) -> SignedObject {
    let signer = m.root.signer(&[1, 3, 5]).unwrap();
    let at = hlc(at_ms).max(m.root_chain.last_hlc);
    mint::revoke_chained(
        &signer,
        &mut m.root_chain,
        m.mesh,
        op_revocation(subject, last_good, revoke::COMPROMISE, at_ms),
        at,
    )
    .unwrap()
}

/// `op` signs a NodeCert of `key`'s node.
fn cert_of(
    m: &mut Mesh,
    op: &str,
    key: &SigningKey,
    name: &str,
    validity: (u64, u64),
    renews: Option<Oid>,
    at: u64,
) -> SignedObject {
    let o = m.ops.get_mut(op).unwrap();
    let req = mint::join_request(key, &m.mesh, &o.key.kid(), name, &mut m.rng);
    mint::node_cert(
        &o.key,
        &mut o.chain,
        m.mesh,
        &req,
        op,
        3,
        validity,
        renews,
        at,
    )
    .unwrap()
}

/// What a node holds once the §9.1 pruner ran at `tau`: the genesis
/// Charter, the trust statements [`TrustSet::kept_links`] names, and every
/// NodeKeys and PeerRecord.
fn pruned(t: &TrustSet, genesis: &SignedObject, tau: u64) -> TrustSet {
    let kept = t.kept_links(tau);
    let mut p = TrustSet::new(genesis.clone()).unwrap();
    for o in t.objects() {
        if o.oid() == genesis.oid()
            || (o.object_type().is_trust_class() && kept.binary_search(&o.oid()).is_err())
        {
            continue;
        }
        let _ = p.insert(o.clone());
    }
    p
}

fn key7_bytes(set: &[SignedObject]) -> usize {
    set.iter().map(|o| cbor::encode(&o.embed()).len()).sum()
}

// ---------------------------------------------------------------------------
// (a) An undecided vote counts toward a suspension in the allied rule.
// ---------------------------------------------------------------------------

/// op1 and op3 vote to suspend n4; op3 then retires its key with
/// `last_good` = its vote.
fn suspended_n4(seed: u64) -> (Mesh, TrustSet, Kid, SignedObject) {
    let mut m = Mesh::new(seed);
    let n4 = m.nodes["n4"].key.kid();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let v1 = vote_as(&mut m, "op1", n4, revoke::NODE, hlc(T0 + DAY));
    let v3 = vote_as(&mut m, "op3", n4, revoke::NODE, hlc(T0 + DAY) + 1);
    let end = retire(&mut m, "op3", v3.oid(), T0 + 2 * DAY);
    for o in [&v1, &v3, &end] {
        insert(&mut t, o);
    }
    (m, t, n4, v3)
}

/// Probe "vote dispute": a thief of op3's retired key signs one more
/// Revocation of it with an early `last_good`. op3's vote is undecided,
/// and in the allied rule it still counts toward n4's suspension, in every
/// clock state.
#[test]
fn probe_a_thiefs_dispute_does_not_lift_a_suspension() {
    let (mut m, mut t, n4, _) = suspended_n4(33_001);
    let tau = T0 + 5 * DAY;
    assert_eq!(t.judge(tau, SYNCED).node(&n4), NodeStatus::Suspended);
    let n3_cert = m.nodes["n3"].cert.oid();
    let mesh = m.mesh;
    let o3 = m.ops.get_mut("op3").unwrap();
    let thief = mint::revoke_chained(
        &o3.key,
        &mut o3.chain,
        mesh,
        op_revocation(o3.key.kid(), n3_cert, revoke::COMPROMISE, T0),
        hlc(T0 + 3 * DAY),
    )
    .unwrap();
    insert(&mut t, &thief);
    for clock in [
        SYNCED,
        ClockState::Loose {
            half_width_ms: 3_600_000,
        },
        ClockState::Unsynced,
    ] {
        assert_eq!(
            t.judge(tau, clock).node(&n4),
            NodeStatus::Suspended,
            "{clock:?}"
        );
    }
}

/// Probe "vote gap": op3's retirement names a statement this node does not
/// hold. The vote below it is undecided until the link arrives, and the
/// suspension holds meanwhile.
#[test]
fn probe_a_missing_link_does_not_lift_a_suspension() {
    let mut m = Mesh::new(33_002);
    let n4 = m.nodes["n4"].key.kid();
    let n1_cert = m.nodes["n1"].cert.clone();
    let tau = T0 + 5 * DAY;
    let v1 = vote_as(&mut m, "op1", n4, revoke::NODE, hlc(T0 + DAY));
    let v3 = vote_as(&mut m, "op3", n4, revoke::NODE, hlc(T0 + DAY) + 1);
    let later = m.endorse("op3", &n1_cert, hlc(T0 + DAY) + 2);
    let end = retire(&mut m, "op3", later.oid(), T0 + 2 * DAY);
    let mut gap = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [&v1, &v3, &end] {
        insert(&mut gap, o);
    }
    assert_eq!(gap.missing_links(tau), vec![later.oid()]);
    assert_eq!(gap.judge(tau, SYNCED).node(&n4), NodeStatus::Suspended);
    insert(&mut gap, &later);
    assert_eq!(gap.judge(tau, SYNCED).node(&n4), NodeStatus::Suspended);
}

/// An undecided vote that alone stops an operator's node Revocation from
/// counting holds its node back. op1 and op3 suspend op2; op2 endorses X
/// (op4's NodeCert of v) while suspended, so with op1 X has no quorum and
/// op4's Revocation of v strikes X alone; v stays allied by its other
/// NodeCert. A thief's dispute leaves op3's vote undecided: in the allied
/// rule it still suspends op2, on the hold-back twin it does not, and
/// there X had its quorum, so v is held back. The root's Revocation of op3
/// settles it.
#[test]
fn an_undecided_vote_that_alone_stops_a_revocation_holds_its_node_back() {
    let mut m = Mesh::new(33_003);
    let mesh = m.mesh;
    let op2 = m.ops["op2"].key.kid();
    let vkey = SigningKey::generate(&mut m.rng);
    let v = vkey.kid();
    let y = cert_of(
        &mut m,
        "op1",
        &vkey,
        "v",
        (T0 - DAY, T0 + 300 * DAY),
        None,
        hlc(T0),
    );
    let signer = m.root.signer(&[1, 3, 5]).unwrap();
    let y_root = mint::endorse(&signer, &mut m.root_chain, mesh, &y, 0, hlc(T0) + 1).unwrap();
    let s1 = vote_as(&mut m, "op1", op2, revoke::OPERATOR, hlc(T0 + DAY));
    let s3 = vote_as(&mut m, "op3", op2, revoke::OPERATOR, hlc(T0 + DAY) + 1);
    let x = cert_of(
        &mut m,
        "op4",
        &vkey,
        "v",
        (T0 + 2 * DAY, T0 + 300 * DAY),
        None,
        hlc(T0 + 2 * DAY),
    );
    let x1 = m.endorse("op1", &x, hlc(T0 + 2 * DAY) + 1);
    let x2 = m.endorse("op2", &x, hlc(T0 + 2 * DAY) + 2);
    let o4 = m.ops.get_mut("op4").unwrap();
    let rev = mint::revoke_chained(
        &o4.key,
        &mut o4.chain,
        mesh,
        node_revocation(v, T0 + 3 * DAY),
        hlc(T0 + 3 * DAY),
    )
    .unwrap();
    // The thief signs beside the retirement, on a branch from s3: one
    // above it, on its branch, would decide nothing (row 40 (b)).
    let mut beside = m.ops["op3"].chain.clone();
    let end = retire(&mut m, "op3", s3.oid(), T0 + 4 * DAY);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [&y, &y_root, &s1, &s3, &x, &x1, &x2, &rev, &end] {
        insert(&mut t, o);
    }
    let tau = T0 + 20 * DAY;
    assert!(t.judge(tau, SYNCED).node(&v).is_allied());
    let n3_cert = m.nodes["n3"].cert.oid();
    let o3 = m.ops.get_mut("op3").unwrap();
    let thief = mint::revoke_chained(
        &o3.key,
        &mut beside,
        mesh,
        op_revocation(o3.key.kid(), n3_cert, revoke::COMPROMISE, T0),
        hlc(T0 + 5 * DAY),
    )
    .unwrap();
    insert(&mut t, &thief);
    let st = t.judge(tau, SYNCED).node(&v);
    assert!(held_back(&st), "{st:?}");
    let op3 = m.ops["op3"].key.kid();
    let root = root_revokes(&mut m, op3, s3.oid(), T0 + 6 * DAY);
    insert(&mut t, &root);
    assert!(t.judge(tau, SYNCED).node(&v).is_allied());
}

/// A vote counts toward a suspension only in the counting part of its
/// signer's chain (§6.8; #20 had no test of it): op3 retires its key with a
/// `last_good` below its vote, so the vote is excluded and n4, with op1's
/// vote alone, is not suspended.
#[test]
fn an_excluded_vote_counts_toward_no_suspension() {
    let mut m = Mesh::new(33_004);
    let n4 = m.nodes["n4"].key.kid();
    let n3_cert = m.nodes["n3"].cert.oid();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let v1 = vote_as(&mut m, "op1", n4, revoke::NODE, hlc(T0 + DAY));
    let v3 = vote_as(&mut m, "op3", n4, revoke::NODE, hlc(T0 + DAY) + 1);
    for o in [&v1, &v3] {
        insert(&mut t, o);
    }
    let tau = T0 + 5 * DAY;
    assert_eq!(t.judge(tau, SYNCED).node(&n4), NodeStatus::Suspended);
    let end = retire(&mut m, "op3", n3_cert, T0 + 2 * DAY);
    insert(&mut t, &end);
    assert!(t.judge(tau, SYNCED).node(&n4).is_allied());
}

// ---------------------------------------------------------------------------
// (a), one level down: an undecided vote against a voter. From the
// Architect's look at pull request #25.
// ---------------------------------------------------------------------------

const HOUR: u64 = 3_600_000;

/// The clock states a node can judge in.
fn every_clock() -> [ClockState; 3] {
    [
        SYNCED,
        ClockState::Loose {
            half_width_ms: 3_600_000,
        },
        ClockState::Unsynced,
    ]
}

/// A retired operator key: certified, one honest statement (an
/// endorsement of n1's NodeCert, its `last_good`), then its own
/// retirement. `fork` is its chain just above `last_good`, where a thief
/// of the key signs.
struct Retired {
    key: SigningKey,
    objs: Vec<SignedObject>,
    fork: Chain,
}

fn retired(m: &mut Mesh, label: &str) -> Retired {
    let (key, cert) = new_operator(m, label, hlc(T0 - DAY));
    let mut c = Chain::new();
    let n1 = m.nodes["n1"].cert.clone();
    let lg = mint::endorse(&key, &mut c, m.mesh, &n1, 3, hlc(T0 - DAY / 2)).unwrap();
    let fork = c.clone();
    let kid = key.kid();
    let end = mint::revoke_chained(
        &key,
        &mut c,
        m.mesh,
        op_revocation(kid, lg.oid(), revoke::RETIRED, T0 - DAY / 4),
        hlc(T0 - DAY / 4),
    )
    .unwrap();
    Retired {
        key,
        objs: vec![cert, lg, end],
        fork,
    }
}

/// A thief of `r`'s key votes to suspend `subject` at the fork, dated
/// `at`, then signs a second own Revocation of the key whose `last_good`
/// is that vote: the key's own Revocations disagree on the vote, so it is
/// undecided.
fn thiefs_vote(m: &Mesh, r: &Retired, subject: Kid, kind: u64, at: u64) -> Vec<SignedObject> {
    let mut f = r.fork.clone();
    let v = mint::suspension_vote(&r.key, &mut f, m.mesh, suspend(subject, kind), at).unwrap();
    let kid = r.key.kid();
    let again = mint::revoke_chained(
        &r.key,
        &mut f,
        m.mesh,
        op_revocation(kid, v.oid(), revoke::COMPROMISE, T0 + 2 * DAY),
        hlc(T0 + 2 * DAY),
    )
    .unwrap();
    vec![v, again]
}

/// op1 and op2 vote to suspend n4 (T0+1d; quorum 2). With
/// `honest_vote_against_op1`, op3 voted once against op1 just before:
/// not enough to suspend op1 alone.
fn voter_story(seed: u64, honest_vote_against_op1: bool) -> (Mesh, TrustSet, Kid, Kid) {
    let mut m = Mesh::new(seed);
    let n4 = m.nodes["n4"].key.kid();
    let op1 = m.ops["op1"].key.kid();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    if honest_vote_against_op1 {
        let v = vote_as(
            &mut m,
            "op3",
            op1,
            revoke::OPERATOR,
            hlc(T0 + DAY - 2 * HOUR),
        );
        insert(&mut t, &v);
    }
    let v1 = vote_as(&mut m, "op1", n4, revoke::NODE, hlc(T0 + DAY));
    let v2 = vote_as(&mut m, "op2", n4, revoke::NODE, hlc(T0 + DAY) + 1);
    insert(&mut t, &v1);
    insert(&mut t, &v2);
    (m, t, n4, op1)
}

/// Probe "voter dispute, one key": a thief of retired op5's key votes
/// against op1, one of n4's voters, where op3 had voted against op1 once.
/// In the check that op1 was not suspended when it voted, the allied rule
/// counts that undecided vote toward no suspension of op1, so op1's vote
/// stands and n4 stays suspended in every clock state. op1's own
/// suspension, as the allied rule judges op1's node, still counts it.
#[test]
fn probe_a_thiefs_vote_against_a_voter_does_not_lift_a_suspension() {
    let (mut m, mut t, n4, op1) = voter_story(33_040, true);
    let tau = T0 + 5 * DAY;
    let r5 = retired(&mut m, "op5");
    for o in &r5.objs {
        insert(&mut t, o);
    }
    for clock in every_clock() {
        assert_eq!(t.judge(tau, clock).node(&n4), NodeStatus::Suspended);
    }
    for o in thiefs_vote(&m, &r5, op1, revoke::OPERATOR, hlc(T0 + DAY - HOUR)) {
        insert(&mut t, &o);
    }
    for clock in every_clock() {
        assert_eq!(
            t.judge(tau, clock).node(&n4),
            NodeStatus::Suspended,
            "{clock:?}"
        );
    }
    let n1 = m.nodes["n1"].key.kid();
    assert_eq!(
        t.judge(T0 + DAY + HOUR, SYNCED).node(&n1),
        NodeStatus::Suspended
    );
}

/// Probe "voter dispute, two keys": thieves of two retired keys vote
/// against op1, with no honest vote: n4 stays suspended.
#[test]
fn probe_two_stolen_keys_do_not_lift_a_suspension_through_its_voter() {
    let (mut m, mut t, n4, op1) = voter_story(33_041, false);
    let tau = T0 + 5 * DAY;
    let r5 = retired(&mut m, "op5");
    let r6 = retired(&mut m, "op6");
    for o in r5.objs.iter().chain(&r6.objs) {
        insert(&mut t, o);
    }
    for o in thiefs_vote(&m, &r5, op1, revoke::OPERATOR, hlc(T0 + DAY - 2 * HOUR))
        .into_iter()
        .chain(thiefs_vote(
            &m,
            &r6,
            op1,
            revoke::OPERATOR,
            hlc(T0 + DAY - HOUR),
        ))
    {
        insert(&mut t, &o);
    }
    for clock in every_clock() {
        assert_eq!(
            t.judge(tau, clock).node(&n4),
            NodeStatus::Suspended,
            "{clock:?}"
        );
    }
}

/// The vote quota one level down: in the check that a voter was not
/// suspended when it voted, a vote against that voter is judged against
/// its signer's `suspend_quota` with an undecided earlier vote of that
/// signer listed, the way that cannot add trust there. Quota 1. op5 voted
/// against n3, then its chain has a link this node does not hold, then op5
/// voted against op1, one of n4's voters, and retired with that vote as
/// `last_good`: the first vote is undecided, the second counts. Listed,
/// the first puts the second over op5's quota, so op3's vote alone does
/// not suspend op1, op1's vote stands and n4 stays suspended; once the
/// link arrives the first vote counts and is listed everywhere.
#[test]
fn a_voters_check_lists_an_undecided_earlier_vote_for_the_quota() {
    let mut m = Mesh::new_with(33_048, vec![(5, Value::Uint(1))]);
    let mesh = m.mesh;
    let n3 = m.nodes["n3"].key.kid();
    let n4 = m.nodes["n4"].key.kid();
    let op1 = m.ops["op1"].key.kid();
    let n1_cert = m.nodes["n1"].cert.clone();
    let (op5, cert5) = new_operator(&mut m, "op5", hlc(T0 - DAY));
    let mut c = Chain::new();
    let first = mint::suspension_vote(
        &op5,
        &mut c,
        mesh,
        suspend(n3, revoke::NODE),
        hlc(T0 + DAY - 4 * HOUR),
    )
    .unwrap();
    let unheld = mint::endorse(&op5, &mut c, mesh, &n1_cert, 3, hlc(T0 + DAY - 3 * HOUR)).unwrap();
    let second = mint::suspension_vote(
        &op5,
        &mut c,
        mesh,
        suspend(op1, revoke::OPERATOR),
        hlc(T0 + DAY - 2 * HOUR),
    )
    .unwrap();
    let end = mint::revoke_chained(
        &op5,
        &mut c,
        mesh,
        op_revocation(op5.kid(), second.oid(), revoke::RETIRED, T0 + 2 * DAY),
        hlc(T0 + 2 * DAY),
    )
    .unwrap();
    let against_op1 = vote_as(&mut m, "op3", op1, revoke::OPERATOR, hlc(T0 + DAY - HOUR));
    let v1 = vote_as(&mut m, "op1", n4, revoke::NODE, hlc(T0 + DAY));
    let v2 = vote_as(&mut m, "op2", n4, revoke::NODE, hlc(T0 + DAY) + 1);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [&cert5, &first, &second, &end, &against_op1, &v1, &v2] {
        insert(&mut t, o);
    }
    let tau = T0 + 5 * DAY;
    assert_eq!(t.missing_links(tau), vec![unheld.oid()]);
    for clock in every_clock() {
        assert_eq!(
            t.judge(tau, clock).node(&n4),
            NodeStatus::Suspended,
            "{clock:?}"
        );
    }
    insert(&mut t, &unheld);
    assert_eq!(t.judge(tau, SYNCED).node(&n4), NodeStatus::Suspended);
}

/// On the hold-back twin an undecided vote against a voter counts. op1
/// and op3 suspend op2, so op2's endorsement of X (op4's NodeCert of v)
/// does not count, X has no quorum and op4's Revocation of v strikes X
/// alone: v stays allied by its other NodeCert. op6 and a thief of
/// retired op5's key voted against op3 before op3 voted. In the allied
/// rule the thief's undecided vote counts toward no suspension of the
/// voter op3, so op2 stays suspended and v allied; on the hold-back twin
/// it counts, so op3 was suspended when it voted, op2 was not, X had its
/// quorum and v is held back. The root's Revocation of op5's key ends it.
#[test]
fn an_undecided_vote_against_a_voter_counts_on_the_hold_back_twin() {
    let mut m = Mesh::new(33_042);
    let mesh = m.mesh;
    let op2 = m.ops["op2"].key.kid();
    let op3 = m.ops["op3"].key.kid();
    let vkey = SigningKey::generate(&mut m.rng);
    let v = vkey.kid();
    let r5 = retired(&mut m, "op5");
    let y = cert_of(
        &mut m,
        "op1",
        &vkey,
        "v",
        (T0 - DAY, T0 + 300 * DAY),
        None,
        hlc(T0),
    );
    let signer = m.root.signer(&[1, 3, 5]).unwrap();
    let y_root = mint::endorse(&signer, &mut m.root_chain, mesh, &y, 0, hlc(T0) + 1).unwrap();
    let (op6, cert6) = new_operator(&mut m, "op6", hlc(T0 - DAY));
    let against_op3 = mint::suspension_vote(
        &op6,
        &mut Chain::new(),
        mesh,
        suspend(op3, revoke::OPERATOR),
        hlc(T0 + DAY - 2 * HOUR),
    )
    .unwrap();
    let s1 = vote_as(&mut m, "op1", op2, revoke::OPERATOR, hlc(T0 + DAY));
    let s3 = vote_as(&mut m, "op3", op2, revoke::OPERATOR, hlc(T0 + DAY) + 1);
    let x = cert_of(
        &mut m,
        "op4",
        &vkey,
        "v",
        (T0 + 2 * DAY, T0 + 300 * DAY),
        None,
        hlc(T0 + 2 * DAY),
    );
    let x1 = m.endorse("op1", &x, hlc(T0 + 2 * DAY) + 1);
    let x2 = m.endorse("op2", &x, hlc(T0 + 2 * DAY) + 2);
    let o4 = m.ops.get_mut("op4").unwrap();
    let rev = mint::revoke_chained(
        &o4.key,
        &mut o4.chain,
        mesh,
        node_revocation(v, T0 + 3 * DAY),
        hlc(T0 + 3 * DAY),
    )
    .unwrap();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in r5.objs.iter().chain([
        &y,
        &y_root,
        &cert6,
        &against_op3,
        &s1,
        &s3,
        &x,
        &x1,
        &x2,
        &rev,
    ]) {
        insert(&mut t, o);
    }
    let tau = T0 + 20 * DAY;
    assert!(t.judge(tau, SYNCED).node(&v).is_allied());
    for o in thiefs_vote(&m, &r5, op3, revoke::OPERATOR, hlc(T0 + DAY - HOUR)) {
        insert(&mut t, &o);
    }
    for clock in every_clock() {
        let st = t.judge(tau, clock).node(&v);
        assert!(held_back(&st), "{clock:?}: {st:?}");
    }
    let lg = r5.objs[1].oid();
    let root = root_revokes(&mut m, r5.key.kid(), lg, T0 + 6 * DAY);
    insert(&mut t, &root);
    assert!(t.judge(tau, SYNCED).node(&v).is_allied());
}

// ---------------------------------------------------------------------------
// (b) The as-of test reads the whole held Charter chain.
// ---------------------------------------------------------------------------

struct AsOf {
    t: TrustSet,
    v: Kid,
}

/// Genesis quorum 3. Node v runs under op4, endorsed by op1, op2 and op3.
/// The root lowers the quorum to 2 at T0+5d. op3 then signs X, a NodeCert
/// of v (T0+6d), op1 and op2 endorse it, and op3 revokes v (T0+7d): under
/// the Charter in force then, X had its quorum. Without `with_c2` the
/// quorum stays 3, and X never had it.
fn as_of_story(seed: u64, with_c2: bool) -> AsOf {
    let mut m = Mesh::new_with(seed, vec![(1, Value::Uint(3))]);
    let mesh = m.mesh;
    let vkey = SigningKey::generate(&mut m.rng);
    let v = vkey.kid();
    let first = cert_of(
        &mut m,
        "op4",
        &vkey,
        "v",
        (T0 - DAY, T0 + 300 * DAY),
        None,
        hlc(T0),
    );
    let f1 = m.endorse("op1", &first, hlc(T0) + 1);
    let f2 = m.endorse("op2", &first, hlc(T0) + 2);
    let f3 = m.endorse("op3", &first, hlc(T0) + 3);
    let mut params: Vec<(u64, Value)> = m.charter.params.clone();
    params.retain(|(k, _)| *k != 1);
    params.push((1, Value::Uint(2)));
    params.sort_by_key(|(k, _)| *k);
    let signer = m.root.signer(&[1, 2, 3]).unwrap();
    let c2 = mint::next_charter(
        &signer,
        &mut m.root_chain,
        mesh,
        &m.genesis,
        None,
        Some(params),
        hlc(T0 + 5 * DAY),
    )
    .unwrap();
    let x = cert_of(
        &mut m,
        "op3",
        &vkey,
        "v",
        (T0 + 6 * DAY, T0 + 300 * DAY),
        None,
        hlc(T0 + 6 * DAY),
    );
    let x1 = m.endorse("op1", &x, hlc(T0 + 6 * DAY) + 1);
    let x2 = m.endorse("op2", &x, hlc(T0 + 6 * DAY) + 2);
    let o3 = m.ops.get_mut("op3").unwrap();
    let rev = mint::revoke_chained(
        &o3.key,
        &mut o3.chain,
        mesh,
        node_revocation(v, T0 + 7 * DAY),
        hlc(T0 + 7 * DAY),
    )
    .unwrap();
    let mut t = m.trust(&["n1", "n2", "n3"]);
    for o in [&first, &f1, &f2, &f3, &x, &x1, &x2, &rev] {
        insert(&mut t, o);
    }
    if with_c2 {
        insert(&mut t, &c2);
    }
    AsOf { t, v }
}

/// Probe "as-of Charter": a node whose mesh time lags behind the Charter
/// that lowered the quorum judges op3's Revocation of v under that Charter
/// too, as synced nodes do, in every clock state.
#[test]
fn probe_a_lagging_node_judges_the_revocation_under_the_charter_in_force_then() {
    let s = as_of_story(33_005, true);
    assert_eq!(
        s.t.judge(T0 + 20 * DAY, SYNCED).node(&s.v),
        NodeStatus::Revoked
    );
    for clock in [
        SYNCED,
        ClockState::Unsynced,
        ClockState::Loose {
            half_width_ms: 3_600_000,
        },
    ] {
        assert_eq!(
            s.t.judge(T0 + 2 * DAY, clock).node(&s.v),
            NodeStatus::Revoked,
            "{clock:?}"
        );
    }
}

/// Control: with no Charter between, X never had its quorum of 3, and
/// every node has v allied, lagging or not.
#[test]
fn a_lagging_node_agrees_when_no_charter_intervenes() {
    let s = as_of_story(33_006, false);
    assert!(s.t.judge(T0 + 20 * DAY, SYNCED).node(&s.v).is_allied());
    assert!(s.t.judge(T0 + 2 * DAY, SYNCED).node(&s.v).is_allied());
}

struct LiftStory {
    t: TrustSet,
    n4: Kid,
}

/// op6 and op7 suspend op5 (T0+1d). op5, while suspended, and op6 vote to
/// suspend op1 (T0+2d): op5's vote does not count, so op1 is not
/// suspended. op3 signs X, a NodeCert of n4, op1 and op2 endorse it
/// (T0+3d), and op3 revokes n4 (rule K). Then the root lifts op5's
/// suspension, voiding the two votes against it, at `lift_at`.
fn lift_story(seed: u64, lift_at: Option<u64>) -> LiftStory {
    let mut m = Mesh::new(seed);
    let mesh = m.mesh;
    let n4key = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
    let n4 = n4key.kid();
    let op1 = m.ops["op1"].key.kid();
    let (k5, oc5) = new_operator(&mut m, "op5", hlc(T0 - DAY));
    let (k6, oc6) = new_operator(&mut m, "op6", hlc(T0 - DAY) + 1);
    let (k7, oc7) = new_operator(&mut m, "op7", hlc(T0 - DAY) + 2);
    let (mut c5, mut c6, mut c7) = (Chain::new(), Chain::new(), Chain::new());
    let vote = |k: &SigningKey, c: &mut Chain, subject: Kid, at: u64| {
        mint::suspension_vote(k, c, mesh, suspend(subject, revoke::OPERATOR), at).unwrap()
    };
    let s6 = vote(&k6, &mut c6, k5.kid(), hlc(T0 + DAY));
    let s7 = vote(&k7, &mut c7, k5.kid(), hlc(T0 + DAY) + 1);
    let a5 = vote(&k5, &mut c5, op1, hlc(T0 + 2 * DAY));
    let a6 = vote(&k6, &mut c6, op1, hlc(T0 + 2 * DAY) + 1);
    let x = cert_of(
        &mut m,
        "op3",
        &n4key,
        "n4",
        (T0 + 3 * DAY, T0 + 300 * DAY),
        None,
        hlc(T0 + 3 * DAY),
    );
    let x1 = m.endorse("op1", &x, hlc(T0 + 3 * DAY) + 1);
    let x2 = m.endorse("op2", &x, hlc(T0 + 3 * DAY) + 2);
    let o3 = m.ops.get_mut("op3").unwrap();
    let rev = mint::revoke_chained(
        &o3.key,
        &mut o3.chain,
        mesh,
        node_revocation(n4, T0 + 3 * DAY),
        hlc(T0 + 3 * DAY) + 3,
    )
    .unwrap();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [&oc5, &oc6, &oc7, &s6, &s7, &a5, &a6, &x, &x1, &x2, &rev] {
        insert(&mut t, o);
    }
    if let Some(at) = lift_at {
        let signer = m.root.signer(&[1, 3, 5]).unwrap();
        let lift = mint::suspension_lift(
            &signer,
            &mut m.root_chain,
            mesh,
            SuspensionLift {
                subject: k5.kid(),
                votes: vec![s6.oid(), s7.oid()],
            },
            hlc(at),
        )
        .unwrap();
        insert(&mut t, &lift);
    }
    LiftStory { t, n4 }
}

/// Q9 (row 25 (b), which #20 had no test of): a lift dated after the
/// Revocation plays no part in its test, so n4 stays revoked; the same
/// lift dated before op5's vote against op1 makes op1 suspended when it
/// endorsed X, X has no quorum, and the Revocation never counted.
#[test]
fn a_later_lift_does_not_undo_an_operators_revocation() {
    let none = lift_story(33_007, None);
    assert_eq!(
        none.t.judge(T0 + 20 * DAY, SYNCED).node(&none.n4),
        NodeStatus::Revoked
    );
    let late = lift_story(33_007, Some(T0 + 10 * DAY));
    assert_eq!(
        late.t.judge(T0 + 20 * DAY, SYNCED).node(&late.n4),
        NodeStatus::Revoked
    );
    let early = lift_story(33_007, Some(T0 + DAY + DAY / 2));
    assert!(
        early
            .t
            .judge(T0 + 20 * DAY, SYNCED)
            .node(&early.n4)
            .is_allied()
    );
}

/// Q9: a node whose clock lags a month behind the Revocation still counts
/// it, in every clock state.
#[test]
fn a_node_a_month_behind_counts_the_revocation() {
    let s = lift_story(33_008, None);
    for clock in [
        SYNCED,
        ClockState::Unsynced,
        ClockState::Loose {
            half_width_ms: 3_600_000,
        },
    ] {
        assert_eq!(
            s.t.judge(T0 - 27 * DAY, clock).node(&s.n4),
            NodeStatus::Revoked,
            "{clock:?}"
        );
    }
}

/// Row 33 (b), the review's smaller finding: a judge's twins (the synced
/// one a Loose judge reads disputes on, and the hold-back twin) use that
/// judge's root view. op3's own Revocations dispute its node Revocation of
/// n3, which holds n3 back. A Charter dated just past a synced node's
/// window at τ, inside a Loose one's, hands the root to a new key, which
/// revokes op3 below that Revocation. The Loose judge takes the new key's
/// Revocation as deciding, and so do its twins: n3 is allied, as it is for
/// every node once that Charter is in force. Since the smaller findings of
/// the look at pull request #25, a root Revocation is read on the whole
/// held Charter chain whatever τ, so a synced judge at τ, whose window
/// does not reach that Charter yet, also takes it as deciding and admits
/// n3 (it held n3 back before).
#[test]
fn a_loose_judges_twins_use_its_root_view() {
    let mut m = Mesh::new(33_026);
    let mesh = m.mesh;
    let op3 = m.ops["op3"].key.kid();
    let n3 = m.nodes["n3"].key.kid();
    let n3_cert = m.nodes["n3"].cert.oid();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let o3 = m.ops.get_mut("op3").unwrap();
    let nr = mint::revoke_chained(
        &o3.key,
        &mut o3.chain,
        mesh,
        node_revocation(n3, T0),
        hlc(T0),
    )
    .unwrap();
    insert(&mut t, &nr);
    // Two own Revocations that disagree, on two branches from `nr` (one
    // above the other on a branch would decide nothing: row 40 (b)).
    let fork = m.ops["op3"].chain.clone();
    insert(&mut t, &retire(&mut m, "op3", n3_cert, T0 + DAY));
    m.ops.get_mut("op3").unwrap().chain = fork;
    insert(&mut t, &retire(&mut m, "op3", nr.oid(), T0 + DAY + 1));
    let tau = T0 + 5 * DAY;
    assert!(held_back(&t.judge(tau, SYNCED).node(&n3)));
    // `cert_skew_tolerance` is an hour by default.
    let half = 3_600_000;
    let c2_at = tau + 3_600_000 + half / 2;
    let r2 = ThresholdRoot::dkg(5, 3, &mut SeededRng::new(330_261)).unwrap();
    let old = m.root.signer(&[1, 2, 3]).unwrap();
    let c2 = mint::next_charter(
        &old,
        &mut m.root_chain,
        mesh,
        &m.genesis,
        Some(r2.public_key().to_bytes()),
        None,
        hlc(c2_at),
    )
    .unwrap();
    insert(&mut t, &c2);
    let root = mint::revoke_chained(
        &r2.signer(&[1, 2, 3]).unwrap(),
        &mut Chain::new(),
        mesh,
        op_revocation(op3, n3_cert, revoke::COMPROMISE, c2_at),
        hlc(c2_at) + 1,
    )
    .unwrap();
    insert(&mut t, &root);
    let loose = ClockState::Loose {
        half_width_ms: half,
    };
    assert_eq!(t.judge(tau, loose).charter(), c2.oid());
    assert!(
        t.judge(tau, loose).node(&n3).is_allied(),
        "{:?}",
        t.judge(tau, loose).node(&n3)
    );
    assert_ne!(t.judge(tau, SYNCED).charter(), c2.oid());
    assert!(t.judge(tau, SYNCED).node(&n3).is_allied());
    assert!(t.judge(tau + DAY, SYNCED).node(&n3).is_allied());
}

/// Node v runs under op4 (its own NodeCert endorsed by op2 and op3). op3
/// also signed X, a NodeCert of v that op1 and op2 endorsed (quorum 2),
/// then revoked v (T0+1d): rule K, v is revoked. At T0+10d a Charter
/// changes the root key, and the new root revokes op1 with a `last_good`
/// no node holds: op1's statements are undecided, so X's quorum rests on
/// an undecided endorsement. From the Architect's look at pull request
/// #25.
fn root_key_change_story(seed: u64) -> (TrustSet, Kid) {
    let mut m = Mesh::new(seed);
    let mesh = m.mesh;
    let vkey = SigningKey::generate(&mut m.rng);
    let v = vkey.kid();
    let own = cert_of(
        &mut m,
        "op4",
        &vkey,
        "v",
        (T0 - DAY, T0 + 300 * DAY),
        None,
        hlc(T0 - DAY / 2),
    );
    let e2 = m.endorse("op2", &own, hlc(T0 - DAY / 2) + 1);
    let e3 = m.endorse("op3", &own, hlc(T0 - DAY / 2) + 2);
    let x = cert_of(
        &mut m,
        "op3",
        &vkey,
        "v",
        (T0 - DAY, T0 + 300 * DAY),
        None,
        hlc(T0),
    );
    let x1 = m.endorse("op1", &x, hlc(T0) + 1);
    let x2 = m.endorse("op2", &x, hlc(T0) + 2);
    let o3 = m.ops.get_mut("op3").unwrap();
    let rev = mint::revoke_chained(
        &o3.key,
        &mut o3.chain,
        mesh,
        node_revocation(v, T0 + DAY),
        hlc(T0 + DAY),
    )
    .unwrap();
    // op1's later statement, never sent: the new root's `last_good`.
    let n1 = m.nodes["n1"].cert.clone();
    let unheld = m.endorse("op1", &n1, hlc(T0 + 2 * DAY));
    let op1 = m.ops["op1"].key.kid();
    let new_root = ThresholdRoot::dkg(5, 3, &mut SeededRng::new(seed ^ 0x5a5a)).unwrap();
    let old = m.root.signer(&[1, 2, 3]).unwrap();
    let c2 = mint::next_charter(
        &old,
        &mut m.root_chain,
        mesh,
        &m.genesis,
        Some(new_root.public_key().to_bytes()),
        None,
        hlc(T0 + 10 * DAY),
    )
    .unwrap();
    let root_rev = mint::revoke_chained(
        &new_root.signer(&[1, 2, 3]).unwrap(),
        &mut Chain::new(),
        mesh,
        op_revocation(op1, unheld.oid(), revoke::COMPROMISE, T0 + 10 * DAY),
        hlc(T0 + 10 * DAY) + 1,
    )
    .unwrap();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [&own, &e2, &e3, &x, &x1, &x2, &rev] {
        insert(&mut t, o);
    }
    assert_eq!(t.judge(T0 + 2 * DAY, SYNCED).node(&v), NodeStatus::Revoked);
    insert(&mut t, &c2);
    insert(&mut t, &root_rev);
    (t, v)
}

/// Probe "lagging gate": after the root key changes, a synced node holds v
/// back, and so does a node whose clock lags at T0+2d, before that
/// Charter, in every clock state. Its §6.8 test reads the new root's
/// Revocation of op1 from the whole held Charter chain (row 33 (b)), so it
/// opens the hold-back twin on that root view too, rather than admitting
/// v. Also the only test that reads the root keys, not just the Charter,
/// from the whole chain: with the τ root's keys the lagging node would not
/// see the new root's Revocation and would call v revoked.
#[test]
fn probe_a_lagging_node_holds_back_after_a_root_key_change() {
    let (t, v) = root_key_change_story(33_043);
    let st = t.judge(T0 + 20 * DAY, SYNCED).node(&v);
    assert!(held_back(&st), "{st:?}");
    for clock in every_clock() {
        let st = t.judge(T0 + 2 * DAY, clock).node(&v);
        assert!(held_back(&st), "{clock:?}: {st:?}");
    }
}

// ---------------------------------------------------------------------------
// (c) Kit key 7 by subject, and key 9.
// ---------------------------------------------------------------------------

/// How many Revocations with the most `evidence` design v1.4 row 35 (d)
/// allows (16 oids) weigh about as much as one with 340 oids, near the
/// object limit, as these tests made before row 35.
const BLOAT: u64 = 15;

/// The most `evidence` a Revocation may carry (row 35 (d)), varied by `i`.
fn evidence(i: u64) -> Vec<Oid> {
    (0..16u32)
        .map(|k| {
            let mut o = [(k % 251) as u8; 32];
            o[30..].copy_from_slice(&(i as u16).to_be_bytes());
            Oid(o)
        })
        .collect()
}

/// A thief of op2's key, after op2 retired it, signs Revocations of it
/// weighing about `n` near the object limit ([`BLOAT`] × `n`, each with
/// the most `evidence` allowed).
fn bloat(m: &mut Mesh, op: &str, n: u64, at_ms: u64) -> Vec<SignedObject> {
    let mesh = m.mesh;
    let first = m.nodes[&format!("n{}", &op[2..])].cert.oid();
    let o = m.ops.get_mut(op).unwrap();
    let kid = o.key.kid();
    (0..n * BLOAT)
        .map(|i| {
            let mut r = op_revocation(kid, first, revoke::COMPROMISE, T0);
            r.evidence = evidence(i);
            mint::revoke_chained(&o.key, &mut o.chain, mesh, r, hlc(at_ms) + i).unwrap()
        })
        .collect()
}

/// Probe "key 7 bound": a thief who grows a retired key's Revocations past
/// 1 MiB cannot grow key 7 past its bound: their group is left out and
/// named in key 9.
#[test]
fn probe_a_thief_cannot_grow_key_7_past_its_bound() {
    let mut m = Mesh::new(33_009);
    let op3 = m.ops["op3"].key.kid();
    let n3_cert = m.nodes["n3"].cert.oid();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    insert(&mut t, &retire(&mut m, "op3", n3_cert, T0 + DAY));
    for o in bloat(&mut m, "op3", 100, T0 + DAY + 1) {
        insert(&mut t, &o);
    }
    let set = t.revocation_set();
    assert!(key7_bytes(&set.objects) <= KIT_REVOCATIONS_MAX_BYTES);
    assert_eq!(set.withheld, vec![op3]);
}

/// Two retired keys: op1's, retired first, with a small group, and op2's,
/// retired later, whose group a thief grew past the bound. A kit for n3
/// relies on neither: key 7 leaves out the largest group (op2's, not the
/// oldest) and names op2 in key 9. The joiner takes op2's statements as
/// undecided, so n2, whose NodeCert op2 signed, is not allied until its
/// first trust sync ends.
#[test]
fn key_7_leaves_out_whole_groups_largest_first_and_names_them_in_key_9() {
    let mut m = Mesh::new(33_010);
    let op1 = m.ops["op1"].key.kid();
    let op2 = m.ops["op2"].key.kid();
    let n1_cert = m.nodes["n1"].cert.oid();
    let mut full = m.trust(&["n1", "n2", "n3", "n4"]);
    let r1 = retire(&mut m, "op1", n1_cert, T0 + DAY);
    insert(&mut full, &r1);
    let bloated = bloat(&mut m, "op2", 60, T0 + 2 * DAY);
    for o in &bloated {
        insert(&mut full, o);
    }
    let mut kit = m.kit_for("n3", &[]);
    kit.fill_revocations(&full).unwrap();
    assert!(key7_bytes(&kit.revocations) <= KIT_REVOCATIONS_MAX_BYTES);
    assert_eq!(kit.withheld, vec![op2]);
    assert!(kit.revocations.iter().any(|o| o.oid() == r1.oid()));
    assert!(!kit.revocations.iter().any(|o| o.oid() == bloated[0].oid()));
    let kit = JoinKit::decode(&kit.encode()).unwrap();
    assert_eq!(kit.withheld, vec![op2]);
    let n3 = m.nodes["n3"].key.public_key();
    let tau = T0 + 5 * DAY;
    kit.check(&n3, tau, SYNCED)
        .expect("the kit still admits n3");
    let mut joined = kit.trust_set().unwrap();
    assert_eq!(joined.withheld(), vec![op2]);
    assert!(joined.judge(tau, SYNCED).node(&n3.kid()).is_allied());
    let _ = op1;
    // Until the first trust sync ends, op2's statements are undecided,
    // even once they are all held: n2, whose NodeCert op2 signed, is not
    // allied.
    for o in full.objects() {
        let _ = joined.insert(o.clone());
    }
    let n2 = m.nodes["n2"].key.kid();
    let n2_cert = m.nodes["n2"].cert.oid();
    let j = joined.judge(tau, SYNCED);
    assert!(!j.node(&n2).is_allied(), "{:?}", j.node(&n2));
    assert_eq!(
        j.cert(&n2, &n2_cert),
        NodeStatus::NotAllied("NodeCert below a missing link of its revoked operator's chain")
    );
    joined.end_withheld();
    assert!(joined.withheld().is_empty());
    assert!(joined.judge(tau, SYNCED).node(&n2).is_allied());
}

/// A kit for n3 with contact n2 relies on op2's group, which a thief grew
/// past the bound: the export fails and names op2. The root's Revocation
/// of op2 decides alone, so op2's own Revocations no longer travel, and the
/// export succeeds.
#[test]
fn an_export_whose_required_groups_pass_the_bound_fails_naming_the_key() {
    let mut m = Mesh::new(33_011);
    let op2 = m.ops["op2"].key.kid();
    let n2_cert = m.nodes["n2"].cert.oid();
    let mut full = m.trust(&["n1", "n2", "n3", "n4"]);
    let r2 = retire(&mut m, "op2", n2_cert, T0 + DAY);
    insert(&mut full, &r2);
    let bloated = bloat(&mut m, "op2", 60, T0 + 2 * DAY);
    for o in &bloated {
        insert(&mut full, o);
    }
    let mut kit = m.kit_for("n3", &["n2"]);
    match kit.fill_revocations(&full) {
        Err(Error::KitTooLarge { subject, len, .. }) => {
            assert_eq!(subject, op2);
            assert!(len > KIT_REVOCATIONS_MAX_BYTES);
        }
        other => panic!("{other:?}"),
    }
    let root = root_revokes(&mut m, op2, n2_cert, T0 + 3 * DAY);
    insert(&mut full, &root);
    kit.fill_revocations(&full).unwrap();
    assert!(kit.withheld.is_empty());
    let has = |o: &SignedObject| kit.revocations.iter().any(|x| x.oid() == o.oid());
    assert!(has(&root));
    assert!(!has(&r2) && !bloated.iter().any(has));
    let n3 = m.nodes["n3"].key.public_key();
    let tau = T0 + 5 * DAY;
    kit.check(&n3, tau, SYNCED).unwrap();
    let joined = kit.trust_set().unwrap();
    assert!(
        joined
            .judge(tau, SYNCED)
            .node(&m.nodes["n2"].key.kid())
            .is_allied()
    );
}

/// An operator key's Revocations travel only when they decide: the key's
/// own while no root Revocation of it counts, else the root's alone.
#[test]
fn key_7_carries_an_operator_keys_revocations_only_when_they_decide() {
    let mut m = Mesh::new(33_012);
    let op3 = m.ops["op3"].key.kid();
    let n3_cert = m.nodes["n3"].cert.oid();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let own = retire(&mut m, "op3", n3_cert, T0 + DAY);
    insert(&mut t, &own);
    let has = |set: &[SignedObject], o: &SignedObject| set.iter().any(|x| x.oid() == o.oid());
    assert!(has(&t.revocation_set().objects, &own));
    let root = root_revokes(&mut m, op3, n3_cert, T0 + 2 * DAY);
    insert(&mut t, &root);
    let set = t.revocation_set().objects;
    assert!(has(&set, &root));
    assert!(!has(&set, &own));
}

/// Kit key 9's encoding: absent when key 7 is whole, sorted without
/// repeats when written, and refused otherwise; an empty list is read as
/// none.
#[test]
fn kit_key_9_round_trips_and_is_strict() {
    let m = Mesh::new(33_013);
    let mut kit = m.kit_for("n3", &["n1"]);
    let plain = kit.encode();
    assert!(JoinKit::decode(&plain).unwrap().withheld.is_empty());
    let (a, b) = (Kid([1; 32]), Kid([2; 32]));
    kit.withheld = vec![b, a, b];
    let back = JoinKit::decode(&kit.encode()).unwrap();
    assert_eq!(back.withheld, vec![a, b]);
    let with = |key9: Value| {
        let v = cbor::decode(&plain, plain.len()).unwrap();
        let mut entries: Vec<(u64, Value)> = v.as_map().unwrap().0.to_vec();
        entries.push((9, key9));
        cbor::encode(&Value::map(entries))
    };
    assert!(
        JoinKit::decode(&with(Value::Array(vec![])))
            .unwrap()
            .withheld
            .is_empty()
    );
    for bad in [
        Value::Array(vec![Value::bytes(b.0), Value::bytes(a.0)]),
        Value::Array(vec![Value::bytes(a.0), Value::bytes(a.0)]),
        Value::Array(vec![Value::bytes([1u8; 31])]),
        Value::Array(vec![Value::Uint(1)]),
        Value::Uint(1),
    ] {
        assert!(JoinKit::decode(&with(bad.clone())).is_err(), "{bad:?}");
    }
}

/// Row 33 (c): an operator key's own Revocations travel in key 7 only
/// while they decide. Once the root's Revocation of op3 decides, op3's own
/// Revocation on the root's walk stays (a link, row 33 (g)) but no longer
/// travels alone; a kit that relies on op3's chain gets it with the root's
/// run.
#[test]
fn key_7_drops_an_operator_keys_own_revocations_once_the_root_decides() {
    let mut m = Mesh::new(33_027);
    let op3 = m.ops["op3"].key.kid();
    let n3 = m.nodes["n3"].key.kid();
    let n3_cert = m.nodes["n3"].cert.oid();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let own = retire(&mut m, "op3", n3_cert, T0 + DAY);
    insert(&mut t, &own);
    let has = |set: &[SignedObject], o: &SignedObject| set.iter().any(|x| x.oid() == o.oid());
    assert!(has(&t.revocation_set().objects, &own));
    let root = root_revokes(&mut m, op3, own.oid(), T0 + 2 * DAY);
    insert(&mut t, &root);
    let tau = T0 + 5 * DAY;
    assert!(t.kept_as_link(&own.oid(), tau));
    let set = t.revocation_set().objects;
    assert!(has(&set, &root));
    assert!(!has(&set, &own));
    // A kit for n3 relies on op3's chain: the root's run carries `own`.
    let mut kit = m.kit_for("n3", &[]);
    kit.fill_revocations(&t).unwrap();
    assert!(has(&kit.revocations, &root) && has(&kit.revocations, &own));
    let joined = kit.trust_set().unwrap();
    assert!(joined.missing_links(tau).is_empty());
    assert!(joined.judge(tau, SYNCED).node(&n3).is_allied());
}

/// Row 33 (c): until its first trust sync ends, a joiner holds back a node
/// that key 9 names (0x10, never Revoked: the joiner does not know), and
/// takes the statements of an operator key it names as undecided, so a
/// node Revocation by that key holds its node back rather than lapsing.
#[test]
fn key_9s_names_are_held_back_until_the_first_trust_sync_ends() {
    let mut m = Mesh::new(33_028);
    let mesh = m.mesh;
    let op2 = m.ops["op2"].key.kid();
    let n1 = m.nodes["n1"].key.kid();
    let n1_cert = m.nodes["n1"].cert.oid();
    let n2 = m.nodes["n2"].key.kid();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let o2 = m.ops.get_mut("op2").unwrap();
    let nr2 = mint::revoke_chained(
        &o2.key,
        &mut o2.chain,
        mesh,
        node_revocation(n2, T0),
        hlc(T0),
    )
    .unwrap();
    insert(&mut t, &nr2);
    let tau = T0 + 5 * DAY;
    assert_eq!(t.judge(tau, SYNCED).node(&n2), NodeStatus::Revoked);
    t.hold_withheld(&[op2, n1]);
    let mut named = vec![op2, n1];
    named.sort();
    assert_eq!(t.withheld(), named);
    let j = t.judge(tau, SYNCED);
    assert!(held_back(&j.node(&n1)), "{:?}", j.node(&n1));
    assert!(held_back(&j.cert(&n1, &n1_cert)));
    assert!(held_back(&j.node(&n2)), "{:?}", j.node(&n2));
    t.end_withheld();
    let j = t.judge(tau, SYNCED);
    assert!(j.node(&n1).is_allied());
    assert_eq!(j.node(&n2), NodeStatus::Revoked);
}

/// Row 33 (c), from the review of pull request #25: a run that a kept
/// group carries can hold an operator's node Revocation whose own group
/// key 7 left out. op3 signs x's NodeCert, then the kit's NodeCert (k),
/// then a Revocation of x; the root revokes op3 with that Revocation as
/// `last_good`. x's group, grown past the bound by x's own Revocations, is
/// left out, but the root's run down to k carries op3's Revocation of x,
/// so it carries x's NodeCert by op3 with it: without it the joiner could
/// not verify that link, the root's walk would break above k's NodeCert,
/// and the kit would refuse its own node.
#[test]
fn a_run_link_keeps_its_resolver_when_its_subjects_group_is_left_out() {
    let mut m = Mesh::new(33_029);
    let mesh = m.mesh;
    let op3 = m.ops["op3"].key.kid();
    let xkey = SigningKey::generate(&mut m.rng);
    let x = xkey.kid();
    let x_cert = cert_of(
        &mut m,
        "op3",
        &xkey,
        "x",
        (T0 - DAY, T0 + 300 * DAY),
        None,
        hlc(T0),
    );
    m.add_node(
        "k",
        "op3",
        &["op1", "op2"],
        false,
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0) + 10,
    );
    let o3 = m.ops.get_mut("op3").unwrap();
    let rev_x = mint::revoke_chained(
        &o3.key,
        &mut o3.chain,
        mesh,
        node_revocation(x, T0),
        hlc(T0) + 20,
    )
    .unwrap();
    let mut t = m.trust(&["n1", "n2", "n3", "n4", "k"]);
    insert(&mut t, &x_cert);
    // Row 35 (a): x's own Revocations verify only under an anchored
    // NodeCert.
    let anchor = m.endorse("op1", &x_cert, hlc(T0) + 30);
    insert(&mut t, &anchor);
    insert(&mut t, &rev_x);
    for i in 0..50 * BLOAT {
        let mut r = node_revocation(x, T0 + i);
        r.evidence = evidence(i);
        insert(
            &mut t,
            &mint::revoke_self(&xkey, mesh, r, hlc(T0 + DAY) + i).unwrap(),
        );
    }
    let root = root_revokes(&mut m, op3, rev_x.oid(), T0 + 2 * DAY);
    insert(&mut t, &root);
    let mut kit = m.kit_for("k", &[]);
    kit.fill_revocations(&t).unwrap();
    assert_eq!(kit.withheld, vec![x]);
    assert!(key7_bytes(&kit.revocations) <= KIT_REVOCATIONS_MAX_BYTES);
    let has = |o: &SignedObject| kit.revocations.iter().any(|y| y.oid() == o.oid());
    assert!(has(&root) && has(&rev_x));
    assert!(has(&x_cert), "the run's link comes with its resolver");
    let kit = JoinKit::decode(&kit.encode()).unwrap();
    let tau = T0 + 5 * DAY;
    let k = m.nodes["k"].key.public_key();
    kit.check(&k, tau, SYNCED)
        .expect("the kit admits its own node");
    let joined = kit.trust_set().unwrap();
    assert!(joined.missing_links(tau).is_empty());
}

/// `n` self-Revocations of node `name`, each near the object limit: the
/// node's group in key 7 passes the bound alone.
fn self_revocations(m: &Mesh, name: &str, n: u64) -> Vec<SignedObject> {
    let node = &m.nodes[name];
    let kid = node.key.kid();
    (0..n * BLOAT)
        .map(|i| {
            let mut r = node_revocation(kid, T0);
            r.reason = revoke::COMPROMISE;
            r.evidence = evidence(i);
            mint::revoke_self(&node.key, m.mesh, r, hlc(T0 + 1000) + i).unwrap()
        })
        .collect()
}

/// Probe "chain export", from the Architect's look at pull request #25: a
/// kit made before the maker's first trust sync ends passes the maker's
/// own hold on in key 9. n2 revoked itself 60 times; kit A for n3 leaves
/// n2's group out and names n2. Node A joins from it and, before its
/// first trust sync, makes kit B for n1: key 9 of B names n2 too, so B
/// holds revoked n2 back when n2 presents its NodeCert, as A does. Once
/// A's first sync ends, a kit it makes names what it leaves out alone.
#[test]
fn probe_a_kit_made_before_the_first_sync_passes_its_hold_on() {
    let m = Mesh::new(33_044);
    let n2 = m.nodes["n2"].key.kid();
    let mut full = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in self_revocations(&m, "n2", 60) {
        insert(&mut full, &o);
    }
    let tau = T0 + 5 * DAY;
    assert_eq!(full.judge(tau, SYNCED).node(&n2), NodeStatus::Revoked);
    let mut kit_a = m.kit_for("n3", &["n1"]);
    kit_a.fill_revocations(&full).unwrap();
    assert_eq!(kit_a.withheld, vec![n2]);
    let mut a = kit_a.trust_set().unwrap();
    assert_eq!(a.withheld(), vec![n2]);
    let mut kit_b = m.kit_for("n1", &[]);
    kit_b.fill_revocations(&a).unwrap();
    assert_eq!(kit_b.withheld, vec![n2]);
    let mut b = kit_b.trust_set().unwrap();
    let n2n = &m.nodes["n2"];
    for o in std::iter::once(&n2n.cert).chain(&n2n.endorsements) {
        let _ = b.insert(o.clone());
    }
    let st = b.judge(tau, SYNCED).node(&n2);
    assert!(held_back(&st), "{st:?}");
    a.end_withheld();
    let mut kit_c = m.kit_for("n1", &[]);
    kit_c.fill_revocations(&a).unwrap();
    assert!(kit_c.withheld.is_empty(), "{:?}", kit_c.withheld);
}

// ---------------------------------------------------------------------------
// (d) Every undecided revoked key that no fetch settles raises an alert.
// ---------------------------------------------------------------------------

/// Probe "silent dispute": a thief's own Revocation of op3 at `cseq` 1
/// names a `last_good` nobody holds. Every statement of op3 is undecided,
/// n3 drops out, and no fetch is due: operators are alerted, with that
/// Revocation and its `last_good` as evidence.
#[test]
fn probe_a_low_unheld_last_good_raises_an_alert() {
    let mut m = Mesh::new(33_014);
    let mesh = m.mesh;
    let n3 = m.nodes["n3"].key.kid();
    let n3_cert = m.nodes["n3"].cert.oid();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let tau = T0 + 5 * DAY;
    insert(&mut t, &retire(&mut m, "op3", n3_cert, T0 + DAY));
    assert!(t.judge(tau, SYNCED).node(&n3).is_allied());
    let nowhere = Oid([9; 32]);
    let o3 = m.ops.get_mut("op3").unwrap();
    let thief = mint::revoke_chained(
        &o3.key,
        &mut Chain::new(),
        mesh,
        op_revocation(o3.key.kid(), nowhere, revoke::COMPROMISE, T0),
        hlc(T0 + 2 * DAY),
    )
    .unwrap();
    insert(&mut t, &thief);
    assert!(!t.judge(tau, SYNCED).node(&n3).is_allied());
    assert!(t.missing_links(tau).is_empty());
    let alerts = t.chain_alerts(tau);
    let a = alerts
        .iter()
        .find(|a| a.evidence == vec![thief.oid(), nowhere])
        .unwrap_or_else(|| panic!("{alerts:?}"));
    assert!(a.undecided.contains(&n3_cert));
}

/// A walk that meets a link signed by another key below its head ends
/// there (row 26 (d); #20 tested only the head): op3's retirement names S,
/// a statement of op3 whose `cprev` is op1's endorsement of n4. op3's n3
/// NodeCert, below, is undecided, not excluded, and operators are alerted
/// with the Revocation and that link.
#[test]
fn a_walk_ends_at_a_link_signed_by_another_key_below_its_head() {
    let mut m = Mesh::new(33_015);
    let mesh = m.mesh;
    let n3 = m.nodes["n3"].key.kid();
    let n3_cert = m.nodes["n3"].cert.oid();
    let link = m.nodes["n4"].endorsements[0].clone();
    let n1_cert = m.nodes["n1"].cert.clone();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let o3 = m.ops.get_mut("op3").unwrap();
    let mut misled = Chain {
        next: 2,
        head: Some(link.oid()),
        ..Chain::new()
    };
    let s = mint::pending_admission(
        &o3.key,
        &mut misled,
        mesh,
        &n1_cert,
        T0 + 7 * DAY,
        "",
        hlc(T0),
    )
    .unwrap();
    let end = mint::revoke_chained(
        &o3.key,
        &mut misled,
        mesh,
        op_revocation(o3.key.kid(), s.oid(), revoke::RETIRED, T0 + DAY),
        hlc(T0 + DAY),
    )
    .unwrap();
    insert(&mut t, &s);
    insert(&mut t, &end);
    let tau = T0 + 5 * DAY;
    assert!(!t.judge(tau, SYNCED).node(&n3).is_allied());
    assert_eq!(
        t.judge(tau, SYNCED).cert(&n3, &n3_cert),
        NodeStatus::NotAllied("NodeCert below a missing link of its revoked operator's chain")
    );
    assert!(t.missing_links(tau).is_empty());
    let alerts = t.chain_alerts(tau);
    let a = alerts
        .iter()
        .find(|a| a.evidence == vec![end.oid(), link.oid()])
        .unwrap_or_else(|| panic!("{alerts:?}"));
    assert!(a.undecided.contains(&n3_cert));
}

/// Row 33 (d): the alert for a link signed by another key fires while the
/// key's statement that names that link is kept, also when that statement
/// is the lowest one the run rule keeps from (the Architect's look at pull
/// request #25 read the gate as `from` ≤ that position). op5 certified w
/// and revoked it long ago (`cseq` 1 and 2); w revoked itself, so nothing
/// pins op5's Revocation, and past the keep window it keeps no run, though
/// it lives by its own row. op5's recent statement at `cseq` 4 names op1's
/// endorsement of n4 as its link; op5's retirement names that statement as
/// `last_good`. The walk ends at the foreign link, op5's Revocation below
/// it is undecided, no fetch would settle it, and operators are alerted.
#[test]
fn a_foreign_link_alerts_while_the_lowest_kept_statement_names_it() {
    let mut m = Mesh::new(33_047);
    let mesh = m.mesh;
    let wkey = SigningKey::generate(&mut m.rng);
    let w = wkey.kid();
    let self_rev = mint::revoke_self(&wkey, mesh, node_revocation(w, T0), hlc(T0)).unwrap();
    let link = m.nodes["n4"].endorsements[0].clone();
    let (op5, cert5) = new_operator(&mut m, "op5", hlc(T0 - DAY));
    let mut c = Chain::new();
    let req = mint::join_request(&wkey, &mesh, &op5.kid(), "w", &mut m.rng);
    let w_cert = mint::node_cert(
        &op5,
        &mut c,
        mesh,
        &req,
        "op5",
        3,
        (T0 - DAY, T0 + 30 * DAY),
        None,
        hlc(T0 - DAY / 2),
    )
    .unwrap();
    let old = mint::revoke_chained(&op5, &mut c, mesh, node_revocation(w, T0), hlc(T0)).unwrap();
    let mut misled = Chain {
        next: 4,
        head: Some(link.oid()),
        ..c.clone()
    };
    let named = mint::revoke_chained(
        &op5,
        &mut misled,
        mesh,
        node_revocation(w, T0 + 100 * DAY),
        hlc(T0 + 100 * DAY),
    )
    .unwrap();
    let end = mint::revoke_chained(
        &op5,
        &mut misled,
        mesh,
        op_revocation(op5.kid(), named.oid(), revoke::RETIRED, T0 + 101 * DAY),
        hlc(T0 + 101 * DAY),
    )
    .unwrap();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    // Row 35 (a): w's own Revocation verifies only under an anchored
    // NodeCert.
    let anchor = m.endorse("op1", &w_cert, hlc(T0 - DAY / 2) + 1);
    for o in [&cert5, &w_cert, &anchor, &self_rev, &old, &named, &end] {
        insert(&mut t, o);
    }
    let tau = T0 + 750 * DAY;
    assert!(t.kept_as_link(&old.oid(), tau));
    assert!(t.kept_as_link(&named.oid(), tau));
    assert!(t.missing_links(tau).is_empty());
    let alerts = t.chain_alerts(tau);
    let a = alerts
        .iter()
        .find(|a| a.evidence == vec![end.oid(), link.oid()])
        .unwrap_or_else(|| panic!("{alerts:?}"));
    assert_eq!(a.undecided, vec![old.oid()]);
}

// ---------------------------------------------------------------------------
// (e) to (g), Q4: the keep answer.
// ---------------------------------------------------------------------------

/// Probe "kind-1 prune" (Q6): quota 1; fresh operators op5 and op6
/// endorse node a's short NodeCert, then node b's: their second
/// endorsements are over quota and b is not allied. A year after a's
/// NodeCert expired, a's endorsements stay, as links, while b's are live,
/// so pruning adds no trust.
#[test]
fn probe_pruning_a_kind1_endorsement_never_frees_quota() {
    let mut m = Mesh::new_with(
        33_016,
        vec![(2, Value::Uint(1)), (7, Value::Uint(400 * DAY))],
    );
    let mesh = m.mesh;
    let (k5, oc5) = new_operator(&mut m, "op5", hlc(T0 - DAY));
    let (k6, oc6) = new_operator(&mut m, "op6", hlc(T0 - DAY) + 1);
    let (mut c5, mut c6) = (Chain::new(), Chain::new());
    let akey = SigningKey::generate(&mut m.rng);
    let bkey = SigningKey::generate(&mut m.rng);
    let na = cert_of(
        &mut m,
        "op4",
        &akey,
        "a",
        (T0 - DAY, T0 + DAY),
        None,
        hlc(T0),
    );
    let ea5 = mint::endorse(&k5, &mut c5, mesh, &na, 3, hlc(T0) + 1).unwrap();
    let ea6 = mint::endorse(&k6, &mut c6, mesh, &na, 3, hlc(T0) + 2).unwrap();
    let nb = cert_of(
        &mut m,
        "op4",
        &bkey,
        "b",
        (T0 + DAY, T0 + 400 * DAY),
        None,
        hlc(T0 + DAY),
    );
    let eb5 = mint::endorse(&k5, &mut c5, mesh, &nb, 3, hlc(T0 + DAY) + 1).unwrap();
    let eb6 = mint::endorse(&k6, &mut c6, mesh, &nb, 3, hlc(T0 + DAY) + 2).unwrap();
    let mut t = m.trust(&["n1", "n2", "n3"]);
    for o in [&oc5, &oc6, &na, &ea5, &ea6, &nb, &eb5, &eb6] {
        insert(&mut t, o);
    }
    let tau = T0 + 380 * DAY;
    assert!(!t.judge(tau, SYNCED).node(&bkey.kid()).is_allied());
    assert!(!t.kept_as_link(&na.oid(), tau));
    assert!(t.kept_as_link(&ea5.oid(), tau) && t.kept_as_link(&ea6.oid(), tau));
    let p = pruned(&t, &m.genesis, tau);
    assert!(!p.contains(&na.oid()));
    assert!(!p.judge(tau, SYNCED).node(&bkey.kid()).is_allied());
    // Past the window after b's endorsements, a's go.
    let far = T0 + 2 * DAY + 400 * DAY;
    assert!(t.kept_as_link(&eb5.oid(), far));
    assert!(!t.kept_as_link(&ea5.oid(), T0 + 800 * DAY));
}

/// Finding (vi): op5 revokes n4, then n4 revokes itself, so row 27 (a)
/// no longer pins op5's NodeCert of n4. op5 then retires its key above the
/// Revocation. While that Revocation is a link of op5's kept run (kept by a
/// later NodeCert of op5's, above the one of n4), the NodeCert of n4
/// stays, past its own row and below the run, so a node that starts from
/// what the pruner kept can still verify the Revocation and walk op5's
/// chain.
#[test]
fn a_node_revocation_kept_as_a_link_keeps_its_signers_nodecert() {
    let mut m = Mesh::new(33_017);
    let mesh = m.mesh;
    let (k5, oc5) = new_operator(&mut m, "op5", hlc(T0 - DAY));
    m.ops.insert(
        "op5".into(),
        Operator {
            label: "op5".into(),
            key: k5,
            chain: Chain::new(),
            cert: Some(oc5.clone()),
        },
    );
    let n4key = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
    let n4 = n4key.kid();
    let moved = cert_of(
        &mut m,
        "op5",
        &n4key,
        "n4",
        (T0 - DAY, T0 + 10 * DAY),
        None,
        hlc(T0),
    );
    let e1 = m.endorse("op1", &moved, hlc(T0) + 1);
    let e2 = m.endorse("op2", &moved, hlc(T0) + 2);
    let fresh = SigningKey::generate(&mut m.rng);
    let keeper = cert_of(
        &mut m,
        "op5",
        &fresh,
        "n6",
        (T0, T0 + 300 * DAY),
        None,
        hlc(T0) + 3,
    );
    // Row 35 (a): a NodeCert lives in its own right, and keeps its
    // signer's run, only while an Endorsement anchors it.
    let anchor = m.endorse("op1", &keeper, hlc(T0) + 10);
    let o5 = m.ops.get_mut("op5").unwrap();
    let rev = mint::revoke_chained(
        &o5.key,
        &mut o5.chain,
        mesh,
        node_revocation(n4, T0),
        hlc(T0) + 4,
    )
    .unwrap();
    let own =
        mint::revoke_self(&n4key, mesh, node_revocation(n4, T0 + DAY), hlc(T0 + DAY)).unwrap();
    let n1_cert = m.nodes["n1"].cert.clone();
    let late = m.endorse("op5", &n1_cert, hlc(T0 + 2 * DAY));
    let end = retire(&mut m, "op5", late.oid(), T0 + 3 * DAY);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [&moved, &e1, &e2, &keeper, &anchor, &rev, &own, &late, &end] {
        insert(&mut t, o);
    }
    // Past `moved`'s own row (not_after + 365 d); `keeper`, above it,
    // keeps op5's run.
    let tau = T0 + 400 * DAY;
    assert!(t.kept_as_link(&keeper.oid(), tau));
    assert!(t.kept_as_link(&rev.oid(), tau));
    assert!(t.kept_as_link(&moved.oid(), tau));
    let p = pruned(&t, &m.genesis, tau);
    assert!(p.contains(&moved.oid()));
    assert!(p.contains(&rev.oid()), "the Revocation verifies");
    assert!(p.missing_links(tau).is_empty());
    assert_eq!(p.judge(tau, SYNCED).node(&n4), NodeStatus::Revoked);
}

/// Q7, row 33 (g): once the root's Revocation of op3 counts, the
/// Revocations op3's key signed that the root's walk excludes, its own
/// Revocations of itself included, are no longer live; one on the root's
/// walk stays.
#[test]
fn the_roots_revocation_releases_what_its_walk_excludes() {
    let mut m = Mesh::new(33_018);
    let op3 = m.ops["op3"].key.kid();
    let n3_cert = m.nodes["n3"].cert.oid();
    let n3 = m.nodes["n3"].key.kid();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let mesh = m.mesh;
    let o3 = m.ops.get_mut("op3").unwrap();
    let on_walk = mint::revoke_chained(
        &o3.key,
        &mut o3.chain,
        mesh,
        node_revocation(n3, T0),
        hlc(T0),
    )
    .unwrap();
    insert(&mut t, &on_walk);
    let mut fork = m.ops["op3"].chain.clone();
    let own = retire(&mut m, "op3", on_walk.oid(), T0 + DAY);
    insert(&mut t, &own);
    let mut thief = bloat(&mut m, "op3", 3, T0 + 2 * DAY);
    // One of the thief's beside `own`, not above it, naming the lowest.
    let o3 = m.ops.get_mut("op3").unwrap();
    thief.push(
        mint::revoke_chained(
            &o3.key,
            &mut fork,
            mesh,
            op_revocation(op3, n3_cert, revoke::COMPROMISE, T0),
            hlc(T0 + 2 * DAY) + 2000,
        )
        .unwrap(),
    );
    // And a node Revocation of n3 above the root's `last_good`.
    let o3 = m.ops.get_mut("op3").unwrap();
    thief.push(
        mint::revoke_chained(
            &o3.key,
            &mut o3.chain,
            mesh,
            node_revocation(n3, T0 + 2 * DAY),
            hlc(T0 + 2 * DAY) + 1000,
        )
        .unwrap(),
    );
    for o in &thief {
        insert(&mut t, o);
    }
    let tau = T0 + 5 * DAY;
    for o in [&own, &on_walk] {
        assert!(t.kept_as_link(&o.oid(), tau), "{o:?}");
    }
    // Row 35 (d): of op3's own Revocations of itself only those that decide
    // live (`own`, whose `last_good` is highest, and the one beside it
    // naming n3's NodeCert, the lowest), and of its node Revocations of n3
    // only `on_walk` (lowest in the chain and earliest in effect); above
    // the highest `last_good`, no run keeps the rest. The rest of op3's lie
    // above `own` on its branch, so they decide nothing (row 40 (b, d)),
    // held from a peer or not.
    let kept = thief
        .iter()
        .filter(|o| t.kept_as_link(&o.oid(), tau))
        .count();
    assert_eq!(kept, 1, "one of the thief's names the lowest last_good");
    let root = root_revokes(&mut m, op3, on_walk.oid(), T0 + 3 * DAY);
    insert(&mut t, &root);
    for o in thief.iter().chain([&own]) {
        assert!(!t.kept_as_link(&o.oid(), tau), "{o:?}");
    }
    assert!(t.kept_as_link(&on_walk.oid(), tau));
    assert!(t.kept_as_link(&root.oid(), tau));
    // Key 7 carries none of what is released.
    let set = t.revocation_set().objects;
    for o in thief.iter().chain([&own]) {
        assert!(!set.iter().any(|x| x.oid() == o.oid()), "{o:?}");
    }
    assert!(set.iter().any(|x| x.oid() == on_walk.oid()));
    assert!(set.iter().any(|x| x.oid() == root.oid()));
    let _ = n3_cert;
}

/// Q4: a PendingAdmission dated to expire more than 14 days after its
/// `hlc` is parsed and kept (a chain link's oid is fixed), but lives in
/// its own right only until its `hlc` + 14 d; minting refuses it. Its
/// sponsor (op5) has no other statement, so no run keeps it as a link.
#[test]
fn a_pending_admission_past_14_days_lives_only_to_its_hlc_plus_14_days() {
    let mut m = Mesh::new(33_019);
    let subject = m.nodes["n4"].cert.clone();
    let (k5, oc5) = new_operator(&mut m, "op5", hlc(T0 - DAY));
    let body = |expires| {
        Body::PendingAdmission(PendingAdmission {
            subject: subject.clone(),
            expires,
            message: String::new(),
        })
    };
    let mut chain = Chain::new();
    assert!(
        mint::pending_admission(
            &k5,
            &mut chain,
            m.mesh,
            &subject,
            T0 + 30 * DAY,
            "",
            hlc(T0)
        )
        .is_err()
    );
    assert!(chain.next == Chain::new().next && chain.head.is_none());
    let long = sign_unchecked(&k5, &mut chain, m.mesh, hlc(T0), body(T0 + 30 * DAY));
    let mut t = m.genesis_trust();
    insert(&mut t, &oc5);
    insert(&mut t, &long);
    assert!(t.kept_as_link(&long.oid(), T0 + 14 * DAY));
    assert!(!t.kept_as_link(&long.oid(), T0 + 14 * DAY + 1));
    // One within 14 days lives to its `expires`.
    let (k6, oc6) = new_operator(&mut m, "op6", hlc(T0 - DAY));
    let short = mint::pending_admission(
        &k6,
        &mut Chain::new(),
        m.mesh,
        &subject,
        T0 + 3 * DAY,
        "",
        hlc(T0),
    )
    .unwrap();
    insert(&mut t, &oc6);
    insert(&mut t, &short);
    assert!(t.kept_as_link(&short.oid(), T0 + 3 * DAY));
    assert!(!t.kept_as_link(&short.oid(), T0 + 3 * DAY + 1));
}

/// Row 28, which #20 had no test of: a PendingAdmission is verified under
/// its sponsor's key whatever the key's rights, so it is stored as a link
/// of the chain of an uncertified operator (op4) and of one certified
/// without the sponsor right.
#[test]
fn a_pending_admission_is_stored_whatever_its_sponsors_rights() {
    let mut m = Mesh::new(33_020);
    let subject = m.nodes["n1"].cert.clone();
    let (k5, oc5) = operator_with(&mut m, "op5", rights::ENDORSE, hlc(T0 - DAY));
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    insert(&mut t, &oc5);
    let o4 = m.ops.get_mut("op4").unwrap();
    let by_op4 = mint::pending_admission(
        &o4.key,
        &mut o4.chain,
        m.mesh,
        &subject,
        T0 + DAY,
        "",
        hlc(T0),
    )
    .unwrap();
    let by_op5 = mint::pending_admission(
        &k5,
        &mut Chain::new(),
        m.mesh,
        &subject,
        T0 + DAY,
        "",
        hlc(T0),
    )
    .unwrap();
    insert(&mut t, &by_op4);
    insert(&mut t, &by_op5);
}

// ---------------------------------------------------------------------------
// Q1: several root Revocations of one key all decide.
// ---------------------------------------------------------------------------

/// The root revokes op3 twice: once with `last_good` = its endorsement of
/// n5's NodeCert, once with `last_good` below it. A statement off any root
/// walk is excluded, so the endorsement does not count and n5, which
/// needed it for its quorum, is not allied.
#[test]
fn several_root_revocations_all_decide() {
    let mut m = Mesh::new(33_021);
    let op3 = m.ops["op3"].key.kid();
    let n3_cert = m.nodes["n3"].cert.oid();
    let n5key = SigningKey::generate(&mut m.rng);
    let n5_cert = cert_of(
        &mut m,
        "op1",
        &n5key,
        "n5",
        (T0, T0 + 300 * DAY),
        None,
        hlc(T0),
    );
    let e2 = m.endorse("op2", &n5_cert, hlc(T0) + 1);
    let e3 = m.endorse("op3", &n5_cert, hlc(T0) + 2);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [&n5_cert, &e2, &e3] {
        insert(&mut t, o);
    }
    let tau = T0 + 5 * DAY;
    let wide = root_revokes(&mut m, op3, e3.oid(), T0 + DAY);
    insert(&mut t, &wide);
    assert!(t.judge(tau, SYNCED).node(&n5key.kid()).is_allied());
    let narrow = root_revokes(&mut m, op3, n3_cert, T0 + 2 * DAY);
    insert(&mut t, &narrow);
    let j = t.judge(tau, SYNCED);
    assert!(!j.node(&n5key.kid()).is_allied());
    assert!(j.node(&m.nodes["n3"].key.kid()).is_allied());
}

// ---------------------------------------------------------------------------
// (h) Minting checks before it takes a position.
// ---------------------------------------------------------------------------

/// Found while writing the key-7 probe: a Revocation over
/// `max_object_bytes` was minted and its chain advanced, then refused by
/// every peer, leaving a gap in its signer's chain for good. Now minting
/// refuses it and the chain stays as it was; a chain set to a Charter's
/// larger `max_object_bytes` takes it.
#[test]
fn minting_refuses_an_oversized_statement_without_taking_a_position() {
    let mut m = Mesh::new(33_022);
    let n3_cert = m.nodes["n3"].cert.oid();
    let subject = m.nodes["n4"].cert.clone();
    let o3 = m.ops.get_mut("op3").unwrap();
    let kid = o3.key.kid();
    // Row 35 (d) caps a Revocation's `evidence` at 16 oids, so a
    // PendingAdmission's message makes the statement over the limit.
    let message = "m".repeat(12 * 1024);
    let before = o3.chain.clone();
    let r = mint::pending_admission(
        &o3.key,
        &mut o3.chain,
        m.mesh,
        &subject,
        T0 + DAY,
        &message,
        hlc(T0),
    );
    assert!(matches!(r, Err(Error::TooLarge { .. })), "{r:?}");
    assert_eq!(o3.chain, before);
    let mut wide = Chain {
        max_object_bytes: 16 * 1024,
        ..o3.chain.clone()
    };
    let ok = mint::pending_admission(
        &o3.key,
        &mut wide,
        m.mesh,
        &subject,
        T0 + DAY,
        &message,
        hlc(T0),
    )
    .unwrap();
    assert_eq!(wide.next, before.next + 1);
    assert!(ok.body().len() > 12 * 1024);
    // So does `evidence` over 16 oids (row 35 (d)): malformed, no position.
    let mut wide_ev = op_revocation(kid, n3_cert, revoke::RETIRED, T0);
    wide_ev.evidence = (0..17u32).map(|k| Oid([k as u8; 32])).collect();
    assert!(matches!(
        mint::revoke_chained(&o3.key, &mut o3.chain, m.mesh, wide_ev, hlc(T0)),
        Err(Error::Malformed(_))
    ));
    assert_eq!(o3.chain, before);
    // A statement that does not parse is refused the same way.
    let mut no_last_good = op_revocation(kid, n3_cert, revoke::RETIRED, T0);
    no_last_good.last_good = None;
    assert!(mint::revoke_chained(&o3.key, &mut o3.chain, m.mesh, no_last_good, hlc(T0)).is_err());
    assert_eq!(o3.chain, before);
}

/// Probe "mint size", from the Architect's look at pull request #25:
/// minting measures the whole encoded object, as a peer's decode does, not
/// only its body. A node Revocation whose body is within
/// `max_object_bytes` but whose whole object is not is refused, and the
/// chain stays as it was.
#[test]
fn probe_minting_measures_the_whole_object() {
    let mut m = Mesh::new(33_045);
    let mesh = m.mesh;
    let subject = m.nodes["n4"].cert.clone();
    let o2 = m.ops.get_mut("op2").unwrap();
    let wide = Chain {
        max_object_bytes: 16 * 1024,
        ..o2.chain.clone()
    };
    // A PendingAdmission's message sets the size (row 35 (d) caps a
    // Revocation's `evidence`).
    let found = (10_000..12_400usize).step_by(8).find_map(|n| {
        let msg = "m".repeat(n);
        let obj = mint::pending_admission(
            &o2.key,
            &mut wide.clone(),
            mesh,
            &subject,
            T0 + 2 * DAY,
            &msg,
            hlc(T0 + DAY),
        )
        .unwrap();
        let whole = obj.encode().len();
        (obj.body().len() <= MAX_OBJECT_BYTES && whole > MAX_OBJECT_BYTES).then_some((msg, whole))
    });
    let (msg, whole) = found.expect("a size between the body and the whole object");
    let before = o2.chain.clone();
    let refused = mint::pending_admission(
        &o2.key,
        &mut o2.chain,
        mesh,
        &subject,
        T0 + 2 * DAY,
        &msg,
        hlc(T0 + DAY),
    );
    assert!(
        matches!(refused, Err(Error::TooLarge { len, limit }) if len == whole && limit == MAX_OBJECT_BYTES),
        "{refused:?}"
    );
    assert_eq!(o2.chain, before);
}

// ---------------------------------------------------------------------------
// The review's smaller findings.
// ---------------------------------------------------------------------------

/// M2's residual: a node's own Revocation that carries chain fields waits
/// for that node's NodeCert, and resolving its signer then always fails.
/// The node's mode-4 bundle reports it for dropping like one whose
/// signature fails, and it goes.
#[test]
fn a_waiting_entry_whose_signer_never_fits_is_dropped() {
    let mut m = Mesh::new(33_023);
    let mut t = m.genesis_trust();
    let stranger = SigningKey::generate(&mut m.rng);
    let o_prime = SigningKey::generate(&mut m.rng);
    let misfit = mint::revoke_chained(
        &stranger,
        &mut Chain::new(),
        m.mesh,
        node_revocation(stranger.kid(), T0),
        hlc(T0),
    )
    .unwrap();
    let flooder = Source::Peer(m.nodes["n3"].key.kid());
    assert_eq!(t.insert_from(misfit, flooder).unwrap(), Inserted::Pending);
    let waiting = t.pending_len();
    let req = mint::join_request(&stranger, &m.mesh, &o_prime.kid(), "s", &mut m.rng);
    let x = mint::node_cert(
        &o_prime,
        &mut Chain::new(),
        m.mesh,
        &req,
        "o",
        3,
        (T0 - DAY, T0 + 100 * DAY),
        None,
        hlc(T0),
    )
    .unwrap();
    // Row 35 (a): the stranger's key is known only from a NodeCert an
    // Endorsement anchors; an unanchored one resolves nothing.
    assert!(t.overlay(std::slice::from_ref(&x)).discard().is_empty());
    let anchor = m.endorse("op1", &x, hlc(T0) + 1);
    let bundle = [x, anchor];
    let ov = t.overlay(&bundle);
    let d = ov.discard();
    assert_eq!(d.len(), 1);
    assert_eq!(t.discard_waiting(&d), 1);
    assert_eq!(t.pending_len(), waiting - 1);
    assert!(t.overlay(&bundle).discard().is_empty());
}

/// A refused bundle that resolves an operator's waiting node Revocation
/// keeps, with the resolving NodeCert, its renewal part from the bundle,
/// which travels with it in key 7: here n4's earlier NodeCert, signed by
/// another operator, with the renewers' endorsements of it.
#[test]
fn a_resolving_renewals_predecessors_are_kept_from_the_bundle() {
    let mut m = Mesh::new(33_024);
    let mesh = m.mesh;
    let n4key = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
    let old = cert_of(
        &mut m,
        "op3",
        &n4key,
        "n4",
        (T0 - 10 * DAY, T0 + 300 * DAY),
        None,
        hlc(T0 - DAY / 2),
    );
    let o1 = m.endorse("op1", &old, hlc(T0 - DAY / 2) + 1);
    let o2 = m.endorse("op2", &old, hlc(T0 - DAY / 2) + 2);
    let renewed = cert_of(
        &mut m,
        "op4",
        &n4key,
        "n4",
        (T0 - DAY, T0 + 300 * DAY),
        Some(old.oid()),
        hlc(T0),
    );
    let r1 = m.endorse("op1", &renewed, hlc(T0) + 1);
    let r2 = m.endorse("op2", &renewed, hlc(T0) + 2);
    let o4 = m.ops.get_mut("op4").unwrap();
    let rev = mint::revoke_chained(
        &o4.key,
        &mut o4.chain,
        mesh,
        node_revocation(n4key.kid(), T0 + DAY),
        hlc(T0 + DAY),
    )
    .unwrap();
    let mut t = m.genesis_trust();
    assert_eq!(t.insert(rev.clone()).unwrap(), Inserted::Pending);
    let bundle = vec![
        renewed.clone(),
        r1.clone(),
        r2.clone(),
        old.clone(),
        o1.clone(),
        o2.clone(),
    ];
    let kept: Vec<Oid> = t
        .overlay(&bundle)
        .resolved_objects()
        .iter()
        .map(SignedObject::oid)
        .collect();
    for o in [&rev, &renewed, &r1, &r2, &old, &o1, &o2] {
        assert!(kept.contains(&o.oid()), "{o:?}");
    }
}

// ---------------------------------------------------------------------------
// The smaller findings of the Architect's second look at pull request #25.
// ---------------------------------------------------------------------------

/// `n` own Revocations of `key`'s operator key by a thief of it, each near
/// the object limit, all naming `last_good`: they agree with an honest
/// Revocation of that `last_good`, so they add no dispute, only bytes.
fn thiefs_revocations(
    m: &Mesh,
    key: &SigningKey,
    chain: &mut Chain,
    last_good: Oid,
    n: u64,
    at_ms: u64,
) -> Vec<SignedObject> {
    let kid = key.kid();
    (0..n * BLOAT)
        .map(|i| {
            let mut r = op_revocation(kid, last_good, revoke::COMPROMISE, T0);
            r.evidence = evidence(i);
            mint::revoke_chained(key, chain, m.mesh, r, hlc(at_ms) + i).unwrap()
        })
        .collect()
}

/// A copy of operator `op`'s key and chain, as a thief of the key holds
/// them.
fn stolen(m: &Mesh, op: &str) -> (SigningKey, Chain) {
    let o = &m.ops[op];
    (SigningKey::from_seed(&o.key.to_seed()), o.chain.clone())
}

/// (c), the required set closed under votes: op1 votes to suspend n4; op3
/// retires its key at n3's NodeCert, and a thief of it votes against n4
/// too (excluded: above that `last_good`), then grows op3's group. n2's
/// own Revocations make a second, smaller group. A kit for n4 relies on
/// op3's group, since op3's vote is in n4's: left out, the joiner would
/// take that vote as undecided, count it toward n4's suspension in the
/// allied rule, and the kit would refuse its own node. So n2's group is
/// the one left out.
#[test]
fn a_kit_relies_on_the_voters_against_what_it_relies_on() {
    let mut m = Mesh::new(33_101);
    let n2 = m.nodes["n2"].key.kid();
    let n4 = m.nodes["n4"].key.kid();
    let n3_cert = m.nodes["n3"].cert.oid();
    let mut full = m.trust(&["n1", "n2", "n3", "n4"]);
    insert(
        &mut full,
        &vote_as(&mut m, "op1", n4, revoke::NODE, hlc(T0 + DAY)),
    );
    insert(&mut full, &retire(&mut m, "op3", n3_cert, T0 + DAY));
    insert(
        &mut full,
        &vote_as(&mut m, "op3", n4, revoke::NODE, hlc(T0 + 2 * DAY)),
    );
    let (k3, mut c3) = stolen(&m, "op3");
    for o in thiefs_revocations(&m, &k3, &mut c3, n3_cert, 25, T0 + 3 * DAY) {
        insert(&mut full, &o);
    }
    for o in self_revocations(&m, "n2", 22) {
        insert(&mut full, &o);
    }
    let tau = T0 + 5 * DAY;
    assert!(full.judge(tau, SYNCED).node(&n4).is_allied());
    let mut kit = m.kit_for("n4", &[]);
    kit.fill_revocations(&full).unwrap();
    assert_eq!(kit.withheld, vec![n2]);
    let n4pk = m.nodes["n4"].key.public_key();
    kit.check(&n4pk, tau, SYNCED)
        .expect("the kit admits its own node");
}

/// (c), the required set closed under an older operator's node
/// Revocation: op3 signed X, a NodeCert of n4 that op1 and op5 endorsed,
/// then revoked n4. op5 then retired its key below its endorsement of X,
/// so X had no quorum at the Revocation's date: it strikes X alone, and n4
/// stays allied by its own NodeCert. A thief grows op5's group. A kit for
/// n4 relies on op5's group (op5 endorsed a NodeCert in n4's group): left
/// out, the joiner would take op5's endorsement as undecided, and the
/// hold-back twin would give op3's Revocation rule K's power and hold n4
/// back. So n2's group is the one left out.
#[test]
fn a_kit_relies_on_the_endorsers_behind_an_older_revocation_of_its_node() {
    let mut m = Mesh::new(33_102);
    let mesh = m.mesh;
    let n2 = m.nodes["n2"].key.kid();
    let (k5, oc5) = new_operator(&mut m, "op5", hlc(T0 - DAY));
    let mut c5 = Chain::new();
    let n1_cert = m.nodes["n1"].cert.clone();
    let lg5 = mint::endorse(&k5, &mut c5, mesh, &n1_cert, 3, hlc(T0 - DAY / 2)).unwrap();
    let n4key = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
    let n4 = n4key.kid();
    let x = cert_of(
        &mut m,
        "op3",
        &n4key,
        "n4",
        (T0 - DAY, T0 + 300 * DAY),
        None,
        hlc(T0 - DAY / 4),
    );
    let x1 = m.endorse("op1", &x, hlc(T0 - DAY / 4) + 1);
    let x5 = mint::endorse(&k5, &mut c5, mesh, &x, 3, hlc(T0 - DAY / 4) + 2).unwrap();
    let o3 = m.ops.get_mut("op3").unwrap();
    let rev = mint::revoke_chained(
        &o3.key,
        &mut o3.chain,
        mesh,
        node_revocation(n4, T0),
        hlc(T0),
    )
    .unwrap();
    let kid5 = k5.kid();
    let end5 = mint::revoke_chained(
        &k5,
        &mut c5,
        mesh,
        op_revocation(kid5, lg5.oid(), revoke::RETIRED, T0 + DAY),
        hlc(T0 + DAY),
    )
    .unwrap();
    let thief = thiefs_revocations(&m, &k5, &mut c5, lg5.oid(), 25, T0 + 2 * DAY);
    m.ops.insert(
        "op5".into(),
        Operator {
            label: "op5".into(),
            key: k5,
            chain: c5,
            cert: Some(oc5),
        },
    );
    let mut full = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [&lg5, &x, &x1, &x5, &rev, &end5].into_iter().chain(&thief) {
        insert(&mut full, o);
    }
    for o in self_revocations(&m, "n2", 22) {
        insert(&mut full, &o);
    }
    let tau = T0 + 5 * DAY;
    assert!(full.judge(tau, SYNCED).node(&n4).is_allied());
    let mut kit = m.kit_for("n4", &[]);
    kit.fill_revocations(&full).unwrap();
    assert_eq!(kit.withheld, vec![n2]);
    kit.check(&n4key.public_key(), tau, SYNCED)
        .expect("the kit admits its own node");
}

/// (c), what the kit carries rather than what its maker holds: the maker
/// never stored n5's NodeCert, which op1 and op2 endorsed. op2 then retired
/// its key at that endorsement, and a thief grew op2's group past n3's.
/// The kit for n5 relies on op2's group all the same, so n3's is the one
/// left out, and the kit admits n5.
#[test]
fn a_kit_relies_on_what_it_carries_that_its_maker_does_not_hold() {
    let mut m = Mesh::new(33_103);
    let n3 = m.nodes["n3"].key.kid();
    m.add_node(
        "n5",
        "op4",
        &["op1", "op2"],
        false,
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0),
    );
    let op2 = m.ops["op2"].key.kid();
    let e2 = m.nodes["n5"]
        .endorsements
        .iter()
        .find(|e| {
            matches!(
                mm_admission::object::Statement::parse((*e).clone(), Some(&m.mesh)),
                Ok(s) if s.header.signer == op2
            )
        })
        .unwrap()
        .oid();
    let mut full = m.trust(&["n1", "n2", "n3", "n4"]);
    assert!(!full.contains(&m.nodes["n5"].cert.oid()));
    insert(&mut full, &retire(&mut m, "op2", e2, T0 + DAY));
    let (k2, mut c2) = stolen(&m, "op2");
    for o in thiefs_revocations(&m, &k2, &mut c2, e2, 25, T0 + 2 * DAY) {
        insert(&mut full, &o);
    }
    for o in self_revocations(&m, "n3", 22) {
        insert(&mut full, &o);
    }
    let mut kit = m.kit_for("n5", &[]);
    kit.fill_revocations(&full).unwrap();
    assert_eq!(kit.withheld, vec![n3]);
    let tau = T0 + 5 * DAY;
    kit.check(&m.nodes["n5"].key.public_key(), tau, SYNCED)
        .expect("the kit admits its own node");
}

/// (c), key 7's bound covers the array as encoded: n2's Revocations and
/// two votes of op1, sized to the byte, bring key 7's items to exactly
/// [`KIT_REVOCATIONS_MAX_BYTES`]. The array's own head would take it past
/// the bound, so a group is left out. From the Architect's probe
/// `observe_key_7_as_encoded_against_its_bound`.
#[test]
fn key_7_counts_its_own_array_head_against_the_bound() {
    let mut m = Mesh::new(33_104);
    let mesh = m.mesh;
    let n1 = m.nodes["n1"].key.kid();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    insert(
        &mut t,
        &vote_as(&mut m, "op1", n1, revoke::NODE, hlc(T0 + DAY)),
    );
    let size = |o: &SignedObject| cbor::encode(&o.embed()).len();
    let mut sum = key7_bytes(&t.revocation_set().objects);
    for (i, o) in self_revocations(&m, "n2", 60).into_iter().enumerate() {
        if sum + size(&o) + 1_000 > KIT_REVOCATIONS_MAX_BYTES - 2_000 {
            break;
        }
        insert(&mut t, &o);
        // n2's NodeCert rides with its first Revocation: re-measure then,
        // and now and again (the array's head grows); between, add the
        // item and a byte of head.
        sum = if i % 64 == 0 {
            key7_bytes(&t.revocation_set().objects)
        } else {
            sum + size(&o) + 1
        };
    }
    let sum = key7_bytes(&t.revocation_set().objects);
    let gap = KIT_REVOCATIONS_MAX_BYTES - sum;
    assert!((2_000..14_000).contains(&gap), "{gap}");
    // Two more votes of op1 (its OperatorCert already travels), their
    // notes sized so the items come to the bound exactly.
    let at = hlc(T0 + 2 * DAY);
    let o1 = m.ops.get_mut("op1").unwrap();
    let vote = |len: usize, chain: &mut Chain| {
        let mut v = suspend(n1, revoke::NODE);
        v.note = "x".repeat(len);
        mint::suspension_vote(&o1.key, chain, mesh, v, at).unwrap()
    };
    let sized = |want: usize, chain: &mut Chain| {
        let base = size(&vote(300, &mut chain.clone()));
        let v = vote(300 + want - base, chain);
        assert_eq!(size(&v), want);
        v
    };
    let mut c1 = o1.chain.clone();
    let a = sized(gap / 2, &mut c1);
    let b = sized(gap - gap / 2, &mut c1);
    insert(&mut t, &a);
    insert(&mut t, &b);
    let set = t.revocation_set();
    let arr = cbor::encode(&Value::Array(
        set.objects.iter().map(SignedObject::embed).collect(),
    ))
    .len();
    assert!(arr <= KIT_REVOCATIONS_MAX_BYTES, "{arr}");
    assert!(!set.withheld.is_empty());
}

/// (c), the whole kit: a kit whose key 7 fits its bound but whose other
/// keys take the whole past 1 MiB is refused at export, keys 7 and 9 left
/// as they were: no joiner decodes it.
#[test]
fn an_export_refuses_a_kit_past_one_mebibyte() {
    use mm_admission::kit::MAX_KIT_BYTES;
    let m = Mesh::new(33_105);
    let mut full = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in self_revocations(&m, "n2", 40) {
        insert(&mut full, &o);
    }
    let mut kit = m.kit_for("n3", &["n1"]);
    kit.fill_revocations(&full).unwrap();
    assert!(kit.withheld.is_empty());
    let len = kit.encode().len();
    assert!(len < MAX_KIT_BYTES);
    let one = kit.contacts[0].clone();
    let per = {
        let mut k = kit.clone();
        k.contacts.push(one.clone());
        k.encode().len() - len
    };
    for _ in 0..=(MAX_KIT_BYTES - len) / per {
        kit.contacts.push(one.clone());
    }
    let before = (kit.revocations.clone(), kit.withheld.clone());
    match kit.fill_revocations(&full) {
        Err(Error::TooLarge { len, limit }) => {
            assert_eq!(limit, MAX_KIT_BYTES);
            assert!(len > MAX_KIT_BYTES);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!((kit.revocations.clone(), kit.withheld.clone()), before);
    assert!(JoinKit::decode(&kit.encode()).is_err());
}

/// A new root key (a Charter at T0+10d) and the new root's Revocation of
/// `op`'s key with `last_good`, just after it.
fn new_root_revokes(m: &mut Mesh, seed: u64, op: Kid, last_good: Oid) -> [SignedObject; 2] {
    let mesh = m.mesh;
    let new_root = ThresholdRoot::dkg(5, 3, &mut SeededRng::new(seed)).unwrap();
    let old = m.root.signer(&[1, 2, 3]).unwrap();
    let c2 = mint::next_charter(
        &old,
        &mut m.root_chain,
        mesh,
        &m.genesis,
        Some(new_root.public_key().to_bytes()),
        None,
        hlc(T0 + 10 * DAY),
    )
    .unwrap();
    let rev = mint::revoke_chained(
        &new_root.signer(&[1, 2, 3]).unwrap(),
        &mut Chain::new(),
        mesh,
        op_revocation(op, last_good, revoke::COMPROMISE, T0 + 10 * DAY),
        hlc(T0 + 10 * DAY) + 1,
    )
    .unwrap();
    [c2, rev]
}

/// (c)/(g), the export's clock: op2 endorsed w above the `last_good` with
/// which it retired its key, and a new root (a Charter at T0+10d) revoked
/// op2 at the same `last_good`, so w is not allied, at any τ. A kit for
/// n3 with contact w carries the root's Revocation alone, since at the end
/// of time it decides. A joiner whose clock lags at T0+2d, before that
/// Charter, reads root Revocations on the whole held Charter chain too, so
/// the root's Revocation decides for it as well, and w is not allied for
/// it either: it was, while it read only the root keys of its τ and so had
/// nothing deciding for op2.
#[test]
fn a_lagging_joiner_reads_the_roots_revocation_its_kit_carries() {
    let mut m = Mesh::new(33_106);
    let op2 = m.ops["op2"].key.kid();
    let n4_by_op2 = m.nodes["n4"].endorsements[1].oid();
    m.add_node(
        "w",
        "op4",
        &["op1", "op2"],
        false,
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0),
    );
    let w = m.nodes["w"].key.kid();
    let own = retire(&mut m, "op2", n4_by_op2, T0 + DAY);
    let [c2, root_rev] = new_root_revokes(&mut m, 331_061, op2, n4_by_op2);
    let mut full = m.trust(&["n1", "n2", "n3", "n4", "w"]);
    for o in [&own, &c2, &root_rev] {
        insert(&mut full, o);
    }
    let lag = T0 + 2 * DAY;
    for tau in [lag, T0 + 20 * DAY] {
        assert!(!full.judge(tau, SYNCED).node(&w).is_allied());
    }
    let mut kit = m.kit_for("n3", &["w"]);
    kit.charter_chain.push(c2.clone());
    kit.fill_revocations(&full).unwrap();
    let has = |o: &SignedObject| kit.revocations.iter().any(|x| x.oid() == o.oid());
    assert!(has(&root_rev) && !has(&own));
    let n3 = m.nodes["n3"].key.public_key();
    kit.check(&n3, lag, SYNCED).unwrap();
    let joined = kit.trust_set().unwrap();
    for clock in every_clock() {
        let st = joined.judge(lag, clock).node(&w);
        assert!(!st.is_allied(), "{clock:?}: {st:?}");
    }
}

/// (b), a node Revocation's own place on the whole chain: v runs under op4
/// (endorsed by op1 and op2); op3 also signed X, a NodeCert of v that op1
/// and op2 endorsed, then revoked v (T0+1d; rule K). A new root (T0+10d)
/// revokes op3 at X, which cuts that Revocation. A node whose clock lags
/// at T0+2d reads the Revocation's place in op3's chain on the whole held
/// Charter chain, as the rest of §6.8's test, and admits v as synced
/// nodes do; it called v revoked.
#[test]
fn a_lagging_node_reads_a_node_revocations_place_on_the_whole_chain() {
    let mut m = Mesh::new(33_107);
    let mesh = m.mesh;
    let op3 = m.ops["op3"].key.kid();
    let vkey = SigningKey::generate(&mut m.rng);
    let v = vkey.kid();
    let own = cert_of(
        &mut m,
        "op4",
        &vkey,
        "v",
        (T0 - DAY, T0 + 300 * DAY),
        None,
        hlc(T0 - DAY / 2),
    );
    let e1 = m.endorse("op1", &own, hlc(T0 - DAY / 2) + 1);
    let e2 = m.endorse("op2", &own, hlc(T0 - DAY / 2) + 2);
    let x = cert_of(
        &mut m,
        "op3",
        &vkey,
        "v",
        (T0 - DAY, T0 + 300 * DAY),
        None,
        hlc(T0),
    );
    let x1 = m.endorse("op1", &x, hlc(T0) + 1);
    let x2 = m.endorse("op2", &x, hlc(T0) + 2);
    let o3 = m.ops.get_mut("op3").unwrap();
    let rev = mint::revoke_chained(
        &o3.key,
        &mut o3.chain,
        mesh,
        node_revocation(v, T0 + DAY),
        hlc(T0 + DAY),
    )
    .unwrap();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [&own, &e1, &e2, &x, &x1, &x2, &rev] {
        insert(&mut t, o);
    }
    let lag = T0 + 2 * DAY;
    assert_eq!(t.judge(lag, SYNCED).node(&v), NodeStatus::Revoked);
    let [c2, root_rev] = new_root_revokes(&mut m, 331_071, op3, x.oid());
    insert(&mut t, &c2);
    insert(&mut t, &root_rev);
    assert!(t.judge(T0 + 20 * DAY, SYNCED).node(&v).is_allied());
    for clock in every_clock() {
        let st = t.judge(lag, clock).node(&v);
        assert!(st.is_allied(), "{clock:?}: {st:?}");
    }
}

/// (g), the run rule: a thief of op3's key forks its chain just below the
/// root's `last_good` with a Revocation of n3, and with one of z, a node
/// whose only NodeCert by op3 the thief signed far above, expired more
/// than a year ago.
/// The root's walk excludes both Revocations, so neither is live, though
/// they sit at positions of the kept run (from n3's NodeCert up to that
/// `last_good`), and neither keeps z's NodeCert as its resolver (f); the
/// honest statements at those positions stay.
#[test]
fn the_run_rule_keeps_no_revocation_the_roots_walk_excludes() {
    let mut m = Mesh::new(33_108);
    let mesh = m.mesh;
    let op3 = m.ops["op3"].key.kid();
    let n3 = m.nodes["n3"].key.kid();
    let n1_cert = m.nodes["n1"].cert.clone();
    let n2_cert = m.nodes["n2"].cert.clone();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let a = m.endorse("op3", &n1_cert, hlc(T0));
    let (k3, fork) = stolen(&m, "op3");
    let b = m.endorse("op3", &n2_cert, hlc(T0) + 1);
    let c = m.endorse("op3", &n1_cert, hlc(T0) + 2);
    let forked = mint::revoke_chained(
        &k3,
        &mut fork.clone(),
        mesh,
        node_revocation(n3, T0),
        hlc(T0) + 3,
    )
    .unwrap();
    // z's NodeCert, high on another fork; then a Revocation of z low.
    let zkey = SigningKey::generate(&mut m.rng);
    let z = zkey.kid();
    let mut high = Chain {
        next: 10,
        ..fork.clone()
    };
    let req = mint::join_request(&zkey, &mesh, &op3, "z", &mut m.rng);
    let z_cert = mint::node_cert(
        &k3,
        &mut high,
        mesh,
        &req,
        "op3",
        3,
        (T0 - 400 * DAY, T0 - 399 * DAY),
        None,
        hlc(T0) + 4,
    )
    .unwrap();
    let z_rev = mint::revoke_chained(
        &k3,
        &mut fork.clone(),
        mesh,
        node_revocation(z, T0),
        hlc(T0) + 5,
    )
    .unwrap();
    for o in [&a, &b, &c, &forked, &z_cert, &z_rev] {
        insert(&mut t, o);
    }
    let root = root_revokes(&mut m, op3, c.oid(), T0 + DAY);
    insert(&mut t, &root);
    let tau = T0 + 5 * DAY;
    for o in [&a, &b, &c] {
        assert!(t.kept_as_link(&o.oid(), tau), "{o:?}");
    }
    for o in [&forked, &z_rev, &z_cert] {
        assert!(!t.kept_as_link(&o.oid(), tau), "{o:?}");
    }
    let p = pruned(&t, &m.genesis, tau);
    assert!(!p.contains(&forked.oid()));
    assert!(p.judge(tau, SYNCED).node(&n3).is_allied());
}

/// (e), settled: endorse quota 1. op5 and op6 endorse a (T0, NodeCert
/// expired at T0+1d), then b (T0+40d), within quota under genesis's 30-day
/// window. A Charter dated T0+380d raises `quota_window` to 90 days. It
/// applies to endorsements dated from it on, so b's, judged under the
/// Charter in force at their own date, still count: b stays allied once it
/// is in force, on a node that pruned at T0+370d too (pruning keeps a's
/// endorsements as quota links all the same, by the fixed 90 days).
/// Before the rule, the raised window re-judged b's endorsements and struck
/// them.
#[test]
fn a_charter_that_raises_the_window_never_re_judges_older_endorsements() {
    let mut m = Mesh::new_with(33_109, vec![(2, Value::Uint(1))]);
    let mesh = m.mesh;
    let (k5, oc5) = new_operator(&mut m, "op5", hlc(T0 - DAY));
    let (k6, oc6) = new_operator(&mut m, "op6", hlc(T0 - DAY) + 1);
    let (mut c5, mut c6) = (Chain::new(), Chain::new());
    let akey = SigningKey::generate(&mut m.rng);
    let bkey = SigningKey::generate(&mut m.rng);
    let na = cert_of(
        &mut m,
        "op4",
        &akey,
        "a",
        (T0 - DAY, T0 + DAY),
        None,
        hlc(T0),
    );
    let ea5 = mint::endorse(&k5, &mut c5, mesh, &na, 3, hlc(T0) + 1).unwrap();
    let ea6 = mint::endorse(&k6, &mut c6, mesh, &na, 3, hlc(T0) + 2).unwrap();
    let nb = cert_of(
        &mut m,
        "op4",
        &bkey,
        "b",
        (T0 + 40 * DAY, T0 + 400 * DAY),
        None,
        hlc(T0 + 40 * DAY),
    );
    let eb5 = mint::endorse(&k5, &mut c5, mesh, &nb, 3, hlc(T0 + 40 * DAY) + 1).unwrap();
    let eb6 = mint::endorse(&k6, &mut c6, mesh, &nb, 3, hlc(T0 + 40 * DAY) + 2).unwrap();
    let c2 = charter_with(&mut m, &[(2, 1), (3, 90 * DAY)], T0 + 380 * DAY);
    let mut t = m.trust(&["n1", "n2", "n3"]);
    for o in [&oc5, &oc6, &na, &ea5, &ea6, &nb, &eb5, &eb6, &c2] {
        insert(&mut t, o);
    }
    let b = bkey.kid();
    assert!(t.judge(T0 + 370 * DAY, SYNCED).node(&b).is_allied());
    let later = T0 + 385 * DAY;
    assert_eq!(t.judge(later, SYNCED).charter(), c2.oid());
    let st = t.judge(later, SYNCED).node(&b);
    assert!(st.is_allied(), "{st:?}");
    let prune_at = T0 + 370 * DAY;
    assert!(!t.kept_as_link(&na.oid(), prune_at));
    assert!(t.kept_as_link(&ea5.oid(), prune_at) && t.kept_as_link(&ea6.oid(), prune_at));
    let p = pruned(&t, &m.genesis, prune_at);
    let st = p.judge(later, SYNCED).node(&b);
    assert!(st.is_allied(), "{st:?}");
}

/// (f), one NodeCert: the story of
/// `a_node_revocation_kept_as_a_link_keeps_its_signers_nodecert`, and a
/// thief of op5's retired key then signs three NodeCerts naming n4, long
/// expired, above op5's `last_good`. Only `moved`, the NodeCert that
/// resolves the Revocation, is kept for it; the thief's are not.
#[test]
fn a_node_revocation_link_keeps_one_nodecert_of_its_node() {
    let mut m = Mesh::new(33_110);
    let mesh = m.mesh;
    let (k5, oc5) = new_operator(&mut m, "op5", hlc(T0 - DAY));
    m.ops.insert(
        "op5".into(),
        Operator {
            label: "op5".into(),
            key: k5,
            chain: Chain::new(),
            cert: Some(oc5.clone()),
        },
    );
    let n4key = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
    let n4 = n4key.kid();
    let moved = cert_of(
        &mut m,
        "op5",
        &n4key,
        "n4",
        (T0 - DAY, T0 + 10 * DAY),
        None,
        hlc(T0),
    );
    let e1 = m.endorse("op1", &moved, hlc(T0) + 1);
    let e2 = m.endorse("op2", &moved, hlc(T0) + 2);
    let fresh = SigningKey::generate(&mut m.rng);
    let keeper = cert_of(
        &mut m,
        "op5",
        &fresh,
        "n6",
        (T0, T0 + 300 * DAY),
        None,
        hlc(T0) + 3,
    );
    // Row 35 (a): a NodeCert lives in its own right, and keeps its
    // signer's run, only while an Endorsement anchors it.
    let anchor = m.endorse("op1", &keeper, hlc(T0) + 10);
    let o5 = m.ops.get_mut("op5").unwrap();
    let rev = mint::revoke_chained(
        &o5.key,
        &mut o5.chain,
        mesh,
        node_revocation(n4, T0),
        hlc(T0) + 4,
    )
    .unwrap();
    let own =
        mint::revoke_self(&n4key, mesh, node_revocation(n4, T0 + DAY), hlc(T0 + DAY)).unwrap();
    let n1_cert = m.nodes["n1"].cert.clone();
    let late = m.endorse("op5", &n1_cert, hlc(T0 + 2 * DAY));
    let end = retire(&mut m, "op5", late.oid(), T0 + 3 * DAY);
    let thiefs: Vec<SignedObject> = (0..3)
        .map(|i| {
            cert_of(
                &mut m,
                "op5",
                &n4key,
                "n4",
                (T0 - 10 * DAY, T0 - 9 * DAY),
                None,
                hlc(T0 + 4 * DAY) + i,
            )
        })
        .collect();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [&moved, &e1, &e2, &keeper, &anchor, &rev, &own, &late, &end]
        .into_iter()
        .chain(&thiefs)
    {
        insert(&mut t, o);
    }
    let tau = T0 + 400 * DAY;
    assert!(t.kept_as_link(&rev.oid(), tau));
    assert!(t.kept_as_link(&moved.oid(), tau));
    for o in &thiefs {
        assert!(!t.kept_as_link(&o.oid(), tau), "{o:?}");
    }
    let p = pruned(&t, &m.genesis, tau);
    assert!(p.contains(&rev.oid()), "the Revocation verifies");
    assert!(p.missing_links(tau).is_empty());
    assert_eq!(p.judge(tau, SYNCED).node(&n4), NodeStatus::Revoked);
}

/// Key 9 and `operator_certified`: a kit leaves out op2's group (retired,
/// grown by a thief) and names op2. Until its first trust sync ends, the
/// joiner cannot tell that op2's key is revoked, so it does not take op2
/// as certified for anything new; op1 still is.
#[test]
fn an_operator_named_in_key_9_is_not_certified_for_anything_new() {
    let mut m = Mesh::new(33_111);
    let op1 = m.ops["op1"].key.kid();
    let op2 = m.ops["op2"].key.kid();
    let n2_cert = m.nodes["n2"].cert.oid();
    let mut full = m.trust(&["n1", "n2", "n3", "n4"]);
    insert(&mut full, &retire(&mut m, "op2", n2_cert, T0 + DAY));
    for o in bloat(&mut m, "op2", 60, T0 + 2 * DAY) {
        insert(&mut full, &o);
    }
    let tau = T0 + 5 * DAY;
    assert!(
        !full
            .judge(tau, SYNCED)
            .operator_certified(&op2, rights::ENDORSE)
    );
    let mut kit = m.kit_for("n3", &[]);
    kit.fill_revocations(&full).unwrap();
    assert_eq!(kit.withheld, vec![op2]);
    let joined = kit.trust_set().unwrap();
    let j = joined.judge(tau, SYNCED);
    assert!(!j.operator_certified(&op2, rights::ENDORSE));
    assert!(j.operator_certified(&op1, rights::ENDORSE));
}

/// (b), the root keys of §6.8's test: X, op3's NodeCert of v, is endorsed
/// only by a new root key (a Charter at T0+10d; its endorsement at
/// T0+11d), and op3 revokes v at T0+12d: rule K, v is revoked. A node
/// whose clock lags at T0+2d judges that Revocation as of its date with
/// the root keys of the whole held Charter chain, so the new root's
/// endorsement counts there too, and it calls v revoked as synced nodes
/// do. The Architect's revert on #25 (the τ root's keys in that test) was
/// caught by the lagging gate's probe; since root Revocations are read on
/// the whole chain everywhere, this test catches it.
#[test]
fn a_lagging_node_reads_the_root_keys_of_its_68_test_on_the_whole_chain() {
    let mut m = Mesh::new(33_112);
    let mesh = m.mesh;
    let vkey = SigningKey::generate(&mut m.rng);
    let v = vkey.kid();
    let own = cert_of(
        &mut m,
        "op4",
        &vkey,
        "v",
        (T0 - DAY, T0 + 300 * DAY),
        None,
        hlc(T0 - DAY / 2),
    );
    let e1 = m.endorse("op1", &own, hlc(T0 - DAY / 2) + 1);
    let e2 = m.endorse("op2", &own, hlc(T0 - DAY / 2) + 2);
    let x = cert_of(
        &mut m,
        "op3",
        &vkey,
        "v",
        (T0 - DAY, T0 + 300 * DAY),
        None,
        hlc(T0),
    );
    let new_root = ThresholdRoot::dkg(5, 3, &mut SeededRng::new(331_121)).unwrap();
    let old = m.root.signer(&[1, 2, 3]).unwrap();
    let c2 = mint::next_charter(
        &old,
        &mut m.root_chain,
        mesh,
        &m.genesis,
        Some(new_root.public_key().to_bytes()),
        None,
        hlc(T0 + 10 * DAY),
    )
    .unwrap();
    let by_new_root = mint::endorse(
        &new_root.signer(&[1, 2, 3]).unwrap(),
        &mut Chain::new(),
        mesh,
        &x,
        0,
        hlc(T0 + 11 * DAY),
    )
    .unwrap();
    let o3 = m.ops.get_mut("op3").unwrap();
    let rev = mint::revoke_chained(
        &o3.key,
        &mut o3.chain,
        mesh,
        node_revocation(v, T0 + 12 * DAY),
        hlc(T0 + 12 * DAY),
    )
    .unwrap();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [&own, &e1, &e2, &x, &c2, &by_new_root, &rev] {
        insert(&mut t, o);
    }
    assert_eq!(t.judge(T0 + 20 * DAY, SYNCED).node(&v), NodeStatus::Revoked);
    for clock in every_clock() {
        let st = t.judge(T0 + 2 * DAY, clock).node(&v);
        assert_eq!(st, NodeStatus::Revoked, "{clock:?}");
    }
}

/// (g), a link of a longer root walk: op3 retired its key at n3's NodeCert
/// (`cseq` 2), then signed one more statement (3). The root revokes op3
/// twice, at that statement and at n3's NodeCert. The shorter walk proves
/// the own Revocation at 2 off, but the longer one passes through it: it
/// stays as a link, so after pruning the longer walk still reaches n3's
/// NodeCert, and n3 stays allied. From the review of pull request #30.
#[test]
fn a_revocation_on_a_longer_root_walk_stays_as_its_link() {
    let mut m = Mesh::new(33_113);
    let op3 = m.ops["op3"].key.kid();
    let n3 = m.nodes["n3"].key.kid();
    let n3_cert = m.nodes["n3"].cert.oid();
    let n1_cert = m.nodes["n1"].cert.clone();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let own = retire(&mut m, "op3", n3_cert, T0);
    let after = m.endorse("op3", &n1_cert, hlc(T0 + DAY));
    for o in [&own, &after] {
        insert(&mut t, o);
    }
    insert(
        &mut t,
        &root_revokes(&mut m, op3, after.oid(), T0 + 2 * DAY),
    );
    insert(&mut t, &root_revokes(&mut m, op3, n3_cert, T0 + 3 * DAY));
    let tau = T0 + 5 * DAY;
    assert!(t.judge(tau, SYNCED).node(&n3).is_allied());
    assert!(t.kept_as_link(&own.oid(), tau));
    let p = pruned(&t, &m.genesis, tau);
    assert!(p.contains(&own.oid()));
    let st = p.judge(tau, SYNCED).node(&n3);
    assert!(st.is_allied(), "{st:?}");
}

// ---------------------------------------------------------------------------
// Row 33 (e) settled and the smaller findings of the Architect's look at
// pull request #30: the quota of the Charter in force at an endorsement's
// own date, `quota_window` at most 90 days and the fixed keep bound, a
// start file that reads every kit that fits, and the keep rule's choice of
// NodeCert. Each test fails with its rule reverted.
// ---------------------------------------------------------------------------

/// The root signs the Charter after genesis at `at_ms`, with genesis's
/// parameters and `set` (number, value) over them.
fn charter_with(m: &mut Mesh, set: &[(u64, u64)], at_ms: u64) -> SignedObject {
    let mut params: Vec<(u64, Value)> = m.charter.params.clone();
    params.retain(|(k, _)| set.iter().all(|(n, _)| n != k));
    params.extend(set.iter().map(|(k, v)| (*k, Value::Uint(*v))));
    params.sort_by_key(|(k, _)| *k);
    let signer = m.root.signer(&[1, 2, 3]).unwrap();
    let at = hlc(at_ms).max(m.root_chain.last_hlc);
    mint::next_charter(
        &signer,
        &mut m.root_chain,
        m.mesh,
        &m.genesis,
        None,
        Some(params),
        at,
    )
    .unwrap()
}

/// Two new operators, op5 and op6, each with its own chain.
fn two_endorsers(m: &mut Mesh) -> [(SigningKey, Chain, SignedObject); 2] {
    let (k5, oc5) = new_operator(m, "op5", hlc(T0 - DAY));
    let (k6, oc6) = new_operator(m, "op6", hlc(T0 - DAY) + 1);
    [(k5, Chain::new(), oc5), (k6, Chain::new(), oc6)]
}

/// A NodeCert of a fresh node by op4, valid over `validity`, endorsed by
/// both `ends` at `at_ms`: (its key, the NodeCert, the two endorsements).
fn endorsed_node(
    m: &mut Mesh,
    ends: &mut [(SigningKey, Chain, SignedObject); 2],
    name: &str,
    validity: (u64, u64),
    at_ms: u64,
) -> (SigningKey, [SignedObject; 3]) {
    let key = SigningKey::generate(&mut m.rng);
    let cert = cert_of(m, "op4", &key, name, validity, None, hlc(at_ms));
    let mesh = m.mesh;
    let [(k5, c5, _), (k6, c6, _)] = ends;
    let e5 = mint::endorse(k5, c5, mesh, &cert, 3, hlc(at_ms) + 1).unwrap();
    let e6 = mint::endorse(k6, c6, mesh, &cert, 3, hlc(at_ms) + 2).unwrap();
    (key, [cert, e5, e6])
}

/// §6.6 rule 3: endorse quota 1 in genesis. op5 and op6 endorse a (T0),
/// then b (T0+10d): b's endorsements are over quota. A Charter dated
/// T0+20d raises `endorse_quota` to 5. It does not revive b's endorsements,
/// made under the quota of 1 in force then; c's, dated T0+25d, are judged
/// under the new quota and count.
#[test]
fn an_endorsements_quota_is_the_charter_in_force_at_its_own_date() {
    let mut m = Mesh::new_with(33_120, vec![(2, Value::Uint(1))]);
    let mut ends = two_endorsers(&mut m);
    let span = (T0 - DAY, T0 + 300 * DAY);
    let (akey, a) = endorsed_node(&mut m, &mut ends, "a", span, T0);
    let (bkey, b) = endorsed_node(&mut m, &mut ends, "b", span, T0 + 10 * DAY);
    let c2 = charter_with(&mut m, &[(2, 5)], T0 + 20 * DAY);
    let (ckey, c) = endorsed_node(&mut m, &mut ends, "c", span, T0 + 25 * DAY);
    let mut t = m.trust(&["n1", "n2", "n3"]);
    for o in ends.iter().map(|(_, _, oc)| oc).chain(&a).chain(&b) {
        insert(&mut t, o);
    }
    let before = t.judge(T0 + 15 * DAY, SYNCED);
    assert!(before.node(&akey.kid()).is_allied());
    assert!(!before.node(&bkey.kid()).is_allied());
    for o in std::iter::once(&c2).chain(&c) {
        insert(&mut t, o);
    }
    let tau = T0 + 30 * DAY;
    let j = t.judge(tau, SYNCED);
    assert_eq!(j.charter(), c2.oid());
    assert_eq!(j.params().endorse_quota, 5);
    assert!(j.node(&akey.kid()).is_allied());
    let st = j.node(&bkey.kid());
    assert!(!st.is_allied(), "a later Charter revived b: {st:?}");
    let st = j.node(&ckey.kid());
    assert!(st.is_allied(), "c is judged under the new quota: {st:?}");
    // A node whose clock lags behind c2 judges b the same way.
    let st = t
        .judge(T0 + 12 * DAY, ClockState::Unsynced)
        .node(&bkey.kid());
    assert!(!st.is_allied(), "{st:?}");
}

/// §6.6 rule 3 across a root-key change: endorse quota 1 in genesis. The
/// root key A hands over to B in c2, dated T0+20d; B's first Charter c3,
/// raising `endorse_quota` to 5, is dated T0+5d (a new key's chain starts
/// afresh, so only the root's tool stops its `hlc` falling below A's
/// last; c3 is signed here as a key used outside that tool could sign
/// it). Since the look at pull request #32 a Charter takes force at its
/// own date or when the one before it did, whichever is later, so c3
/// takes force with c2 at T0+20d: b's endorsements (T0+10d) are judged
/// under genesis and are over quota, as they were before c2 and c3
/// arrived, and d's (T0+21d) under c3 and count. Before that settlement
/// the lookup read c3 by its own date and admitted b.
#[test]
fn the_quota_lookup_follows_the_chain_across_a_root_key_change() {
    let mut m = Mesh::new_with(33_125, vec![(2, Value::Uint(1))]);
    let mut ends = two_endorsers(&mut m);
    let span = (T0 - DAY, T0 + 300 * DAY);
    let (akey, a) = endorsed_node(&mut m, &mut ends, "a", span, T0);
    let (bkey, b) = endorsed_node(&mut m, &mut ends, "b", span, T0 + 10 * DAY);
    let (dkey, d) = endorsed_node(&mut m, &mut ends, "d", span, T0 + 21 * DAY);
    let (c2, c3) = handover(&mut m, &[(2, 5)], T0 + 20 * DAY, T0 + 5 * DAY);
    let mut t = m.trust(&["n1", "n2", "n3"]);
    for o in ends.iter().map(|(_, _, oc)| oc).chain(&a).chain(&b) {
        insert(&mut t, o);
    }
    assert!(!t.judge(T0 + 30 * DAY, SYNCED).node(&bkey.kid()).is_allied());
    insert(&mut t, &c2);
    insert(&mut t, &c3);
    for o in &d {
        insert(&mut t, o);
    }
    let j = t.judge(T0 + 30 * DAY, SYNCED);
    assert_eq!(j.charter(), c3.oid());
    assert_eq!(j.params().endorse_quota, 5);
    assert!(j.node(&akey.kid()).is_allied());
    let st = j.node(&bkey.kid());
    assert!(
        !st.is_allied(),
        "b judged under c3 before it took force: {st:?}"
    );
    let st = j.node(&dkey.kid());
    assert!(st.is_allied(), "d is judged under c3: {st:?}");
    // The Architect's probe: a node at T0+12d, whose own walk has not
    // reached c2, judges b under genesis too, as its walk does.
    let j = t.judge(T0 + 12 * DAY, SYNCED);
    assert_eq!(
        j.charter(),
        m.genesis.oid(),
        "the walk at τ stops before c2"
    );
    assert_eq!(j.params().endorse_quota, 1);
    let st = j.node(&bkey.kid());
    assert!(
        !st.is_allied(),
        "judged under c3, ahead of the walk: {st:?}"
    );
}

/// A signer that counts the signatures it makes.
struct Counting<'a>(&'a dyn Signer, std::cell::Cell<usize>);

impl Signer for Counting<'_> {
    fn public_key(&self) -> mm_admission::sig::PublicKey {
        self.0.public_key()
    }

    fn sign_bytes(&self, msg: &[u8]) -> [u8; 64] {
        self.1.set(self.1.get() + 1);
        self.0.sign_bytes(msg)
    }

    fn try_sign(&self, msg: &[u8]) -> mm_admission::Result<[u8; 64]> {
        self.1.set(self.1.get() + 1);
        self.0.try_sign(msg)
    }
}

/// §16.1 parameter 3: a Charter whose `quota_window` is over 90 days is
/// invalid. The root's tool refuses to sign one, genesis or later, and
/// leaves its chain as it was, before any signing round; a node refuses
/// one signed without that
/// check, and so does a trust set founded on such a genesis. 90 days is
/// allowed.
#[test]
fn a_charter_with_a_quota_window_over_90_days_is_refused() {
    use mm_admission::mint::CharterSpec;
    use mm_admission::params::MAX_QUOTA_WINDOW;
    assert_eq!(MAX_QUOTA_WINDOW, 90 * DAY);
    let mut m = Mesh::new(33_121);
    let mut t = m.trust(&["n1", "n2", "n3"]);
    let root = m.root.signer(&[1, 2, 3]).unwrap();
    let signer = Counting(&root, std::cell::Cell::new(0));
    let before = m.root_chain.clone();
    let mut params = m.charter.params.clone();
    params.retain(|(k, _)| *k != 3);
    params.push((3, Value::Uint(MAX_QUOTA_WINDOW + 1)));
    params.sort_by_key(|(k, _)| *k);
    let r = mint::next_charter(
        &signer,
        &mut m.root_chain,
        m.mesh,
        &m.genesis,
        None,
        Some(params.clone()),
        hlc(T0),
    );
    assert!(matches!(r, Err(Error::Invalid(_))), "{r:?}");
    assert_eq!(m.root_chain, before, "the refused Charter took no position");
    assert_eq!(signer.1.get(), 0, "the stewards signed nothing");
    // Signed without the tool's check: every node refuses it.
    let mut forged = m.charter.clone();
    forged.version += 1;
    forged.prev = Some(m.genesis.oid());
    forged.params = params.clone();
    let mut chain = m.root_chain.clone();
    let bad = sign_unchecked(&signer, &mut chain, m.mesh, hlc(T0), Body::Charter(forged));
    let r = t.insert(bad.clone());
    assert!(matches!(r, Err(Error::Invalid(_))), "{r:?}");
    assert!(!t.contains(&bad.oid()));
    // A genesis Charter likewise.
    let spec = CharterSpec {
        name: "too wide".into(),
        stewards: m.charter.stewards.clone(),
        threshold: m.charter.threshold,
        params: params.clone(),
    };
    let r = mint::genesis_charter(&signer, &mut Chain::new(), &spec, hlc(T0));
    assert!(matches!(r, Err(Error::Invalid(_))), "{r:?}");
    assert_eq!(signer.1.get(), 1, "only the forged Charter was signed");
    let mut wide = m.charter.clone();
    wide.params = params;
    let g = sign_unchecked(
        &signer,
        &mut Chain::new(),
        mm_admission::ids::MeshId::default(),
        hlc(T0),
        Body::Charter(wide),
    );
    assert!(TrustSet::new(g).is_err());
    // 90 days exactly is a valid Charter.
    let c2 = charter_with(&mut m, &[(3, MAX_QUOTA_WINDOW)], T0);
    insert(&mut t, &c2);
}

/// §9.1, the fixed keep bound: endorse quota 1. op5 and op6 endorse a (T0,
/// NodeCert expired at T0+1d). The root then raises `quota_window` to 90
/// days (T0+50d), and op5 and op6 endorse b (T0+60d): under that Charter
/// a's endorsements fall in b's window, and b is over quota. A node that
/// pruned at T0+370d before that Charter reached it, holding only
/// Charters with a 30-day window, still kept a's endorsements as quota
/// links, so once the Charter arrives it judges b as a node that pruned
/// nothing does.
#[test]
fn pruning_keeps_quota_links_for_a_charter_that_arrives_later() {
    let mut m = Mesh::new_with(33_122, vec![(2, Value::Uint(1))]);
    let mut ends = two_endorsers(&mut m);
    let (_, a) = endorsed_node(&mut m, &mut ends, "a", (T0 - DAY, T0 + DAY), T0);
    let c2 = charter_with(&mut m, &[(3, 90 * DAY)], T0 + 50 * DAY);
    let (bkey, b) = endorsed_node(
        &mut m,
        &mut ends,
        "b",
        (T0 + 60 * DAY, T0 + 400 * DAY),
        T0 + 60 * DAY,
    );
    let mut t = m.trust(&["n1", "n2", "n3"]);
    for o in ends.iter().map(|(_, _, oc)| oc).chain(&a).chain(&b) {
        insert(&mut t, o);
    }
    let later = T0 + 385 * DAY;
    let mut whole = t.clone();
    insert(&mut whole, &c2);
    let st = whole.judge(later, SYNCED).node(&bkey.kid());
    assert!(!st.is_allied(), "{st:?}");
    // Without c2, b's endorsements are within genesis's 30-day window.
    assert!(t.judge(later, SYNCED).node(&bkey.kid()).is_allied());
    let prune_at = T0 + 370 * DAY;
    assert!(!t.kept_as_link(&a[0].oid(), prune_at));
    assert!(t.kept_as_link(&a[1].oid(), prune_at) && t.kept_as_link(&a[2].oid(), prune_at));
    let mut p = pruned(&t, &m.genesis, prune_at);
    assert!(!p.contains(&a[0].oid()));
    insert(&mut p, &c2);
    let st = p.judge(later, SYNCED).node(&bkey.kid());
    assert!(!st.is_allied(), "pruning freed quota: {st:?}");
    // Past 90 days after b's endorsements, a's go.
    assert!(!t.kept_as_link(&a[1].oid(), T0 + 800 * DAY));
}

/// Grows `kit` by copies of its first contact while `fill_revocations`
/// still accepts it: the largest kit an export makes of it.
fn kit_at_the_limit(kit: &mut JoinKit, full: &TrustSet) {
    let one = kit.contacts[0].clone();
    let step = cbor::encode(&Value::map([
        (0, one.node_cert.embed()),
        (1, one.node_keys.embed()),
        (
            2,
            one.peer_record.as_ref().map_or(Value::Null, |r| r.embed()),
        ),
    ]))
    .len();
    // Jump to just under the limit, then go one contact at a time.
    let room = mm_admission::kit::MAX_KIT_BYTES.saturating_sub(kit.encode().len() + 4 * step);
    let n = room / step;
    kit.contacts.extend(std::iter::repeat_n(one.clone(), n));
    kit.fill_revocations(full).unwrap();
    loop {
        let mut k = kit.clone();
        k.contacts.push(one.clone());
        if k.fill_revocations(full).is_err() {
            break;
        }
        *kit = k;
    }
}

/// Row 33 (c), the start file: a kit that the export accepts, within a few
/// hundred bytes of 1 MiB, starts its node: the bootstrap that carries it
/// with the node's secrets and NodeKeys, over 1 MiB in all, decodes. The
/// kit inside is still read under the kit's own limit, and a bootstrap past
/// its own limit is refused.
#[test]
fn a_start_file_reads_every_kit_that_fits() {
    use mm_admission::NodeBootstrap;
    use mm_admission::kit::{MAX_BOOTSTRAP_BYTES, MAX_KIT_BYTES};
    use zeroize::Zeroizing;
    let m = Mesh::new(33_123);
    let full = m.trust(&["n1", "n2", "n3", "n4"]);
    let mut kit = m.kit_for("n3", &["n1"]);
    kit_at_the_limit(&mut kit, &full);
    let klen = kit.encode().len();
    assert!(
        klen <= MAX_KIT_BYTES && klen + 2048 > MAX_KIT_BYTES,
        "{klen}"
    );
    let one = kit.contacts[0].clone();
    let boot = |kit: JoinKit, name: String| NodeBootstrap {
        name,
        identity_seed: Zeroizing::new([7u8; 32]),
        handshake_epoch: u64::MAX,
        handshake_seed: Zeroizing::new([9u8; 32]),
        kit,
        node_keys: one.node_keys.clone(),
    };
    let b = boot(kit.clone(), "n".repeat(32));
    let bytes = b.encode();
    assert!(
        bytes.len() > MAX_KIT_BYTES,
        "the test needs a start file over 1 MiB"
    );
    let back = NodeBootstrap::decode(&bytes).unwrap();
    assert_eq!(back.kit, kit);
    assert_eq!(back.node_keys, one.node_keys);
    // A kit past its own limit, inside a start file that fits.
    let mut big = kit.clone();
    big.contacts.push(one.clone());
    assert!(big.encode().len() > MAX_KIT_BYTES);
    let bytes = boot(big, "n3".into()).encode();
    assert!(bytes.len() <= MAX_BOOTSTRAP_BYTES);
    let r = NodeBootstrap::decode(&bytes);
    assert!(
        matches!(r, Err(Error::Cbor(cbor::CborError::TooLarge { len, limit })) if len > limit && limit == MAX_KIT_BYTES),
        "{r:?}"
    );
    // A start file past its own limit.
    let bytes = boot(kit, "n".repeat(MAX_BOOTSTRAP_BYTES)).encode();
    let r = NodeBootstrap::decode(&bytes);
    assert!(
        matches!(r, Err(Error::Cbor(cbor::CborError::TooLarge { limit, .. })) if limit == MAX_BOOTSTRAP_BYTES),
        "{r:?}"
    );
}

/// Row 33 (f), which NodeCert: op5's chain holds, in order, x (a NodeCert
/// of another node, cseq 1), `moved` and `moved2` (NodeCerts of n4, long
/// expired), `keeper`, its Revocation of n4, and `late`; op5 retires with
/// `last_good` = `late`. A thief of op5's key signs a NodeCert of n4 at
/// cseq 1, a fork below the walk: excluded. Of the three NodeCerts that
/// resolve the kept Revocation, the keep rule keeps `moved`, the lowest
/// that the chain does not exclude: not the thief's, lower still, nor
/// `moved2` alone, which would leave `moved` to be pruned.
#[test]
fn a_node_revocation_link_keeps_the_lowest_nodecert_its_chain_does_not_exclude() {
    let mut m = Mesh::new(33_124);
    let mesh = m.mesh;
    let (k5, oc5) = new_operator(&mut m, "op5", hlc(T0 - DAY));
    let thief_key = SigningKey::from_seed(&k5.to_seed());
    m.ops.insert(
        "op5".into(),
        Operator {
            label: "op5".into(),
            key: k5,
            chain: Chain::new(),
            cert: Some(oc5.clone()),
        },
    );
    let n4key = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
    let n4 = n4key.kid();
    let expired = (T0 - DAY, T0 + 10 * DAY);
    let other = SigningKey::generate(&mut m.rng);
    let x = cert_of(&mut m, "op5", &other, "n7", expired, None, hlc(T0) - 10);
    let moved = cert_of(&mut m, "op5", &n4key, "n4", expired, None, hlc(T0));
    let e1 = m.endorse("op1", &moved, hlc(T0) + 1);
    let e2 = m.endorse("op2", &moved, hlc(T0) + 2);
    let moved2 = cert_of(&mut m, "op5", &n4key, "n4", expired, None, hlc(T0) + 3);
    let fresh = SigningKey::generate(&mut m.rng);
    let keeper = cert_of(
        &mut m,
        "op5",
        &fresh,
        "n6",
        (T0, T0 + 300 * DAY),
        None,
        hlc(T0) + 4,
    );
    // Row 35 (a): a NodeCert lives in its own right, and keeps its
    // signer's run, only while an Endorsement anchors it.
    let anchor = m.endorse("op1", &keeper, hlc(T0) + 10);
    let o5 = m.ops.get_mut("op5").unwrap();
    let rev = mint::revoke_chained(
        &o5.key,
        &mut o5.chain,
        mesh,
        node_revocation(n4, T0),
        hlc(T0) + 5,
    )
    .unwrap();
    let own =
        mint::revoke_self(&n4key, mesh, node_revocation(n4, T0 + DAY), hlc(T0 + DAY)).unwrap();
    let n1_cert = m.nodes["n1"].cert.clone();
    let late = m.endorse("op5", &n1_cert, hlc(T0 + 2 * DAY));
    let end = retire(&mut m, "op5", late.oid(), T0 + 3 * DAY);
    // The thief's fork at cseq 1.
    let mut tc = Chain::new();
    let req = mint::join_request(&n4key, &mesh, &thief_key.kid(), "n4", &mut m.rng);
    let thiefs = mint::node_cert(
        &thief_key,
        &mut tc,
        mesh,
        &req,
        "op5",
        3,
        expired,
        None,
        hlc(T0 + 4 * DAY),
    )
    .unwrap();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [
        &x, &moved, &e1, &e2, &moved2, &keeper, &anchor, &rev, &own, &late, &end, &thiefs,
    ] {
        insert(&mut t, o);
    }
    let tau = T0 + 400 * DAY;
    assert!(t.kept_as_link(&rev.oid(), tau));
    assert!(t.kept_as_link(&moved.oid(), tau), "the lowest not excluded");
    // `moved2` stays too, as a link of the run above `moved`.
    assert!(t.kept_as_link(&moved2.oid(), tau));
    assert!(
        !t.kept_as_link(&thiefs.oid(), tau),
        "the thief's is excluded"
    );
    let p = pruned(&t, &m.genesis, tau);
    assert!(p.contains(&rev.oid()), "the Revocation verifies");
    assert!(p.missing_links(tau).is_empty());
    assert_eq!(p.judge(tau, SYNCED).node(&n4), NodeStatus::Revoked);
}

// ---------------------------------------------------------------------------
// Row 33, settled after the look at pull request #32: a Charter takes force
// at its own `hlc` or when the Charter before it on the chain took force,
// whichever is later, and every lookup by date reads it so; the root's tool
// dates a Charter no earlier than the one it follows. With the two edges
// that look found untested.
// ---------------------------------------------------------------------------

/// The root hands over to a new key in c2, dated `c2_at` (ms); the new
/// key's first Charter c3, with c2's parameters and `set` (number, value)
/// over them, is dated `c3_at`. The root's tool refuses a c3 dated before
/// c2, so c3 is signed here without that check, as a key used outside the
/// tool could sign it: (c2, c3).
fn handover(
    m: &mut Mesh,
    set: &[(u64, u64)],
    c2_at: u64,
    c3_at: u64,
) -> (SignedObject, SignedObject) {
    let new_root = SigningKey::generate(&mut m.rng);
    let signer = m.root.signer(&[1, 2, 3]).unwrap();
    let at = hlc(c2_at).max(m.root_chain.last_hlc);
    let c2 = mint::next_charter(
        &signer,
        &mut m.root_chain,
        m.mesh,
        &m.genesis,
        Some(new_root.public_key().to_bytes()),
        None,
        at,
    )
    .unwrap();
    let Body::Charter(ch2) = mm_admission::object::Statement::parse(c2.clone(), Some(&m.mesh))
        .unwrap()
        .body
    else {
        unreachable!()
    };
    let mut ch3 = ch2.clone();
    ch3.version += 1;
    ch3.prev = Some(c2.oid());
    ch3.params.retain(|(k, _)| set.iter().all(|(n, _)| n != k));
    ch3.params
        .extend(set.iter().map(|(k, v)| (*k, Value::Uint(*v))));
    ch3.params.sort_by_key(|(k, _)| *k);
    let c3 = sign_unchecked(
        &new_root,
        &mut Chain::new(),
        m.mesh,
        hlc(c3_at),
        Body::Charter(ch3),
    );
    (c2, c3)
}

fn charter_hlc(m: &Mesh, c: &SignedObject) -> u64 {
    mm_admission::object::Statement::parse(c.clone(), Some(&m.mesh))
        .unwrap()
        .header
        .hlc
}

/// The root's tool refuses a Charter dated before the one it follows, also
/// a new root key's first Charter, whose own chain starts afresh: before
/// any signing round, leaving that chain as it was. One dated exactly at
/// it is signed. It also refuses a `prev` that is not a Charter, or is
/// another mesh's genesis.
#[test]
fn the_roots_tool_refuses_a_charter_dated_before_the_one_it_follows() {
    let mut m = Mesh::new(33_130);
    let new_root = SigningKey::generate(&mut m.rng);
    let signer = m.root.signer(&[1, 2, 3]).unwrap();
    let c2 = mint::next_charter(
        &signer,
        &mut m.root_chain,
        m.mesh,
        &m.genesis,
        Some(new_root.public_key().to_bytes()),
        None,
        hlc(T0 + 20 * DAY),
    )
    .unwrap();
    let at = charter_hlc(&m, &c2);
    let counting = Counting(&new_root, std::cell::Cell::new(0));
    let mut chain = Chain::new();
    let r = mint::next_charter(&counting, &mut chain, m.mesh, &c2, None, None, at - 1);
    assert!(matches!(r, Err(Error::Invalid(_))), "{r:?}");
    assert_eq!(chain, Chain::new(), "the refused Charter took no position");
    assert_eq!(counting.1.get(), 0, "the stewards signed nothing");
    let r = mint::next_charter(
        &counting,
        &mut chain,
        m.mesh,
        &c2,
        None,
        None,
        hlc(T0 + 5 * DAY),
    );
    assert!(matches!(r, Err(Error::Invalid(_))), "{r:?}");
    assert_eq!(counting.1.get(), 0);
    // Exactly at c2's date: signed, and every node takes it.
    let c3 = mint::next_charter(&counting, &mut chain, m.mesh, &c2, None, None, at).unwrap();
    let mut t = m.trust(&["n1"]);
    insert(&mut t, &c2);
    insert(&mut t, &c3);
    assert_eq!(t.judge(T0 + 30 * DAY, SYNCED).charter(), c3.oid());
    // A `prev` that is not a Charter.
    let oc = m.op_certs().into_iter().next().unwrap();
    let before = chain.clone();
    let r = mint::next_charter(&counting, &mut chain, m.mesh, &oc, None, None, at + 1);
    assert!(matches!(r, Err(Error::Invalid(_))), "{r:?}");
    assert_eq!(chain, before);
    // Another mesh's genesis Charter.
    let other = Mesh::new(33_139);
    let r = mint::next_charter(
        &counting,
        &mut chain,
        m.mesh,
        &other.genesis,
        None,
        None,
        at + 1,
    );
    assert!(matches!(r, Err(Error::Invalid(_))), "{r:?}");
    assert_eq!(chain, before);
    assert_eq!(counting.1.get(), 1, "only c3 was signed");
}

/// The root's tool refuses to sign a next Charter with a key that the
/// Charter before it does not name, before any signing round and leaving
/// the chain as it was: a stranger's key after genesis, and the old root
/// key after a handover has named a new one. Every node refuses such a
/// Charter ("Charter not signed by the previous root key"), so the tool
/// refuses it too (from the Architect's look at pull request #34).
#[test]
fn the_roots_tool_refuses_a_key_the_charter_before_does_not_name() {
    let mut m = Mesh::new(33_140);
    // A stranger's key after genesis.
    let stranger = SigningKey::generate(&mut m.rng);
    let counting = Counting(&stranger, std::cell::Cell::new(0));
    let mut chain = Chain::new();
    let r = mint::next_charter(
        &counting,
        &mut chain,
        m.mesh,
        &m.genesis,
        None,
        None,
        hlc(T0 + DAY),
    );
    assert!(matches!(r, Err(Error::NotAuthorised(_))), "{r:?}");
    assert_eq!(chain, Chain::new(), "the refused Charter took no position");
    assert_eq!(counting.1.get(), 0, "nothing was signed");
    // Nodes refuse the same Charter signed outside the tool, for the same
    // reason: the tool's rule is theirs.
    let Body::Charter(mut ch) =
        mm_admission::object::Statement::parse(m.genesis.clone(), Some(&m.mesh))
            .unwrap()
            .body
    else {
        unreachable!()
    };
    ch.version += 1;
    ch.prev = Some(m.genesis.oid());
    let forged = sign_unchecked(
        &stranger,
        &mut Chain::new(),
        m.mesh,
        hlc(T0 + DAY),
        Body::Charter(ch),
    );
    let mut t = m.trust(&["n1"]);
    let r = t.insert(forged);
    assert!(matches!(r, Err(Error::NotAuthorised(_))), "{r:?}");

    // After a handover: c2 names a new key, so the old root key may sign
    // no Charter after it.
    let new_root = SigningKey::generate(&mut m.rng);
    let signer = m.root.signer(&[1, 2, 3]).unwrap();
    let c2 = mint::next_charter(
        &signer,
        &mut m.root_chain,
        m.mesh,
        &m.genesis,
        Some(new_root.public_key().to_bytes()),
        None,
        hlc(T0 + 20 * DAY),
    )
    .unwrap();
    let at = charter_hlc(&m, &c2);
    let old = Counting(&signer, std::cell::Cell::new(0));
    let before = m.root_chain.clone();
    let r = mint::next_charter(&old, &mut m.root_chain, m.mesh, &c2, None, None, at + 1);
    assert!(matches!(r, Err(Error::NotAuthorised(_))), "{r:?}");
    assert_eq!(m.root_chain, before, "the old key's chain is untouched");
    assert_eq!(old.1.get(), 0, "the stewards signed nothing");
    // The key c2 names signs, and nodes take it.
    let c3 = mint::next_charter(
        &new_root,
        &mut Chain::new(),
        m.mesh,
        &c2,
        None,
        None,
        at + 1,
    )
    .unwrap();
    insert(&mut t, &c2);
    insert(&mut t, &c3);
    assert_eq!(t.judge(T0 + 30 * DAY, SYNCED).charter(), c3.oid());
}

/// The tool's date check compares the full HLC, counter bits included, not
/// whole milliseconds: with the Charter before it dated at counter 5 of a
/// millisecond, a Charter dated earlier in that same millisecond is
/// refused, before any signing round. One dated exactly at it is signed
/// (from the Architect's look at pull request #34).
#[test]
fn the_roots_tool_compares_the_whole_hlc_not_milliseconds() {
    let mut m = Mesh::new(33_141);
    let new_root = SigningKey::generate(&mut m.rng);
    let signer = m.root.signer(&[1, 2, 3]).unwrap();
    let c2 = mint::next_charter(
        &signer,
        &mut m.root_chain,
        m.mesh,
        &m.genesis,
        Some(new_root.public_key().to_bytes()),
        None,
        hlc(T0 + 20 * DAY) + 5,
    )
    .unwrap();
    let at = charter_hlc(&m, &c2);
    assert_eq!(at & 0xffff, 5, "c2's counter bits are not zero");
    let counting = Counting(&new_root, std::cell::Cell::new(0));
    let mut chain = Chain::new();
    for earlier in [at - 1, at - 5] {
        assert_eq!(earlier >> 16, at >> 16, "the same millisecond");
        let r = mint::next_charter(&counting, &mut chain, m.mesh, &c2, None, None, earlier);
        assert!(matches!(r, Err(Error::Invalid(_))), "{earlier}: {r:?}");
        assert_eq!(chain, Chain::new(), "the refused Charter took no position");
        assert_eq!(counting.1.get(), 0, "the stewards signed nothing");
    }
    let c3 = mint::next_charter(&counting, &mut chain, m.mesh, &c2, None, None, at).unwrap();
    assert_eq!(counting.1.get(), 1);
    let mut t = m.trust(&["n1"]);
    insert(&mut t, &c2);
    insert(&mut t, &c3);
    assert_eq!(t.judge(T0 + 30 * DAY, SYNCED).charter(), c3.oid());
}

/// §6.8's test as of a Revocation's date across a root-key change, the
/// story of [`as_of_story`]: genesis quorum 3; X, a NodeCert of v by op3
/// endorsed by op1 and op2 (T0+6d). The root key hands over in c2
/// (T0+20d), and the new key's first Charter c3, lowering the quorum to 2,
/// is dated T0+5d. op3 then revokes v at the `hlc` that `rev_at` gives from
/// c2's: (the trust set, v).
fn revocation_across_a_handover(seed: u64, rev_at: impl Fn(u64) -> u64) -> (TrustSet, Kid) {
    let mut m = Mesh::new_with(seed, vec![(1, Value::Uint(3))]);
    let mesh = m.mesh;
    let vkey = SigningKey::generate(&mut m.rng);
    let v = vkey.kid();
    let span = (T0 - DAY, T0 + 300 * DAY);
    let first = cert_of(&mut m, "op4", &vkey, "v", span, None, hlc(T0));
    let f1 = m.endorse("op1", &first, hlc(T0) + 1);
    let f2 = m.endorse("op2", &first, hlc(T0) + 2);
    let f3 = m.endorse("op3", &first, hlc(T0) + 3);
    let span = (T0 + 6 * DAY, T0 + 300 * DAY);
    let x = cert_of(&mut m, "op3", &vkey, "v", span, None, hlc(T0 + 6 * DAY));
    let x1 = m.endorse("op1", &x, hlc(T0 + 6 * DAY) + 1);
    let x2 = m.endorse("op2", &x, hlc(T0 + 6 * DAY) + 2);
    let (c2, c3) = handover(&mut m, &[(1, 2)], T0 + 20 * DAY, T0 + 5 * DAY);
    let at = rev_at(charter_hlc(&m, &c2));
    let o3 = m.ops.get_mut("op3").unwrap();
    let rev = mint::revoke_chained(
        &o3.key,
        &mut o3.chain,
        mesh,
        node_revocation(v, at >> 16),
        at,
    )
    .unwrap();
    let mut t = m.trust(&["n1", "n2", "n3"]);
    for o in [&first, &f1, &f2, &f3, &x, &x1, &x2, &rev, &c2, &c3] {
        insert(&mut t, o);
    }
    (t, v)
}

/// The Revocation dated T0+7d: c3 takes force with c2, so at the
/// Revocation's date the quorum was still 3: X never had it, and v stays
/// allied, as it does with no Charter between. Read by c3's own date, X
/// had its quorum and v was revoked.
#[test]
fn the_revocation_test_follows_the_chain_across_a_root_key_change() {
    let (t, v) = revocation_across_a_handover(33_131, |_| hlc(T0 + 7 * DAY));
    for tau in [T0 + 30 * DAY, T0 + 8 * DAY] {
        for clock in every_clock() {
            let st = t.judge(tau, clock).node(&v);
            assert!(st.is_allied(), "τ {tau}, {clock:?}: {st:?}");
        }
    }
    assert_eq!(t.judge(T0 + 30 * DAY, SYNCED).params().admission_quorum, 2);
    // Control: the same quorum lowered at T0+5d by a Charter in force from
    // its own date (as_of_story): X had its quorum, and v is revoked.
    let s = as_of_story(33_132, true);
    assert_eq!(
        s.t.judge(T0 + 30 * DAY, SYNCED).node(&s.v),
        NodeStatus::Revoked
    );
}

/// The edge of the same test: a Revocation dated exactly where c3 takes
/// force, at c2's `hlc`, is judged under c3, so X had its quorum and v is
/// revoked; one tick earlier, under genesis, and v stays allied.
#[test]
fn a_revocation_dated_exactly_where_a_charter_takes_force_is_judged_under_it() {
    let (t, v) = revocation_across_a_handover(33_140, |c2| c2);
    assert_eq!(t.judge(T0 + 30 * DAY, SYNCED).node(&v), NodeStatus::Revoked);
    let (t, v) = revocation_across_a_handover(33_141, |c2| c2 - 1);
    let st = t.judge(T0 + 30 * DAY, SYNCED).node(&v);
    assert!(st.is_allied(), "{st:?}");
}

/// The look at pull request #32's first untested edge, §6.6 rule 3: endorse
/// quota 1; a is endorsed at T0. A Charter c2 raises the quota to 5. b is
/// endorsed by op5 and op6 exactly at c2's `hlc` (the whole HLC), or one
/// tick before it: whether b is allied.
fn endorsed_at_a_charter_change(seed: u64, before: bool) -> bool {
    let mut m = Mesh::new_with(seed, vec![(2, Value::Uint(1))]);
    let mut ends = two_endorsers(&mut m);
    let span = (T0 - DAY, T0 + 300 * DAY);
    let (_, a) = endorsed_node(&mut m, &mut ends, "a", span, T0);
    let c2 = charter_with(&mut m, &[(2, 5)], T0 + 20 * DAY);
    let at = charter_hlc(&m, &c2) - u64::from(before);
    let bkey = SigningKey::generate(&mut m.rng);
    let nb = cert_of(&mut m, "op4", &bkey, "b", span, None, at - 5);
    let mesh = m.mesh;
    let [(k5, c5, _), (k6, c6, _)] = &mut ends;
    let e5 = mint::endorse(k5, c5, mesh, &nb, 3, at).unwrap();
    let e6 = mint::endorse(k6, c6, mesh, &nb, 3, at).unwrap();
    let mut t = m.trust(&["n1", "n2", "n3"]);
    for o in ends.iter().map(|(_, _, oc)| oc).chain(&a) {
        insert(&mut t, o);
    }
    for o in [&c2, &nb, &e5, &e6] {
        insert(&mut t, o);
    }
    t.judge(T0 + 30 * DAY, SYNCED).node(&bkey.kid()).is_allied()
}

/// An endorsement dated exactly at a Charter change is judged under the
/// new Charter (it has taken force by then); one tick earlier, under the
/// old.
#[test]
fn an_endorsement_dated_exactly_at_a_charter_change_is_judged_under_it() {
    assert!(
        endorsed_at_a_charter_change(33_133, false),
        "at c2: quota 5"
    );
    assert!(
        !endorsed_at_a_charter_change(33_134, true),
        "a tick before: quota 1"
    );
}

/// The same edge where the new Charter is a new root key's first, dated
/// before the Charter that brought the key in: it takes force exactly at
/// that Charter's date, and a tick before it the old quota holds.
#[test]
fn an_endorsement_exactly_where_a_backdated_charter_takes_force() {
    let story = |seed: u64, before: bool| {
        let mut m = Mesh::new_with(seed, vec![(2, Value::Uint(1))]);
        let mut ends = two_endorsers(&mut m);
        let span = (T0 - DAY, T0 + 300 * DAY);
        let (_, a) = endorsed_node(&mut m, &mut ends, "a", span, T0);
        let (c2, c3) = handover(&mut m, &[(2, 5)], T0 + 20 * DAY, T0 + 5 * DAY);
        let at = charter_hlc(&m, &c2) - u64::from(before);
        let bkey = SigningKey::generate(&mut m.rng);
        let nb = cert_of(&mut m, "op4", &bkey, "b", span, None, at - 5);
        let mesh = m.mesh;
        let [(k5, c5, _), (k6, c6, _)] = &mut ends;
        let e5 = mint::endorse(k5, c5, mesh, &nb, 3, at).unwrap();
        let e6 = mint::endorse(k6, c6, mesh, &nb, 3, at).unwrap();
        let mut t = m.trust(&["n1", "n2", "n3"]);
        for o in ends.iter().map(|(_, _, oc)| oc).chain(&a) {
            insert(&mut t, o);
        }
        for o in [&c2, &c3, &nb, &e5, &e6] {
            insert(&mut t, o);
        }
        t.judge(T0 + 30 * DAY, SYNCED).node(&bkey.kid()).is_allied()
    };
    assert!(story(33_135, false), "at c2: c3's quota 5");
    assert!(!story(33_136, true), "a tick before c2: genesis's quota 1");
}

/// The look at pull request #32's second untested edge, §6.6 rule 3 and
/// §9.1: a Charter with `quota_window` exactly 90 days; a endorsed at T0,
/// b `gap` later. Whether b is allied for a node that holds everything,
/// whether a's endorsement is kept as a link at T0+370d, and whether b is
/// allied for a node that pruned then.
fn ninety_days(seed: u64, gap: u64) -> (bool, bool, bool) {
    let mut m = Mesh::new_with(seed, vec![(2, Value::Uint(1))]);
    let c2 = charter_with(&mut m, &[(3, 90 * DAY)], T0 - 10 * DAY);
    let mut ends = two_endorsers(&mut m);
    let (_, a) = endorsed_node(&mut m, &mut ends, "a", (T0 - DAY, T0 + DAY), T0);
    let (bkey, b) = endorsed_node(
        &mut m,
        &mut ends,
        "b",
        (T0 + gap - DAY, T0 + gap + 300 * DAY),
        T0 + gap,
    );
    let mut t = m.trust(&["n1", "n2", "n3"]);
    insert(&mut t, &c2);
    for o in ends.iter().map(|(_, _, oc)| oc).chain(&a).chain(&b) {
        insert(&mut t, o);
    }
    let later = T0 + 385 * DAY;
    let whole = t.judge(later, SYNCED).node(&bkey.kid()).is_allied();
    let prune_at = T0 + 370 * DAY;
    let kept = t.kept_as_link(&a[1].oid(), prune_at);
    let p = pruned(&t, &m.genesis, prune_at);
    let after = p.judge(later, SYNCED).node(&bkey.kid()).is_allied();
    (whole, kept, after)
}

/// The 90-day keep bound at its exact edge: 90 days less 1 ms apart, a's
/// endorsements count against b, so b is over quota, and they are kept as
/// links, so pruning changes nothing; exactly 90 days apart, they no
/// longer count, b is allied, and they are not kept.
#[test]
fn the_90_day_keep_bound_holds_at_its_exact_edge() {
    assert_eq!(ninety_days(33_137, 90 * DAY - 1), (false, true, false));
    assert_eq!(ninety_days(33_138, 90 * DAY), (true, false, true));
}
