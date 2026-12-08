//! Design v1.4 rows 25 (b), 26, 27 and 28 in the trust store, with the
//! smaller findings of the review of pull request #13 (M2, the bundle
//! bound).
//!
//! Row 26: which statements of a revoked operator key count is decided by
//! the root's Revocations of the key alone when one counts, else by the
//! key's own only where they agree; `effective` plays no part; the walks
//! follow only links signed by the key. Row 27: the keep answer caps a
//! revoked key's run at the highest deciding `last_good`, keeps a
//! renewal's predecessor, quota links and fork evidence; the fetch list
//! asks only for kept links; rule K needs the NodeCert earlier in the
//! revoker's chain; an excluded statement is never listed for a quota, and
//! an undecided one is taken the way that adds no trust; kit key 7 is
//! trimmed and bounded. Row 28: a PendingAdmission is a chain link that
//! counts for nothing. Row 25 (b): an operator's node Revocation is judged
//! wholly as of its own date.
//!
//! The tests named `probe_` turn round the Architect's probes of the
//! review of pull request #17: each showed its fault before this change.

use crate::common;

use common::*;
use mm_admission::auth::Creds;
use mm_admission::cbor::{self, Value};
use mm_admission::ids::Kid;
use mm_admission::mint::{self, Chain};
use mm_admission::object::{
    Body, PendingAdmission, Revocation, SignedObject, Statement, SuspensionVote, revoke, rights,
};
use mm_admission::rng::SeededRng;
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{
    ClockState, HELD_BACK, KIT_REVOCATIONS_MAX_BYTES, NodeStatus, Source, TrustSet,
};
use mm_admission::{Inserted, Oid};

/// 60 days on: the story's vote is past its own §9.1 liveness.
const TAU: u64 = T0 + 60 * DAY;
/// Far past the pin window (`node_cert_max_life` + 365 d).
const FAR: u64 = T0 + 2000 * DAY;

struct Story {
    m: Mesh,
    n4: SigningKey,
    moved: SignedObject,
    rev: SignedObject,
    /// op3's cseq 4: a suspension vote, or a PendingAdmission.
    fourth: SignedObject,
    e5: SignedObject,
    end: SignedObject,
    all: Vec<SignedObject>,
}

/// As in chain_links.rs: n4 moves from op4 to op3 (op3's NodeCert, cseq 2,
/// endorsed by op1 and op2), and op3 revokes it (cseq 3, rule K). op3's
/// cseq 4 is a suspension vote, or with `pending` a PendingAdmission; at
/// cseq 5 op3 endorses n5's NodeCert, and its key is then revoked with
/// `last_good` = that endorsement: by op3 itself (retired, cseq 6), or by
/// the root.
fn story(seed: u64, by_root: bool, pending: bool) -> Story {
    let mut m = Mesh::new(seed);
    let n4 = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
    let at = hlc(T0);
    let moved = {
        let o = m.ops.get_mut("op3").unwrap();
        let req = mint::join_request(&n4, &m.mesh, &o.key.kid(), "n4", &mut m.rng);
        mint::node_cert(
            &o.key,
            &mut o.chain,
            m.mesh,
            &req,
            "op3",
            3,
            (T0 - DAY, T0 + 300 * DAY),
            None,
            at,
        )
        .unwrap()
    };
    let e1 = m.endorse("op1", &moved, at + 1);
    let e2 = m.endorse("op2", &moved, at + 2);
    let op4_kid = m.ops["op4"].key.kid();
    let n1_cert = m.nodes["n1"].cert.clone();
    let o = m.ops.get_mut("op3").unwrap();
    let rev = mint::revoke_chained(
        &o.key,
        &mut o.chain,
        m.mesh,
        node_revocation(n4.kid()),
        at + 3,
    )
    .unwrap();
    let fourth = if pending {
        mint::pending_admission(
            &o.key,
            &mut o.chain,
            m.mesh,
            &n1_cert,
            T0 + 7 * DAY,
            "sponsored",
            at + 4,
        )
        .unwrap()
    } else {
        mint::suspension_vote(&o.key, &mut o.chain, m.mesh, vote_on(op4_kid), at + 4).unwrap()
    };
    let n5 = SigningKey::generate(&mut m.rng);
    let n5_cert = m.cert_for(&n5, "n5", "op1", (T0, T0 + 300 * DAY), at + 5);
    let e5 = m.endorse("op3", &n5_cert, at + 6);
    let op3 = m.ops["op3"].key.kid();
    let end = Revocation {
        subject: op3,
        subject_kind: revoke::OPERATOR,
        reason: revoke::RETIRED,
        effective: T0 + DAY,
        last_good: Some(e5.oid()),
        evidence: vec![],
    };
    let end = if by_root {
        let signer = m.root.signer(&[1, 2, 3]).unwrap();
        mint::revoke_chained(&signer, &mut m.root_chain, m.mesh, end, hlc(T0 + DAY)).unwrap()
    } else {
        let o = m.ops.get_mut("op3").unwrap();
        mint::revoke_chained(&o.key, &mut o.chain, m.mesh, end, hlc(T0 + DAY)).unwrap()
    };
    let all = vec![
        moved.clone(),
        e1,
        e2,
        rev.clone(),
        fourth.clone(),
        n5_cert,
        e5.clone(),
        end.clone(),
    ];
    Story {
        m,
        n4,
        moved,
        rev,
        fourth,
        e5,
        end,
        all,
    }
}

fn node_revocation(subject: Kid) -> Revocation {
    Revocation {
        subject,
        subject_kind: revoke::NODE,
        reason: revoke::MISBEHAVIOUR,
        effective: T0,
        last_good: None,
        evidence: vec![],
    }
}

fn vote_on(subject: Kid) -> SuspensionVote {
    SuspensionVote {
        subject,
        subject_kind: revoke::OPERATOR,
        reason: 2,
        evidence: vec![],
        note: String::new(),
    }
}

/// n1 to n4's objects, then the story's, apart from `skip`.
fn store(s: &Story, skip: &[&SignedObject]) -> TrustSet {
    let mut t = s.m.trust(&["n1", "n2", "n3", "n4"]);
    for o in &s.all {
        if skip.iter().any(|k| k.oid() == o.oid()) {
            continue;
        }
        assert!(t.insert(o.clone()).unwrap().is_stored(), "{o:?}");
    }
    t
}

fn insert(t: &mut TrustSet, o: &SignedObject) {
    assert!(t.insert(o.clone()).unwrap().is_stored(), "{o:?}");
}

/// A Revocation of op3's key by a thief of it, after op3 retired it: cseq
/// 6, beside the retirement on a branch from e5. (One above the retirement,
/// on its branch, would decide nothing: design v1.4 row 40 (b).)
fn thief_self_revocation(s: &Story, last_good: Oid) -> SignedObject {
    let key = &s.m.ops["op3"].key;
    let mut after = Chain {
        next: 6,
        head: Some(s.e5.oid()),
        last_hlc: hlc(T0 + DAY),
        ..Chain::new()
    };
    mint::revoke_chained(
        key,
        &mut after,
        s.m.mesh,
        Revocation {
            subject: key.kid(),
            subject_kind: revoke::OPERATOR,
            reason: revoke::COMPROMISE,
            effective: T0 - 2 * DAY,
            last_good: Some(last_good),
            evidence: vec![],
        },
        hlc(T0 + 2 * DAY),
    )
    .unwrap()
}

/// The root revokes `subject`'s operator key with `last_good`.
fn root_revokes_operator(m: &mut Mesh, subject: Kid, last_good: Oid) -> SignedObject {
    let signer = m.root.signer(&[1, 3, 5]).unwrap();
    mint::revoke_chained(
        &signer,
        &mut m.root_chain,
        m.mesh,
        Revocation {
            subject,
            subject_kind: revoke::OPERATOR,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: Some(last_good),
            evidence: vec![],
        },
        hlc(T0 + 3 * DAY),
    )
    .unwrap()
}

/// What a node holds once the §9.1 pruner ran at `tau`: the genesis
/// Charter, the trust statements [`TrustSet::kept_links`] names, and every
/// NodeKeys and PeerRecord (they follow their own rows).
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
    for oid in &kept {
        assert!(p.contains(oid), "kept {oid:?} stored again");
    }
    p
}

fn held_back(st: &NodeStatus) -> bool {
    *st == NodeStatus::NotAllied(HELD_BACK)
}

/// An operator key the root certifies, with an empty chain.
fn new_operator(m: &mut Mesh, label: &str) -> (SigningKey, SignedObject) {
    let key = SigningKey::generate(&mut m.rng);
    let signer = m.root.signer(&[2, 3, 4]).unwrap();
    let at = hlc(T0 - DAY).max(m.root_chain.last_hlc);
    let cert = mint::operator_cert(
        &signer,
        &mut m.root_chain,
        m.mesh,
        &key,
        label,
        rights::ENDORSE | rights::VOTE | rights::SPONSOR,
        (T0 - DAY, T0 + 700 * DAY),
        at,
    )
    .unwrap();
    (key, cert)
}

// ---------------------------------------------------------------------------
// Row 26: a revoked operator key's own word.
// ---------------------------------------------------------------------------

/// Probe "early last_good": a thief of op3's retired key revokes the key
/// again with `last_good` = op3's first statement. The two own Revocations
/// disagree on op3's revocation of n4, so it is undecided and n4 is held
/// back, not allied again; operators are alerted with both Revocations.
/// The root's Revocation of the key settles it.
#[test]
fn probe_a_thiefs_early_last_good_forces_only_a_dispute() {
    let mut s = story(2601, false, false);
    let n3 = s.m.nodes["n3"].key.kid();
    let op3 = s.m.ops["op3"].key.kid();
    let mut t = store(&s, &[]);
    assert_eq!(t.judge(TAU, SYNCED).node(&s.n4.kid()), NodeStatus::Revoked);
    let thief = thief_self_revocation(&s, s.m.nodes["n3"].cert.oid());
    insert(&mut t, &thief);
    for clock in [
        SYNCED,
        ClockState::Loose {
            half_width_ms: 3_600_000,
        },
        ClockState::Unsynced,
    ] {
        let st = t.judge(TAU, clock).node(&s.n4.kid());
        assert!(held_back(&st), "{clock:?}: {st:?}");
    }
    // On both walks: n3's NodeCert still counts.
    assert!(t.judge(TAU, SYNCED).node(&n3).is_allied());
    let alerts = t.chain_alerts(TAU);
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    let mut evidence = vec![s.end.oid(), thief.oid()];
    evidence.sort();
    assert_eq!(alerts[0].key, op3);
    assert_eq!(alerts[0].evidence, evidence);
    for o in [&s.moved, &s.rev, &s.fourth, &s.e5] {
        assert!(alerts[0].undecided.contains(&o.oid()), "{o:?}");
    }
    assert!(!alerts[0].undecided.contains(&s.m.nodes["n3"].cert.oid()));
    // Nothing is missing: the dispute is no gap.
    assert!(t.missing_links(TAU).is_empty());
    let root = root_revokes_operator(&mut s.m, op3, s.e5.oid());
    insert(&mut t, &root);
    let j = t.judge(TAU, SYNCED);
    assert_eq!(j.node(&s.n4.kid()), NodeStatus::Revoked);
    assert!(j.node(&n3).is_allied());
    assert!(t.chain_alerts(TAU).is_empty());
}

/// Probe "foreign last_good": the thief names op1's endorsement of n4's
/// op3 NodeCert as `last_good`. The walk follows only links signed by op3,
/// so it ends there: op3's statements are undecided, n4 is held back, and
/// operators are alerted with the Revocation and that link.
#[test]
fn probe_a_last_good_signed_by_another_key_ends_the_walk() {
    let mut s = story(2602, false, false);
    let op3 = s.m.ops["op3"].key.kid();
    let e1 = s.all[1].clone();
    let mut t = store(&s, &[]);
    let thief = thief_self_revocation(&s, e1.oid());
    insert(&mut t, &thief);
    let st = t.judge(TAU, SYNCED).node(&s.n4.kid());
    assert!(held_back(&st), "{st:?}");
    let alerts = t.chain_alerts(TAU);
    let foreign = alerts
        .iter()
        .find(|a| a.evidence == vec![thief.oid(), e1.oid()])
        .expect("an alert on the foreign link");
    assert_eq!(foreign.key, op3);
    assert!(foreign.undecided.contains(&s.rev.oid()));
    // Held, and another key's: never asked for.
    assert!(!t.missing_links(TAU).contains(&e1.oid()));
    let root = root_revokes_operator(&mut s.m, op3, s.e5.oid());
    insert(&mut t, &root);
    assert_eq!(t.judge(TAU, SYNCED).node(&s.n4.kid()), NodeStatus::Revoked);
    assert!(t.chain_alerts(TAU).is_empty());
}

/// A thief's `last_good` that nobody holds: everything of op3's is
/// undecided until it is fetched, which it never is; n4 is held back (the
/// cost row 26 accepts) and the link is asked for, until the root revokes
/// the key.
#[test]
fn probe_an_unheld_last_good_holds_back_until_the_root_settles_it() {
    let mut s = story(2603, false, false);
    let op3 = s.m.ops["op3"].key.kid();
    let mut t = store(&s, &[]);
    let nowhere = Oid([7; 32]);
    insert(&mut t, &thief_self_revocation(&s, nowhere));
    let st = t.judge(TAU, SYNCED).node(&s.n4.kid());
    assert!(held_back(&st), "{st:?}");
    assert_eq!(t.missing_links(TAU), vec![nowhere]);
    let root = root_revokes_operator(&mut s.m, op3, s.e5.oid());
    insert(&mut t, &root);
    assert_eq!(t.judge(TAU, SYNCED).node(&s.n4.kid()), NodeStatus::Revoked);
    assert!(t.missing_links(TAU).is_empty());
}

/// Probe "effective": op1's key is revoked with `last_good` = its head
/// (its endorsement of n4's op3 NodeCert) but an `effective` before that
/// endorsement. `effective` plays no part: the endorsement still counts,
/// op3's NodeCert keeps its quorum and n4 stays revoked. op1 is certified
/// at τ for nothing new (row 26 (c)).
#[test]
fn probe_effective_plays_no_part() {
    let s = story(2604, false, false);
    let e1 = s.all[1].clone();
    let key = &s.m.ops["op1"].key;
    let mut t = store(&s, &[]);
    assert!(
        t.judge(TAU, SYNCED)
            .operator_certified(&key.kid(), rights::ENDORSE)
    );
    let mut after = Chain {
        next: 4,
        head: Some(e1.oid()),
        last_hlc: hlc(T0) + 1,
        ..Chain::new()
    };
    let r = mint::revoke_chained(
        key,
        &mut after,
        s.m.mesh,
        Revocation {
            subject: key.kid(),
            subject_kind: revoke::OPERATOR,
            reason: revoke::RETIRED,
            effective: T0 - DAY / 2,
            last_good: Some(e1.oid()),
            evidence: vec![],
        },
        hlc(T0 + 2 * DAY),
    )
    .unwrap();
    insert(&mut t, &r);
    let j = t.judge(TAU, SYNCED);
    assert_eq!(j.node(&s.n4.kid()), NodeStatus::Revoked);
    assert!(j.node(&s.m.nodes["n1"].key.kid()).is_allied());
    assert!(!j.operator_certified(&key.kid(), rights::ENDORSE));
}

// ---------------------------------------------------------------------------
// Row 27 (b, c): the keep answer and the fetch list.
// ---------------------------------------------------------------------------

/// Probe "keep cap": the root also revokes op3, with `last_good` = op3's
/// revocation of n4. The root's Revocation alone decides, so the run is
/// kept up to that `last_good` only, and pruning everything else changes
/// nothing: n4 stays revoked and nothing is missing.
#[test]
fn probe_the_root_decides_and_caps_the_run() {
    let mut s = story(2605, false, false);
    let op3 = s.m.ops["op3"].key.kid();
    let root = root_revokes_operator(&mut s.m, op3, s.rev.oid());
    s.all.push(root);
    let full = store(&s, &[]);
    assert_eq!(
        full.judge(TAU, SYNCED).node(&s.n4.kid()),
        NodeStatus::Revoked
    );
    assert!(!full.kept_as_link(&s.fourth.oid(), TAU));
    let p = pruned(&full, &s.m.genesis, TAU);
    assert!(!p.contains(&s.fourth.oid()));
    assert_eq!(p.judge(TAU, SYNCED).node(&s.n4.kid()), NodeStatus::Revoked);
    assert!(p.missing_links(TAU).is_empty());
}

/// In a dispute the run is kept up to the highest `last_good` of the
/// Revocations that decide, so the honest walk is still whole when the
/// root settles it with the honest `last_good`, after the pruner ran.
#[test]
fn a_dispute_keeps_the_run_up_to_the_highest_last_good() {
    let mut s = story(2606, false, false);
    let op3 = s.m.ops["op3"].key.kid();
    let mut t = store(&s, &[]);
    insert(
        &mut t,
        &thief_self_revocation(&s, s.m.nodes["n3"].cert.oid()),
    );
    // The vote's own row ended at T0 + 44 d.
    assert!(t.kept_as_link(&s.fourth.oid(), TAU));
    let mut p = pruned(&t, &s.m.genesis, TAU);
    assert!(p.contains(&s.fourth.oid()));
    let root = root_revokes_operator(&mut s.m, op3, s.e5.oid());
    insert(&mut p, &root);
    assert!(p.missing_links(TAU).is_empty());
    assert_eq!(p.judge(TAU, SYNCED).node(&s.n4.kid()), NodeStatus::Revoked);
}

/// A link the keep rule released is gone everywhere: it is neither asked
/// for nor alerted on (row 27 (c)). Once the root revokes n4 itself, op3's
/// revocation of n4 pins nothing, and past the window of n3's NodeCert
/// nothing keeps op3's run.
#[test]
fn the_fetch_list_names_only_links_the_keep_rule_keeps() {
    let mut s = story(2607, false, false);
    let signer = s.m.root.signer(&[1, 2, 3]).unwrap();
    let root = mint::revoke_chained(
        &signer,
        &mut s.m.root_chain,
        s.m.mesh,
        node_revocation(s.n4.kid()),
        hlc(T0 + 2 * DAY),
    )
    .unwrap();
    s.all.push(root);
    let t = store(&s, &[&s.fourth]);
    assert_eq!(t.missing_links(TAU), vec![s.fourth.oid()]);
    assert!(t.missing_links(FAR).is_empty());
    assert!(t.missing_link_details(FAR).is_empty());
    assert!(t.chain_alerts(FAR).is_empty());
    assert_eq!(t.judge(FAR, SYNCED).node(&s.n4.kid()), NodeStatus::Revoked);
}

// ---------------------------------------------------------------------------
// Row 27 (a, f): what the keep answer holds besides runs.
// ---------------------------------------------------------------------------

fn cert(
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

/// Probe "row 25 (a)", turned round: op1 and op2 endorsed Y1 (renewing Y0)
/// five days before they endorsed the revoker's NodeCert X; with a quota
/// of 1 their endorsements of X count only while Y0 is held. A year past
/// Y0's own row, Y1 is live, so Y0 and its endorsements are kept, and
/// after the pruner ran n4 stays revoked.
#[test]
fn probe_a_live_renewals_predecessor_is_kept() {
    let mut m = Mesh::new_with(2608, vec![(2, Value::Uint(1))]);
    let n4 = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
    let y = SigningKey::generate(&mut m.rng);
    let y0 = cert(
        &mut m,
        "op3",
        &y,
        "y",
        (T0 + 40 * DAY, T0 + 400 * DAY),
        None,
        hlc(T0 + 40 * DAY),
    );
    let y0e1 = m.endorse("op1", &y0, hlc(T0 + 40 * DAY) + 1);
    let y0e2 = m.endorse("op2", &y0, hlc(T0 + 40 * DAY) + 2);
    let y1 = cert(
        &mut m,
        "op3",
        &y,
        "y",
        (T0 + 380 * DAY, T0 + 740 * DAY),
        Some(y0.oid()),
        hlc(T0 + 380 * DAY),
    );
    let y1e1 = m.endorse("op1", &y1, hlc(T0 + 380 * DAY) + 1);
    let y1e2 = m.endorse("op2", &y1, hlc(T0 + 380 * DAY) + 2);
    let x = cert(
        &mut m,
        "op3",
        &n4,
        "n4",
        (T0 + 385 * DAY, T0 + 745 * DAY),
        None,
        hlc(T0 + 385 * DAY),
    );
    let xe1 = m.endorse("op1", &x, hlc(T0 + 385 * DAY) + 1);
    let xe2 = m.endorse("op2", &x, hlc(T0 + 385 * DAY) + 2);
    let rev = {
        let o = m.ops.get_mut("op3").unwrap();
        mint::revoke_chained(
            &o.key,
            &mut o.chain,
            m.mesh,
            node_revocation(n4.kid()),
            hlc(T0 + 390 * DAY),
        )
        .unwrap()
    };
    let mut full = m.trust(&["n1", "n2", "n3"]);
    for o in [&y0, &y0e1, &y0e2, &y1, &y1e1, &y1e2, &x, &xe1, &xe2, &rev] {
        insert(&mut full, o);
    }
    // Y0's own row ends at T0 + 765 d; Y1 is live to T0 + 1105 d.
    let tau = T0 + 766 * DAY;
    assert_eq!(full.judge(tau, SYNCED).node(&n4.kid()), NodeStatus::Revoked);
    for o in [&x, &xe1, &xe2, &rev, &y0, &y0e1, &y0e2, &y1, &y1e1] {
        assert!(full.kept_as_link(&o.oid(), tau), "{o:?}");
    }
    let p = pruned(&full, &m.genesis, tau);
    assert_eq!(p.judge(tau, SYNCED).node(&n4.kid()), NodeStatus::Revoked);
}

/// A kind-2 endorsement kept as a link keeps the NodeCert it endorses, so
/// it is never listed again for the quota as a kind-1 one (row 27 (f)).
#[test]
fn a_kept_renewal_endorsement_keeps_its_nodecert() {
    let mut m = Mesh::new(2609);
    let (op5, op5_cert) = new_operator(&mut m, "op5");
    // op6 signs Y0 and its renewal Y1, and nothing else.
    let (op6, op6_cert) = new_operator(&mut m, "op6");
    let mut by = |op: &SigningKey,
                  chain: &mut Chain,
                  key: &SigningKey,
                  validity: (u64, u64),
                  renews: Option<Oid>,
                  at: u64| {
        let req = mint::join_request(key, &m.mesh, &op.kid(), "y", &mut m.rng);
        mint::node_cert(op, chain, m.mesh, &req, "op", 3, validity, renews, at).unwrap()
    };
    // op5's cseq 1, a NodeCert live to T0 + 665 d, keeps the run above it.
    let mut chain5 = Chain::new();
    let z = SigningKey::from_seed(&[5; 32]);
    let anchor = by(&op5, &mut chain5, &z, (T0, T0 + 300 * DAY), None, hlc(T0));
    let y = SigningKey::from_seed(&[6; 32]);
    let mut chain6 = Chain::new();
    let y0 = by(
        &op6,
        &mut chain6,
        &y,
        (T0 - 100 * DAY, T0 + 10 * DAY),
        None,
        hlc(T0 + 1),
    );
    let y1 = by(
        &op6,
        &mut chain6,
        &y,
        (T0, T0 + 100 * DAY),
        Some(y0.oid()),
        hlc(T0 + 2),
    );
    let k2 = mint::endorse(&op5, &mut chain5, m.mesh, &y1, 3, hlc(T0 + 3)).unwrap();
    // Row 35 (a): op5's NodeCert lives in its own right, and keeps op5's
    // run, only while an Endorsement names it.
    let anchored_by = m.endorse("op1", &anchor, hlc(T0 + 4));
    let mut t = m.trust(&["n1", "n2", "n3"]);
    for o in [&op5_cert, &op6_cert, &anchor, &anchored_by, &y0, &y1, &k2] {
        insert(&mut t, o);
    }
    match &t.get(&k2.oid()).unwrap().body {
        Body::Endorsement(e) => assert_eq!(e.kind, 2),
        b => panic!("{b:?}"),
    }
    // Y1's own row ends at T0 + 465 d, and nothing else of op6's is live;
    // op5's run, with the kind-2 endorsement, is kept to T0 + 665 d.
    let tau = T0 + 500 * DAY;
    assert!(t.kept_as_link(&k2.oid(), tau));
    assert!(t.kept_as_link(&y1.oid(), tau));
    assert!(!t.kept_as_link(&y1.oid(), T0 + 670 * DAY));
}

/// A live vote keeps its signer's earlier votes that its quota counts
/// (within 30 days before it), as links (row 27 (f)).
#[test]
fn a_live_vote_keeps_the_earlier_votes_its_quota_counts() {
    let mut m = Mesh::new(2610);
    let (op5, op5_cert) = new_operator(&mut m, "op5");
    let target = m.ops["op4"].key.kid();
    let mut chain = Chain::new();
    let v1 = mint::suspension_vote(&op5, &mut chain, m.mesh, vote_on(target), hlc(T0)).unwrap();
    let v2 = mint::suspension_vote(
        &op5,
        &mut chain,
        m.mesh,
        vote_on(target),
        hlc(T0 + 20 * DAY),
    )
    .unwrap();
    let mut t = m.trust(&["n1", "n2", "n3"]);
    for o in [&op5_cert, &v1, &v2] {
        insert(&mut t, o);
    }
    // v1's own row ends at T0 + 44 d, v2's at T0 + 64 d.
    assert!(t.kept_as_link(&v1.oid(), T0 + 50 * DAY));
    assert!(!t.kept_as_link(&v1.oid(), T0 + 70 * DAY));
}

/// The two statements of a fork stay while the key keeps a statement at
/// or above the fork point, so what the fork excludes stays excluded (row
/// 27 (f)).
#[test]
fn a_forks_evidence_is_kept_while_the_key_keeps_a_statement_above_it() {
    let mut m = Mesh::new(2611);
    let (op5, op5_cert) = new_operator(&mut m, "op5");
    let target = m.ops["op4"].key.kid();
    let subject = m.nodes["n4"].cert.clone();
    let mut chain = Chain::new();
    let pa =
        mint::pending_admission(&op5, &mut chain, m.mesh, &subject, T0 + DAY, "", hlc(T0)).unwrap();
    let mut other = chain.clone();
    let v2 = mint::suspension_vote(&op5, &mut chain, m.mesh, vote_on(target), hlc(T0) + 1).unwrap();
    let fork =
        mint::suspension_vote(&op5, &mut other, m.mesh, vote_on(target), hlc(T0) + 2).unwrap();
    let v3 = mint::suspension_vote(
        &op5,
        &mut chain,
        m.mesh,
        vote_on(target),
        hlc(T0 + 40 * DAY),
    )
    .unwrap();
    let mut t = m.trust(&["n1", "n2", "n3"]);
    for o in [&op5_cert, &pa, &v2, &fork, &v3] {
        insert(&mut t, o);
    }
    // At T0 + 50 d only v3 is live in its own right (to T0 + 84 d): it
    // keeps the fork's two statements, not what lies below them.
    let tau = T0 + 50 * DAY;
    assert!(t.kept_as_link(&v2.oid(), tau));
    assert!(t.kept_as_link(&fork.oid(), tau));
    assert!(!t.kept_as_link(&pa.oid(), tau));
    assert!(!t.kept_as_link(&fork.oid(), T0 + 90 * DAY));
}

// ---------------------------------------------------------------------------
// Row 27 (d, e): rule K's NodeCert, and the quotas.
// ---------------------------------------------------------------------------

/// op3 signed X, a NodeCert of n4 that op1 and op2 vouched for, at cseq 2;
/// op3's cseq 1 (n3's NodeCert) is not held. A thief of op3's key signs a
/// revocation of n4 at cseq 1, dated after X's quorum: below X in the
/// chain, it gets no rule K power, and n4 stays allied through op4's
/// NodeCert. With `retired`, op3 also retired its key with `last_good` =
/// X (probe "below the pruned start").
fn thief_below_the_revokers_nodecert(seed: u64, retired: bool) {
    let mut m = Mesh::new(seed);
    let n4 = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
    let at = hlc(T0 + 10 * DAY);
    let x = cert(
        &mut m,
        "op3",
        &n4,
        "n4",
        (T0 + 9 * DAY, T0 + 300 * DAY),
        None,
        at,
    );
    let e1 = m.endorse("op1", &x, at + 1);
    let e2 = m.endorse("op2", &x, at + 2);
    let mut t = m.trust(&["n1", "n2", "n4"]);
    for o in [&x, &e1, &e2] {
        insert(&mut t, o);
    }
    if retired {
        let o = m.ops.get_mut("op3").unwrap();
        let retire = mint::revoke_chained(
            &o.key,
            &mut o.chain,
            m.mesh,
            Revocation {
                subject: o.key.kid(),
                subject_kind: revoke::OPERATOR,
                reason: revoke::RETIRED,
                effective: T0 + 20 * DAY,
                last_good: Some(x.oid()),
                evidence: vec![],
            },
            hlc(T0 + 20 * DAY),
        )
        .unwrap();
        insert(&mut t, &retire);
    }
    let tau = T0 + 60 * DAY;
    assert!(t.judge(tau, SYNCED).node(&n4.kid()).is_allied());
    let mut low = Chain::new();
    let thief = mint::revoke_chained(
        &m.ops["op3"].key,
        &mut low,
        m.mesh,
        node_revocation(n4.kid()),
        hlc(T0 + 11 * DAY),
    )
    .unwrap();
    insert(&mut t, &thief);
    let st = t.judge(tau, SYNCED).node(&n4.kid());
    assert!(st.is_allied(), "{st:?}");
}

#[test]
fn a_revocation_below_the_revokers_nodecert_has_no_rule_k_power() {
    thief_below_the_revokers_nodecert(2612, false);
}

#[test]
fn probe_a_thief_below_the_pruned_start_does_not_hold_n4_back() {
    thief_below_the_revokers_nodecert(2613, true);
}

/// Probe "quota burn": a thief of op1's retired key forks op1's chain
/// with a kind-1 endorsement dated just before op1's honest endorsement of
/// the revoker's NodeCert. The fork is excluded, and an excluded
/// endorsement is never listed for the quota, so the honest one still
/// counts and n4 stays revoked.
#[test]
fn probe_an_excluded_fork_burns_no_quota() {
    // endorse_quota 1 per 30 days.
    let mut m = Mesh::new_with(2614, vec![(2, Value::Uint(1))]);
    let n4 = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
    let at = hlc(T0 + 40 * DAY);
    let x = cert(
        &mut m,
        "op3",
        &n4,
        "n4",
        (T0 + 39 * DAY, T0 + 300 * DAY),
        None,
        at,
    );
    let e1 = m.endorse("op1", &x, at + 10);
    let e2 = m.endorse("op2", &x, at + 11);
    let rev = {
        let o = m.ops.get_mut("op3").unwrap();
        mint::revoke_chained(
            &o.key,
            &mut o.chain,
            m.mesh,
            node_revocation(n4.kid()),
            hlc(T0 + 41 * DAY),
        )
        .unwrap()
    };
    let retire = {
        let o = m.ops.get_mut("op1").unwrap();
        mint::revoke_chained(
            &o.key,
            &mut o.chain,
            m.mesh,
            Revocation {
                subject: o.key.kid(),
                subject_kind: revoke::OPERATOR,
                reason: revoke::RETIRED,
                effective: T0 + 42 * DAY,
                last_good: Some(e1.oid()),
                evidence: vec![],
            },
            hlc(T0 + 42 * DAY),
        )
        .unwrap()
    };
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [&x, &e1, &e2, &rev, &retire] {
        insert(&mut t, o);
    }
    let tau = T0 + 60 * DAY;
    assert_eq!(t.judge(tau, SYNCED).node(&n4.kid()), NodeStatus::Revoked);
    // op1's cseq 1 is n1's NodeCert, its cseq 2 endorses n4's op4
    // NodeCert, its cseq 3 is e1: the thief forks at cseq 2.
    let mut forked = Chain {
        next: 2,
        head: Some(m.nodes["n1"].cert.oid()),
        last_hlc: 0,
        ..Chain::new()
    };
    let fork = mint::endorse(&m.ops["op1"].key, &mut forked, m.mesh, &x, 3, at + 5).unwrap();
    insert(&mut t, &fork);
    assert_eq!(t.judge(tau, SYNCED).node(&n4.kid()), NodeStatus::Revoked);
}

/// A node "v" allied through its root-endorsed op3 NodeCert, and X, a
/// NodeCert of v by op4, endorsed by op5 and by one other operator; op4
/// revokes v, with rule K's power only if X has its quorum. op1's key is
/// retired with `last_good` above a link the store lacks (`gap`), so op1's
/// statements below it are undecided.
struct Undecided {
    m: Mesh,
    v: Kid,
    gap: Option<SignedObject>,
    all: Vec<SignedObject>,
}

impl Undecided {
    fn new(seed: u64, extra: Vec<(u64, Value)>) -> Self {
        let mut m = Mesh::new_with(seed, extra);
        m.add_node(
            "v",
            "op3",
            &[],
            true,
            (T0 - DAY, T0 + 300 * DAY),
            hlc(T0 - DAY),
        );
        let v = m.nodes["v"].key.kid();
        Self {
            m,
            v,
            gap: None,
            all: Vec::new(),
        }
    }

    /// Adds op1's PendingAdmission, the link to leave out.
    fn add_gap(&mut self, at: u64) {
        let subject = self.m.nodes["n4"].cert.clone();
        let o = self.m.ops.get_mut("op1").unwrap();
        let gap = mint::pending_admission(&o.key, &mut o.chain, self.m.mesh, &subject, T0, "", at)
            .unwrap();
        self.all.push(gap.clone());
        self.gap = Some(gap);
    }

    fn gap(&self) -> SignedObject {
        self.gap.clone().expect("a gap")
    }

    fn retire_op1(&mut self, last_good: Oid, at: u64) {
        let o = self.m.ops.get_mut("op1").unwrap();
        let r = mint::revoke_chained(
            &o.key,
            &mut o.chain,
            self.m.mesh,
            Revocation {
                subject: o.key.kid(),
                subject_kind: revoke::OPERATOR,
                reason: revoke::RETIRED,
                effective: T0,
                last_good: Some(last_good),
                evidence: vec![],
            },
            at,
        )
        .unwrap();
        self.all.push(r);
    }

    /// X by op4, endorsed by `endorser` and op5, then op4's revocation of
    /// v.
    fn x_and_revocation(&mut self, endorser: &str, at: u64) {
        let (op5, op5_cert) = new_operator(&mut self.m, "op5");
        let v_key = SigningKey::from_seed(&self.m.nodes["v"].key.to_seed());
        let x = cert(
            &mut self.m,
            "op4",
            &v_key,
            "v",
            (T0 + 30 * DAY, T0 + 300 * DAY),
            None,
            at,
        );
        let e = self.m.endorse(endorser, &x, at + 1);
        let e5 = mint::endorse(&op5, &mut Chain::new(), self.m.mesh, &x, 3, at + 2).unwrap();
        let o = self.m.ops.get_mut("op4").unwrap();
        let rev = mint::revoke_chained(
            &o.key,
            &mut o.chain,
            self.m.mesh,
            node_revocation(self.v),
            at + 3,
        )
        .unwrap();
        self.all.extend([op5_cert, x, e, e5, rev]);
    }

    /// The full store, and one without the gap's link.
    fn stores(&self) -> (TrustSet, TrustSet) {
        let fill = |skip: Option<Oid>| {
            let mut t = self.m.trust(&["n1", "n2", "n3", "n4", "v"]);
            for o in &self.all {
                if Some(o.oid()) != skip {
                    insert(&mut t, o);
                }
            }
            t
        };
        (fill(None), fill(Some(self.gap().oid())))
    }
}

/// Row 27 (e), endorsements: with a quota of one, op1's endorsement `u`
/// below the gap decides whether its endorsement of X counts. In the
/// allied rule `u` is listed (it can only stop X), in the hold-back test
/// it is not (it can only lift the hold): v is held back until the link
/// arrives, and then, `u` counting, X has no quorum and v stays allied.
#[test]
fn an_undecided_endorsement_is_taken_the_way_that_adds_no_trust() {
    let mut s = Undecided::new(2618, vec![(2, Value::Uint(1))]);
    let at = hlc(T0 + 40 * DAY);
    let u_key = SigningKey::generate(&mut s.m.rng);
    let u_cert = s.m.cert_for(&u_key, "u", "op3", (T0, T0 + 300 * DAY), at);
    let u = s.m.endorse("op1", &u_cert, at + 1);
    s.all.extend([u_cert, u]);
    s.add_gap(at + 2);
    s.x_and_revocation("op1", hlc(T0 + 41 * DAY));
    let w = s.all[s.all.len() - 3].oid();
    s.retire_op1(w, hlc(T0 + 42 * DAY));
    let tau = T0 + 45 * DAY;
    let (full, mut t) = s.stores();
    assert!(full.judge(tau, SYNCED).node(&s.v).is_allied());
    let st = t.judge(tau, SYNCED).node(&s.v);
    assert!(held_back(&st), "{st:?}");
    assert_eq!(t.missing_links(tau), vec![s.gap().oid()]);
    insert(&mut t, &s.gap());
    assert!(t.judge(tau, SYNCED).node(&s.v).is_allied());
}

/// Row 27 (e), votes: op1's two votes below the gap decide whether its
/// vote suspending op2 fits op1's `suspend_quota` of two; with op3's vote
/// that suspension would stop op2's endorsement of X. In the allied rule
/// the undecided votes are not listed (the suspension can only remove
/// trust), in the hold-back test they are: v is held back until the link
/// arrives, and then, the votes counting, op2 is not suspended and v is
/// revoked.
#[test]
fn an_undecided_vote_is_taken_the_way_that_adds_no_trust() {
    let mut s = Undecided::new(2619, Vec::new());
    let at = hlc(T0 + 40 * DAY);
    let op2 = s.m.ops["op2"].key.kid();
    let op4 = s.m.ops["op4"].key.kid();
    let o = s.m.ops.get_mut("op1").unwrap();
    let u1 = mint::suspension_vote(&o.key, &mut o.chain, s.m.mesh, vote_on(op4), at).unwrap();
    let u2 = mint::suspension_vote(&o.key, &mut o.chain, s.m.mesh, vote_on(op4), at + 1).unwrap();
    s.all.extend([u1, u2]);
    s.add_gap(at + 2);
    let o = s.m.ops.get_mut("op1").unwrap();
    let w = mint::suspension_vote(
        &o.key,
        &mut o.chain,
        s.m.mesh,
        vote_on(op2),
        hlc(T0 + 41 * DAY),
    )
    .unwrap();
    let o3 = s.m.ops.get_mut("op3").unwrap();
    let second = mint::suspension_vote(
        &o3.key,
        &mut o3.chain,
        s.m.mesh,
        vote_on(op2),
        hlc(T0 + 41 * DAY) + 1,
    )
    .unwrap();
    s.all.extend([w.clone(), second]);
    s.retire_op1(w.oid(), hlc(T0 + 41 * DAY) + 2);
    s.x_and_revocation("op2", hlc(T0 + 42 * DAY));
    let tau = T0 + 45 * DAY;
    let (full, mut t) = s.stores();
    assert_eq!(full.judge(tau, SYNCED).node(&s.v), NodeStatus::Revoked);
    let st = t.judge(tau, SYNCED).node(&s.v);
    assert!(held_back(&st), "{st:?}");
    assert_eq!(t.missing_links(tau), vec![s.gap().oid()]);
    insert(&mut t, &s.gap());
    assert_eq!(t.judge(tau, SYNCED).node(&s.v), NodeStatus::Revoked);
}

// ---------------------------------------------------------------------------
// Row 25 (b): an operator's node Revocation, judged as of its own date.
// ---------------------------------------------------------------------------

/// The root raises `admission_quorum` from 2 to 3 after op3 revoked n4.
/// op3's NodeCert of n4 had its quorum of two when the Revocation was
/// made, which is what counts: n4 stays revoked.
#[test]
fn a_later_charter_does_not_undo_an_operators_revocation() {
    let mut s = story(2615, false, false);
    let mut t = store(&s, &[]);
    assert_eq!(t.judge(TAU, SYNCED).node(&s.n4.kid()), NodeStatus::Revoked);
    let mut params: Vec<(u64, Value)> = s.m.charter.params.clone();
    params.retain(|(k, _)| *k != 1);
    params.push((1, Value::Uint(3)));
    params.sort_by_key(|(k, _)| *k);
    let signer = s.m.root.signer(&[1, 2, 3]).unwrap();
    let v2 = mint::next_charter(
        &signer,
        &mut s.m.root_chain,
        s.m.mesh,
        &s.m.genesis,
        None,
        Some(params),
        hlc(T0 + 5 * DAY),
    )
    .unwrap();
    insert(&mut t, &v2);
    let j = t.judge(TAU, SYNCED);
    assert_eq!(j.params().admission_quorum, 3);
    assert_eq!(j.node(&s.n4.kid()), NodeStatus::Revoked);
}

// ---------------------------------------------------------------------------
// Row 28: PendingAdmission.
// ---------------------------------------------------------------------------

#[test]
fn a_pending_admission_is_stored_and_judged_for_nothing() {
    let mut m = Mesh::new(2801);
    let n4 = m.nodes["n4"].key.kid();
    let subject = m.nodes["n4"].cert.clone();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let before = t.judge(T0, SYNCED).node(&n4);
    assert!(before.is_allied());
    let o = m.ops.get_mut("op1").unwrap();
    let pa = mint::pending_admission(
        &o.key,
        &mut o.chain,
        m.mesh,
        &subject,
        T0 + 14 * DAY,
        "waiting for a second operator",
        hlc(T0),
    )
    .unwrap();
    insert(&mut t, &pa);
    match &t.get(&pa.oid()).unwrap().body {
        Body::PendingAdmission(p) => {
            assert_eq!(p.subject.oid(), subject.oid());
            assert_eq!(p.expires, T0 + 14 * DAY);
            assert_eq!(p.message, "waiting for a second operator");
        }
        b => panic!("{b:?}"),
    }
    assert_eq!(t.judge(T0, SYNCED).node(&n4), before);
    // The operator tool cannot make one that outlives 14 days.
    let o = m.ops.get_mut("op1").unwrap();
    assert!(
        mint::pending_admission(
            &o.key,
            &mut o.chain,
            m.mesh,
            &subject,
            T0 + 15 * DAY,
            "",
            hlc(T0 + 1),
        )
        .is_err()
    );
}

/// A PendingAdmission whose subject is not a NodeCert of this mesh is
/// malformed.
#[test]
fn a_pending_admission_of_anything_but_a_nodecert_is_refused() {
    let m = Mesh::new(2802);
    let other = Mesh::new(2803);
    let op1 = &m.ops["op1"].key;
    let make = |subject: &SignedObject| {
        let mut chain = m.ops["op1"].chain.clone();
        sign_unchecked(
            op1,
            &mut chain,
            m.mesh,
            hlc(T0),
            Body::PendingAdmission(PendingAdmission {
                subject: subject.clone(),
                expires: T0 + DAY,
                message: String::new(),
            }),
        )
    };
    let good = make(&m.nodes["n4"].cert);
    assert!(Statement::parse(good, Some(&m.mesh)).is_ok());
    for bad in [&m.nodes["n4"].endorsements[0], &other.nodes["n4"].cert] {
        let pa = make(bad);
        assert!(Statement::parse(pa.clone(), Some(&m.mesh)).is_err());
        let mut t = m.genesis_trust();
        assert!(t.insert(pa).is_err());
    }
}

/// A PendingAdmission is a link of its signer's chain: a walk passes
/// through it, a missing one is fetched, and kit key 7 carries it.
#[test]
fn a_pending_admission_is_a_chain_link() {
    let s = story(2804, false, true);
    let full = store(&s, &[]);
    assert_eq!(
        full.judge(TAU, SYNCED).node(&s.n4.kid()),
        NodeStatus::Revoked
    );
    assert!(full.missing_links(TAU).is_empty());
    let mut t = store(&s, &[&s.fourth]);
    assert!(held_back(&t.judge(TAU, SYNCED).node(&s.n4.kid())));
    assert_eq!(t.missing_links(TAU), vec![s.fourth.oid()]);
    insert(&mut t, &s.fourth);
    assert_eq!(t.judge(TAU, SYNCED).node(&s.n4.kid()), NodeStatus::Revoked);
    // In a kit's key 7, as part of op3's run.
    let mut kit = s.m.kit_for("n1", &["n3"]);
    kit.set_revocations(full.revocation_set());
    assert!(kit.revocations.iter().any(|o| o.oid() == s.fourth.oid()));
    let kit = mm_admission::JoinKit::decode(&kit.encode()).unwrap();
    let joined = kit.trust_set().unwrap();
    assert!(joined.contains(&s.fourth.oid()));
    assert!(joined.missing_links(TAU).is_empty());
    assert_eq!(
        joined.judge(TAU, SYNCED).node(&s.n4.kid()),
        NodeStatus::Revoked
    );
}

/// A PendingAdmission is kept in its own right until it expires, and never
/// more than 14 days after its `hlc`.
#[test]
fn a_pending_admission_is_kept_until_it_expires() {
    let mut m = Mesh::new(2805);
    let (op5, op5_cert) = new_operator(&mut m, "op5");
    let subject = m.nodes["n4"].cert.clone();
    let mut chain = Chain::new();
    let short = mint::pending_admission(
        &op5,
        &mut chain,
        m.mesh,
        &subject,
        T0 + 2 * DAY,
        "",
        hlc(T0),
    )
    .unwrap();
    // Past the 14 days, made without the tool's check: still 14 days.
    let mut other = Chain::new();
    let long = mint::sign_chained(
        &op5,
        &mut other,
        m.mesh,
        hlc(T0),
        Body::PendingAdmission(PendingAdmission {
            subject: subject.clone(),
            expires: T0 + 30 * DAY,
            message: String::new(),
        }),
    )
    .unwrap();
    for (pa, end) in [(&short, T0 + 2 * DAY), (&long, T0 + 14 * DAY)] {
        let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
        insert(&mut t, &op5_cert);
        insert(&mut t, pa);
        assert!(t.kept_as_link(&pa.oid(), end - DAY));
        assert!(t.kept_as_link(&pa.oid(), end));
        assert!(!t.kept_as_link(&pa.oid(), end + DAY));
    }
}

// ---------------------------------------------------------------------------
// Row 27 (g): kit key 7 is trimmed and bounded.
// ---------------------------------------------------------------------------

/// op3's chain: n3's NodeCert, two PendingAdmissions, X (n4's NodeCert,
/// endorsed by op1 and op2), the revocation of n4, and op3's retirement
/// with `last_good` = that revocation. A kit that carries nothing of op3's
/// below X gets no run below X; one that carries n3's NodeCert gets the
/// run down to it.
#[test]
fn key_7_carries_a_run_only_down_to_what_the_kit_carries() {
    let mut m = Mesh::new(2701);
    let n4 = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
    let n1_cert = m.nodes["n1"].cert.clone();
    let mut fillers = Vec::new();
    for i in 0..2 {
        let o = m.ops.get_mut("op3").unwrap();
        fillers.push(
            mint::pending_admission(
                &o.key,
                &mut o.chain,
                m.mesh,
                &n1_cert,
                T0 + 7 * DAY,
                "",
                hlc(T0) + i,
            )
            .unwrap(),
        );
    }
    let x = cert(
        &mut m,
        "op3",
        &n4,
        "n4",
        (T0 - DAY, T0 + 300 * DAY),
        None,
        hlc(T0) + 2,
    );
    let e1 = m.endorse("op1", &x, hlc(T0) + 3);
    let e2 = m.endorse("op2", &x, hlc(T0) + 4);
    let o = m.ops.get_mut("op3").unwrap();
    let rev = mint::revoke_chained(
        &o.key,
        &mut o.chain,
        m.mesh,
        node_revocation(n4.kid()),
        hlc(T0) + 5,
    )
    .unwrap();
    let retire = mint::revoke_chained(
        &o.key,
        &mut o.chain,
        m.mesh,
        Revocation {
            subject: o.key.kid(),
            subject_kind: revoke::OPERATOR,
            reason: revoke::RETIRED,
            effective: T0 + DAY,
            last_good: Some(rev.oid()),
            evidence: vec![],
        },
        hlc(T0 + DAY),
    )
    .unwrap();
    let mut full = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in fillers.iter().chain([&x, &e1, &e2, &rev, &retire]) {
        insert(&mut full, o);
    }
    let n3_cert = m.nodes["n3"].cert.clone();
    let has = |set: &[SignedObject], o: &SignedObject| set.iter().any(|x| x.oid() == o.oid());
    let tau = T0 + 5 * DAY;
    for (contacts, carried) in [(vec!["n2"], vec![]), (vec!["n3"], vec![n3_cert.oid()])] {
        let set = full.revocation_set_for(&carried).unwrap().objects;
        for o in [&x, &rev, &retire] {
            assert!(has(&set, o), "{o:?}");
        }
        for f in &fillers {
            assert_eq!(has(&set, f), !carried.is_empty());
        }
        assert!(!has(&set, &n3_cert));
        let mut kit = m.kit_for("n1", &contacts);
        kit.revocations = set;
        let kit = mm_admission::JoinKit::decode(&kit.encode()).unwrap();
        let joined = kit.trust_set().unwrap();
        assert!(joined.missing_links(tau).is_empty(), "{contacts:?}");
        let j = joined.judge(tau, SYNCED);
        assert_eq!(j.node(&n4.kid()), NodeStatus::Revoked);
        if !carried.is_empty() {
            assert!(j.node(&m.nodes["n3"].key.kid()).is_allied());
        }
    }
}

/// Two retired operators, each with a run of large PendingAdmissions:
/// together past 512 KiB. Key 7 carries a run only for what the kit
/// carries, and a kit carries nothing of a key that its NodeCert,
/// endorsements and contacts do not rely on, so every run in key 7 is one
/// the kit cannot leave out. Row 27 (g) left out the oldest run; row 33 (c)
/// fails the export instead, naming the largest group, and a kit that
/// relies on one run alone fits, with the other key's Revocation and its
/// `last_good`.
#[test]
fn key_7_past_512_kib_fails_the_export_when_the_kit_relies_on_every_run() {
    let mut m = Mesh::new(2702);
    let subject = m.nodes["n4"].cert.clone();
    let note = "x".repeat(10_000);
    let mut runs: Vec<Vec<SignedObject>> = Vec::new();
    let mut retirements = Vec::new();
    for (i, (op, len)) in [("op1", 30), ("op2", 25)].into_iter().enumerate() {
        let o = m.ops.get_mut(op).unwrap();
        let mut run = Vec::new();
        for k in 0..len {
            run.push(
                mint::pending_admission(
                    &o.key,
                    &mut o.chain,
                    m.mesh,
                    &subject,
                    T0 + 7 * DAY,
                    &note,
                    hlc(T0) + i as u64 * 100 + k,
                )
                .unwrap(),
            );
        }
        retirements.push(
            mint::revoke_chained(
                &o.key,
                &mut o.chain,
                m.mesh,
                Revocation {
                    subject: o.key.kid(),
                    subject_kind: revoke::OPERATOR,
                    reason: revoke::RETIRED,
                    effective: T0 + DAY,
                    last_good: Some(run.last().unwrap().oid()),
                    evidence: vec![],
                },
                hlc(T0 + (1 + i as u64) * DAY),
            )
            .unwrap(),
        );
        runs.push(run);
    }
    let mut full = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in runs.iter().flatten().chain(&retirements) {
        insert(&mut full, o);
    }
    // Contacts n1 and n2: the kit relies on both runs.
    let op1 = m.ops["op1"].key.kid();
    match m.kit_for("n3", &["n1", "n2"]).fill_revocations(&full) {
        Err(mm_admission::Error::KitTooLarge {
            subject,
            len,
            limit,
        }) => {
            assert_eq!(subject, op1, "the largest group");
            assert_eq!(limit, KIT_REVOCATIONS_MAX_BYTES);
            assert!(len > limit);
        }
        other => panic!("{other:?}"),
    }
    // Contact n2 alone: op2's run, and op1's Revocation without its run.
    let mut kit = m.kit_for("n3", &["n2"]);
    kit.fill_revocations(&full).unwrap();
    let bytes: usize = kit
        .revocations
        .iter()
        .map(|o| cbor::encode(&o.embed()).len())
        .sum();
    assert!(bytes <= KIT_REVOCATIONS_MAX_BYTES, "{bytes} bytes");
    assert!(kit.withheld.is_empty());
    let has = |o: &SignedObject| kit.revocations.iter().any(|x| x.oid() == o.oid());
    assert!(retirements.iter().all(has));
    assert!(runs[1].iter().all(has));
    // op1's `last_good` travels as its walk's head; nothing below it.
    let (head, below) = runs[0].split_last().unwrap();
    assert!(has(head));
    assert!(!below.iter().any(has));
    let tau = T0 + 5 * DAY;
    let kit = mm_admission::JoinKit::decode(&kit.encode()).unwrap();
    let joined = kit.trust_set().unwrap();
    assert!(joined.missing_links(tau).is_empty());
    assert!(
        joined
            .judge(tau, SYNCED)
            .node(&m.nodes["n2"].key.kid())
            .is_allied()
    );
}

// ---------------------------------------------------------------------------
// The review of pull request #13: M2 and the bundle bound.
// ---------------------------------------------------------------------------

/// Finding M2: an allied peer plants revocations that wait for a
/// stranger's keys and never verify. The stranger's first mode-4 attempt
/// reports them for dropping; once dropped, its next attempt finds nothing
/// to check. An entry that does verify stays.
#[test]
fn m2_planted_entries_that_never_verify_go_after_one_attempt() {
    let mut m = Mesh::new(2901);
    let mut rng = SeededRng::new(29010);
    let mut t = m.genesis_trust();
    let n_prime = SigningKey::generate(&mut rng);
    let o_prime = SigningKey::generate(&mut rng);
    let flooder = Source::Peer(m.nodes["n3"].key.kid());
    for i in 0..40 {
        let r = mint::revoke_chained(
            &o_prime,
            &mut Chain::new(),
            m.mesh,
            node_revocation(n_prime.kid()),
            hlc(T0) + i,
        )
        .unwrap();
        // A signature that never verifies under O'.
        let mut sig = *r.sig();
        sig[0] ^= 1;
        let r = SignedObject::from_parts(r.object_type(), r.body().to_vec(), sig);
        assert_eq!(t.insert_from(r, flooder).unwrap(), Inserted::Pending);
    }
    let honest = mint::revoke_chained(
        &o_prime,
        &mut Chain::new(),
        m.mesh,
        node_revocation(n_prime.kid()),
        hlc(T0) + 100,
    )
    .unwrap();
    assert_eq!(t.insert_from(honest, flooder).unwrap(), Inserted::Pending);
    let waiting = t.pending_len();
    let x = {
        let req = mint::join_request(&n_prime, &m.mesh, &o_prime.kid(), "np", &mut rng);
        mint::node_cert(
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
        .unwrap()
    };
    // Row 35 (a): the stranger's key is known only from a NodeCert that an
    // Endorsement anchors.
    let x_anchor = m.endorse("op1", &x, hlc(T0) + 1);
    let attempt = |t: &TrustSet, rng: &mut SeededRng| {
        let resp = responder(&m, "n1", t, T0, SYNCED);
        let init = initiator(
            &m,
            &n_prime,
            Creds::Bundle(vec![x.clone(), x_anchor.clone()]),
            m.raw_target("n1"),
        );
        handshake(&init, &resp, rng).expect_err("a stranger is refused")
    };
    let first = attempt(&t, &mut rng);
    assert_eq!(first.discard.len(), 40);
    assert_eq!(t.discard_waiting(&first.discard), 40);
    assert_eq!(t.pending_len(), waiting - 40);
    // Checked again before dropping: nothing more goes.
    assert_eq!(t.discard_waiting(&first.discard), 0);
    let second = attempt(&t, &mut rng);
    assert!(second.discard.is_empty());
    assert_eq!(t.pending_len(), waiting - 40);
}

/// The bundle bound: a joiner's bundle carries the OperatorCerts of its
/// own endorsers and its operator only, not every one in kit key 4.
#[test]
fn a_joiners_bundle_carries_only_its_own_operator_certs() {
    let m = Mesh::new(2902);
    let kit = m.kit_for("n4", &["n1", "n2", "n3"]);
    let bundle = kit.bundle();
    let has = |op: &str| {
        let c = m.ops[op].cert.as_ref().unwrap();
        bundle.iter().any(|o| o.oid() == c.oid())
    };
    assert!(has("op1") && has("op2"));
    assert!(!has("op3"), "not an endorser of n4");
    let t = m.genesis_trust();
    let n4 = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
    let resp = responder(&m, "n1", &t, T0, SYNCED);
    let init = initiator(&m, &n4, Creds::Bundle(bundle), m.raw_target("n1"));
    assert!(handshake(&init, &resp, &mut SeededRng::new(29020)).is_ok());
}
