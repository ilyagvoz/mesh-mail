//! Design v1.4 row 23: operator chain links under `last_good`.
//!
//! Once an operator key is revoked, only its statements on the walk down
//! from `last_good` count, and nothing kept the links of that walk. One
//! missing link (a pruned vote, an endorsement dropped as pending, a kit
//! that carried no chain) made every older statement stop counting, the
//! operator's node Revocations with them, so a node revoked by that
//! operator was allied again. The trust store now gives a three-way chain
//! verdict, holds back (0x10) a node that a Revocation behind a gap would
//! remove, lists the missing links to fetch, tells the pruner what to keep
//! as a link, and puts each revoked key's chain run in kit key 7.
//!
//! The story and the tests named `gap_` and `fix_` follow the Architect's
//! probe of row 23 (each `gap_` test showed the fault on the code before
//! this change); the others cover what row 22 adds to the hold-back and to
//! the links kept, a root-revoked operator's run in a kit, and a
//! Revocation by a NodeCert's own signer behind a gap.

use crate::common;

use common::*;
use mm_admission::auth::Creds;
use mm_admission::ids::{Kid, Oid};
use mm_admission::mint::{self, Chain};
use mm_admission::object::{Revocation, SignedObject, SuspensionVote, revoke};
use mm_admission::rng::SeededRng;
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{
    HELD_BACK, LinkKind, MissingLink, NO_VOUCHER, NodeStatus, STRUCK_BY_ITS_OPERATOR, Sender,
    TrustSet, Undecided,
};

/// 60 days on: the vote is past its own §9.1 liveness (hlc + 44 d).
const TAU: u64 = T0 + 60 * DAY;
/// Inside the test mesh's handshake-key validity.
const HS_TAU: u64 = T0 + 20 * DAY;
/// Far past the pin window (`node_cert_max_life` + 365 d).
const FAR: u64 = T0 + 2000 * DAY;

struct Story {
    m: Mesh,
    n4: SigningKey,
    moved: SignedObject,
    e1: SignedObject,
    e2: SignedObject,
    rev: SignedObject,
    vote: SignedObject,
    n5_cert: SignedObject,
    e5: SignedObject,
    all: Vec<SignedObject>,
}

/// n4 moves from op4 to op3 (op3's NodeCert endorsed by op1 and op2), and
/// op3 revokes it (rule K). op3 then casts a suspension vote and endorses
/// n5's NodeCert, and its key is revoked with `last_good` = that
/// endorsement: by op3 itself (retired), or by the root.
fn story(seed: u64, by_root: bool) -> Story {
    let mut m = Mesh::new(seed);
    let n4 = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
    let at = hlc(T0);
    // op3's chain: cseq 1 = n3's NodeCert, 2 = n4's NodeCert.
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
    let o = m.ops.get_mut("op3").unwrap();
    // cseq 3: op3 revokes n4.
    let rev = mint::revoke_chained(
        &o.key,
        &mut o.chain,
        m.mesh,
        Revocation {
            subject: n4.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::MISBEHAVIOUR,
            effective: T0,
            last_good: None,
            evidence: vec![],
        },
        at + 3,
    )
    .unwrap();
    // cseq 4: a suspension vote.
    let vote = mint::suspension_vote(
        &o.key,
        &mut o.chain,
        m.mesh,
        SuspensionVote {
            subject: op4_kid,
            subject_kind: revoke::OPERATOR,
            reason: 2,
            evidence: vec![],
            note: String::new(),
        },
        at + 4,
    )
    .unwrap();
    // cseq 5: op3 endorses n5's NodeCert (signed by op1).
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
        e1.clone(),
        e2.clone(),
        rev.clone(),
        vote.clone(),
        n5_cert.clone(),
        e5.clone(),
        end,
    ];
    Story {
        m,
        n4,
        moved,
        e1,
        e2,
        rev,
        vote,
        n5_cert,
        e5,
        all,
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

/// n4's old op4 bundle, which a thief of n4's key would present.
fn n4_old_bundle(m: &Mesh) -> Vec<SignedObject> {
    let mut b = vec![m.nodes["n4"].cert.clone()];
    b.extend(m.nodes["n4"].endorsements.iter().cloned());
    b.extend(m.op_certs());
    b
}

/// Fetches every missing link from `peer`, as GetObjects would.
fn fetch_links(t: &mut TrustSet, peer: &TrustSet) {
    for oid in t.missing_links(TAU) {
        let obj = peer.get(&oid).expect("the peer kept it").obj.clone();
        assert!(t.insert(obj).unwrap().is_stored());
    }
}

fn held_back(st: &NodeStatus) -> bool {
    *st == NodeStatus::NotAllied(HELD_BACK)
}

#[test]
fn a_full_store_keeps_n4_revoked_and_asks_for_nothing() {
    let s = story(9321, false);
    let t = store(&s, &[]);
    let j = t.judge(TAU, SYNCED);
    assert_eq!(j.node(&s.n4.kid()), NodeStatus::Revoked);
    assert!(j.node(&s.m.nodes["n3"].key.kid()).is_allied());
    assert!(t.missing_links(TAU).is_empty());
}

#[test]
fn gap_a_pruned_vote_holds_n4_back_until_it_is_fetched() {
    let s = story(9322, false);
    let full = store(&s, &[]);
    let mut t = store(&s, &[&s.vote]);
    let n3 = s.m.nodes["n3"].key.kid();
    let j = t.judge(TAU, SYNCED);
    let st = j.node(&s.n4.kid());
    assert!(held_back(&st), "{st:?}");
    // Undecided statements add no trust: op3's honest n3 waits too.
    assert!(!j.node(&n3).is_allied());
    assert_eq!(t.missing_links(TAU), vec![s.vote.oid()]);
    // The alert's evidence: op3's key, its last_good, and the statements
    // the gap leaves undecided (n3's and n4's NodeCerts, the revocation).
    let d = t.missing_link_details(TAU);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].key, s.m.ops["op3"].key.kid());
    assert_eq!(d[0].last_good, s.e5.oid());
    let mut below = vec![s.m.nodes["n3"].cert.oid(), s.moved.oid(), s.rev.oid()];
    below.sort();
    assert_eq!(d[0].undecided.to_sorted_vec(), below);
    fetch_links(&mut t, &full);
    assert!(t.missing_links(TAU).is_empty());
    let j = t.judge(TAU, SYNCED);
    assert_eq!(j.node(&s.n4.kid()), NodeStatus::Revoked);
    assert!(j.node(&n3).is_allied());
}

#[test]
fn gap_a_dropped_endorsement_under_last_good_is_fetched() {
    let s = story(9323, false);
    let full = store(&s, &[]);
    // n5's NodeCert never arrived, and the endorsement of it was dropped:
    // `last_good` itself is not held.
    let mut t = store(&s, &[&s.n5_cert, &s.e5]);
    assert!(held_back(&t.judge(TAU, SYNCED).node(&s.n4.kid())));
    assert_eq!(t.missing_links(TAU), vec![s.e5.oid()]);
    // Stored as a link without its NodeCert.
    fetch_links(&mut t, &full);
    assert_eq!(t.judge(TAU, SYNCED).node(&s.n4.kid()), NodeStatus::Revoked);
}

#[test]
fn gap_two_missing_links_are_fetched_one_after_the_other() {
    let s = story(9332, false);
    let full = store(&s, &[]);
    // Both the vote and op3's revocation of n4 are missing: the walk from
    // `last_good` names only the vote until it is stored.
    let mut t = store(&s, &[&s.vote, &s.rev]);
    assert_eq!(t.missing_links(TAU), vec![s.vote.oid()]);
    // Without the revocation nothing revokes n4: allied through op4.
    assert!(t.judge(TAU, SYNCED).node(&s.n4.kid()).is_allied());
    fetch_links(&mut t, &full);
    assert_eq!(t.missing_links(TAU), vec![s.rev.oid()]);
    fetch_links(&mut t, &full);
    assert!(t.missing_links(TAU).is_empty());
    assert_eq!(t.judge(TAU, SYNCED).node(&s.n4.kid()), NodeStatus::Revoked);
}

#[test]
fn gap_a_responder_missing_a_link_refuses_with_0x10() {
    let s = story(9324, false);
    let full = store(&s, &[]);
    let mut t = store(&s, &[&s.n5_cert, &s.e5]);
    let mut rng = SeededRng::new(93240);
    {
        let resp = responder(&s.m, "n1", &t, HS_TAU, SYNCED);
        let init = initiator(
            &s.m,
            &s.n4,
            Creds::Bundle(n4_old_bundle(&s.m)),
            s.m.raw_target("n1"),
        );
        // 0x10, not 0x11: the stranger learns nothing.
        refused_with(handshake(&init, &resp, &mut rng), CLOSE_REFUSED);
    }
    fetch_links(&mut t, &full);
    let resp = responder(&s.m, "n1", &t, HS_TAU, SYNCED);
    let init = initiator(
        &s.m,
        &s.n4,
        Creds::Bundle(n4_old_bundle(&s.m)),
        s.m.raw_target("n1"),
    );
    refused_with(handshake(&init, &resp, &mut rng), CLOSE_REVOKED);
}

#[test]
fn gap_a_joiner_gets_the_chain_run_in_its_kit() {
    let s = story(9325, false);
    let full = store(&s, &[]);
    let mut kit = s.m.kit_for("n1", &["n4", "n3"]);
    kit.set_revocations(full.revocation_set());
    let kit = mm_admission::JoinKit::decode(&kit.encode()).unwrap();
    let joined = kit.trust_set().unwrap();
    assert!(joined.missing_links(TAU).is_empty());
    let j = joined.judge(TAU, SYNCED);
    assert_eq!(j.node(&s.n4.kid()), NodeStatus::Revoked);
    assert!(j.node(&s.m.nodes["n3"].key.kid()).is_allied());
}

#[test]
fn fix_a_root_revoked_operators_run_travels_with_its_operator_cert() {
    let s = story(9326, true);
    let full = store(&s, &[]);
    assert_eq!(
        full.judge(TAU, SYNCED).node(&s.n4.kid()),
        NodeStatus::Revoked
    );
    let set = full.revocation_set().objects;
    let pos = |o: &SignedObject| set.iter().position(|x| x.oid() == o.oid());
    let op3_cert = s.m.ops["op3"].cert.clone().unwrap();
    // The OperatorCert, then the run in cseq order, then the Revocation.
    let (c, v, e) = (
        pos(&op3_cert).unwrap(),
        pos(&s.vote).unwrap(),
        pos(&s.e5).unwrap(),
    );
    assert!(c < v && v < e && e < pos(s.all.last().unwrap()).unwrap());
    let mut kit = s.m.kit_for("n1", &["n3"]);
    kit.revocations = set;
    let kit = mm_admission::JoinKit::decode(&kit.encode()).unwrap();
    let joined = kit.trust_set().unwrap();
    assert!(joined.missing_links(TAU).is_empty());
    assert!(joined.contains(&s.vote.oid()));
    let j = joined.judge(TAU, SYNCED);
    assert_eq!(j.node(&s.n4.kid()), NodeStatus::Revoked);
    assert!(j.node(&s.m.nodes["n3"].key.kid()).is_allied());
}

#[test]
fn fix_the_vote_is_kept_as_a_link_while_a_revocation_pins_the_run() {
    let mut s = story(9327, false);
    let mut t = store(&s, &[]);
    // At T0 + 60 d the vote is past its own liveness, but n3's NodeCert
    // (inside the pin window) and op3's revocation of n4 sit below it.
    assert!(t.kept_as_link(&s.vote.oid(), TAU));
    assert!(t.kept_as_link(&s.vote.oid(), FAR));
    // Nothing above `last_good` is kept as a link: the retirement itself is
    // kept by its own row (a Revocation always is), but a vote that op3's
    // stolen key signs after it is not, once its own row ends.
    let retire = s.all.last().unwrap().clone();
    assert!(t.kept_as_link(&retire.oid(), FAR));
    let late = {
        let o = &s.m.ops["op3"];
        let mut after = Chain {
            next: 7,
            head: Some(retire.oid()),
            last_hlc: hlc(T0 + DAY),
            ..Chain::new()
        };
        mint::suspension_vote(
            &o.key,
            &mut after,
            s.m.mesh,
            SuspensionVote {
                subject: s.m.ops["op4"].key.kid(),
                subject_kind: revoke::OPERATOR,
                reason: 2,
                evidence: vec![],
                note: String::new(),
            },
            hlc(T0 + 2 * DAY),
        )
        .unwrap()
    };
    assert!(t.insert(late.clone()).unwrap().is_stored());
    assert!(t.kept_as_link(&late.oid(), T0 + 20 * DAY), "its own row");
    assert!(!t.kept_as_link(&late.oid(), FAR));
    // Once the root revokes n4 itself, op3's Revocation is redundant and
    // releases the run.
    let signer = s.m.root.signer(&[1, 2, 3]).unwrap();
    let root_rev = mint::revoke_chained(
        &signer,
        &mut s.m.root_chain,
        s.m.mesh,
        Revocation {
            subject: s.n4.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::MISBEHAVIOUR,
            effective: T0,
            last_good: None,
            evidence: vec![],
        },
        hlc(T0 + 2 * DAY),
    )
    .unwrap();
    assert!(t.insert(root_rev).unwrap().is_stored());
    assert!(!t.kept_as_link(&s.vote.oid(), FAR));
    // Inside the pin window n3's NodeCert still keeps it.
    assert!(t.kept_as_link(&s.vote.oid(), TAU));
    assert_eq!(t.judge(FAR, SYNCED).node(&s.n4.kid()), NodeStatus::Revoked);
}

#[test]
fn fix_row_22s_pinned_cert_and_endorsements_are_kept_with_their_runs() {
    let mut s = story(9328, false);
    let mut t = store(&s, &[]);
    // Far past n4's op3 NodeCert's own liveness (not_after + 365 d), the
    // revocation that relies on it keeps it, its quorum's endorsements,
    // and the endorsers' runs above them (n5's NodeCert in op1's chain).
    for o in [&s.rev, &s.moved, &s.e1, &s.e2, &s.n5_cert] {
        assert!(t.kept_as_link(&o.oid(), FAR), "{o:?}");
    }
    let kept = t.kept_links(FAR);
    for o in [&s.rev, &s.moved, &s.e1, &s.e2, &s.vote, &s.e5] {
        assert!(kept.contains(&o.oid()));
    }
    let signer = s.m.root.signer(&[1, 2, 3]).unwrap();
    let root_rev = mint::revoke_chained(
        &signer,
        &mut s.m.root_chain,
        s.m.mesh,
        Revocation {
            subject: s.n4.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::MISBEHAVIOUR,
            effective: T0,
            last_good: None,
            evidence: vec![],
        },
        hlc(T0 + 2 * DAY),
    )
    .unwrap();
    assert!(t.insert(root_rev).unwrap().is_stored());
    for o in [&s.moved, &s.e1, &s.e2] {
        assert!(!t.kept_as_link(&o.oid(), FAR), "{o:?}");
    }
}

#[test]
fn fix_a_thiefs_fork_below_a_gap_holds_back_only_until_the_fetch() {
    let mut s = story(9329, false);
    let full = store(&s, &[]);
    let n3 = s.m.nodes["n3"].key.kid();
    // A thief of op3's retired key signs, at the vote's place, a
    // revocation of op3's honest node n3.
    let mut forked = Chain {
        next: 4,
        head: Some(s.rev.oid()),
        last_hlc: 0,
        ..Chain::new()
    };
    let fork = mint::revoke_chained(
        &s.m.ops["op3"].key,
        &mut forked,
        s.m.mesh,
        Revocation {
            subject: n3,
            subject_kind: revoke::NODE,
            reason: revoke::MISBEHAVIOUR,
            effective: T0,
            last_good: None,
            evidence: vec![],
        },
        hlc(T0) + 4,
    )
    .unwrap();
    s.all.push(fork);
    let mut t = store(&s, &[&s.vote]);
    // Held back by the fork's revocation, not merely undecided.
    let st = t.judge(TAU, SYNCED).node(&n3);
    assert!(held_back(&st), "{st:?}");
    fetch_links(&mut t, &full);
    let j = t.judge(TAU, SYNCED);
    assert!(j.node(&n3).is_allied(), "the fork is off the chain");
    assert_eq!(j.node(&s.n4.kid()), NodeStatus::Revoked);
}

/// Row 22 with row 23: the revoker's NodeCert has its quorum only through
/// an endorsement below a gap in its endorser's revoked chain. Without the
/// hold-back that NodeCert lacks a quorum, rule K does not apply, and the
/// revoked node is allied through its former operator's NodeCert.
#[test]
fn fix_an_undecided_quorum_endorsement_holds_the_node_back() {
    let mut m = Mesh::new(9330);
    // n7: first op4's, endorsed by the root (so op2's chain is not needed
    // for it), then op3's, endorsed by op1 and op2.
    m.add_node(
        "n7",
        "op4",
        &[],
        true,
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0 - DAY),
    );
    let n7 = SigningKey::from_seed(&m.nodes["n7"].key.to_seed());
    let at = hlc(T0);
    let moved = m.cert_for(&n7, "n7", "op3", (T0 - DAY, T0 + 300 * DAY), at);
    let e1 = m.endorse("op1", &moved, at + 1);
    let e2 = m.endorse("op2", &moved, at + 2);
    let o = m.ops.get_mut("op3").unwrap();
    let rev = mint::revoke_chained(
        &o.key,
        &mut o.chain,
        m.mesh,
        Revocation {
            subject: n7.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::MISBEHAVIOUR,
            effective: T0,
            last_good: None,
            evidence: vec![],
        },
        at + 3,
    )
    .unwrap();
    // op2 votes (a link), endorses n1's NodeCert, and retires.
    let op4_kid = m.ops["op4"].key.kid();
    let o = m.ops.get_mut("op2").unwrap();
    let vote = mint::suspension_vote(
        &o.key,
        &mut o.chain,
        m.mesh,
        SuspensionVote {
            subject: op4_kid,
            subject_kind: revoke::OPERATOR,
            reason: 2,
            evidence: vec![],
            note: String::new(),
        },
        at + 4,
    )
    .unwrap();
    let n1_cert = m.nodes["n1"].cert.clone();
    let head = m.endorse("op2", &n1_cert, at + 5);
    let o = m.ops.get_mut("op2").unwrap();
    let op2 = o.key.kid();
    let retire = mint::revoke_chained(
        &o.key,
        &mut o.chain,
        m.mesh,
        Revocation {
            subject: op2,
            subject_kind: revoke::OPERATOR,
            reason: revoke::RETIRED,
            effective: T0 + DAY,
            last_good: Some(head.oid()),
            evidence: vec![],
        },
        hlc(T0 + DAY),
    )
    .unwrap();
    let all = [moved, e1, e2, rev, vote.clone(), head, retire];
    let build = |skip: Option<&SignedObject>| {
        let mut t = m.trust(&["n1", "n2", "n3", "n4", "n7"]);
        for o in all
            .iter()
            .filter(|o| skip.is_none_or(|k| k.oid() != o.oid()))
        {
            assert!(t.insert(o.clone()).unwrap().is_stored(), "{o:?}");
        }
        t
    };
    let full = build(None);
    assert_eq!(full.judge(TAU, SYNCED).node(&n7.kid()), NodeStatus::Revoked);
    let mut t = build(Some(&vote));
    let st = t.judge(TAU, SYNCED).node(&n7.kid());
    assert!(held_back(&st), "{st:?}");
    assert_eq!(t.missing_links(TAU), vec![vote.oid()]);
    fetch_links(&mut t, &full);
    assert_eq!(t.judge(TAU, SYNCED).node(&n7.kid()), NodeStatus::Revoked);
}

/// A Revocation by a NodeCert's own signer, judged per NodeCert (not by
/// rule K), below a gap: the NodeCert above the gap counts, so without the
/// hold-back the revoked node would be allied on it.
#[test]
fn fix_a_revocation_by_the_certs_own_signer_behind_a_gap_holds_it_back() {
    let mut m = Mesh::new(9331);
    let n6 = SigningKey::generate(&mut m.rng);
    let at = hlc(T0);
    // op3's chain: 1 = n3's NodeCert, 2 = n6's NodeCert (to resolve the
    // revocation's signer), 3 = the Revocation of n6, 4 = a vote,
    // 5 = a later NodeCert of n6, endorsed after the Revocation, so rule K
    // does not apply to it.
    let first = m.cert_for(&n6, "n6", "op3", (T0 - DAY, T0 + 300 * DAY), at);
    let op4_kid = m.ops["op4"].key.kid();
    let o = m.ops.get_mut("op3").unwrap();
    let rev = mint::revoke_chained(
        &o.key,
        &mut o.chain,
        m.mesh,
        Revocation {
            subject: n6.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::MISBEHAVIOUR,
            effective: T0,
            last_good: None,
            evidence: vec![],
        },
        at + 1,
    )
    .unwrap();
    let vote = mint::suspension_vote(
        &o.key,
        &mut o.chain,
        m.mesh,
        SuspensionVote {
            subject: op4_kid,
            subject_kind: revoke::OPERATOR,
            reason: 2,
            evidence: vec![],
            note: String::new(),
        },
        at + 2,
    )
    .unwrap();
    let later = m.cert_for(
        &n6,
        "n6",
        "op3",
        (T0 + 2 * DAY, T0 + 300 * DAY),
        hlc(T0 + 2 * DAY),
    );
    let e1 = m.endorse("op1", &later, hlc(T0 + 2 * DAY) + 1);
    let e2 = m.endorse("op2", &later, hlc(T0 + 2 * DAY) + 2);
    let o = m.ops.get_mut("op3").unwrap();
    let op3 = o.key.kid();
    let retire = mint::revoke_chained(
        &o.key,
        &mut o.chain,
        m.mesh,
        Revocation {
            subject: op3,
            subject_kind: revoke::OPERATOR,
            reason: revoke::RETIRED,
            effective: T0 + 3 * DAY,
            last_good: Some(later.oid()),
            evidence: vec![],
        },
        hlc(T0 + 3 * DAY),
    )
    .unwrap();
    let all = [first, rev, vote.clone(), later, e1, e2, retire];
    let build = |skip: Option<&SignedObject>| {
        let mut t = m.trust(&["n1", "n2", "n3"]);
        for o in all
            .iter()
            .filter(|o| skip.is_none_or(|k| k.oid() != o.oid()))
        {
            assert!(t.insert(o.clone()).unwrap().is_stored(), "{o:?}");
        }
        t
    };
    let full = build(None);
    // The Revocation fails §6.8's second part, so it strikes only the
    // NodeCerts its signer signed: not allied, 0x10, never Revoked (design
    // v1.4 row 25 (e)).
    let struck = NodeStatus::NotAllied(STRUCK_BY_ITS_OPERATOR);
    assert_eq!(full.judge(TAU, SYNCED).node(&n6.kid()), struck);
    // A Revocation without rule K's power (no NodeCert a quorum vouched
    // for at its date) pins nothing past the window.
    assert!(!full.kept_as_link(&vote.oid(), FAR));
    let mut t = build(Some(&vote));
    let st = t.judge(TAU, SYNCED).node(&n6.kid());
    assert!(held_back(&st), "{st:?}");
    fetch_links(&mut t, &full);
    assert_eq!(t.judge(TAU, SYNCED).node(&n6.kid()), struck);
}

fn missing(oid: u8, key: u8, kind: LinkKind) -> MissingLink {
    MissingLink {
        oid: Oid([oid; 32]),
        key: Kid([key; 32]),
        last_good: Oid([oid; 32]),
        undecided: Undecided::default(),
        kind,
        senders: if kind == LinkKind::LastGood {
            vec![Sender::Other(Kid([key; 32]))]
        } else {
            vec![]
        },
        vouchers: vec![],
    }
}

/// The order links are asked for in (design v1.4 row 35 (e)), for links
/// built without vouchers, each its key's own group: in turns, each turn
/// the next walk link of each key, then the next `last_good` of each key
/// that its Revocation of itself waits for, whatever their `oid`s; a key's
/// own in `oid` order; no `oid` twice. So neither key 1's made-up
/// `last_good`s nor key 8's many walk links hold back another key's first
/// link.
#[test]
fn links_are_asked_for_one_key_in_turn_walk_links_first() {
    use LinkKind::{LastGood, Walk};
    let links = vec![
        // Key 1 names three made-up `last_good`s that sort lowest.
        missing(1, 1, LastGood),
        missing(2, 1, LastGood),
        missing(3, 1, LastGood),
        // Key 2's own `last_good`, and one it shares with a walk link.
        missing(90, 2, LastGood),
        missing(200, 2, LastGood),
        // Walk links of two revoked keys, sorting above all of them.
        missing(201, 9, Walk),
        missing(200, 8, Walk),
        missing(202, 8, Walk),
        missing(203, 8, Walk),
    ];
    let order: Vec<u8> = MissingLink::fetch_order(&links)
        .iter()
        .map(|o| o.0[0])
        .collect();
    assert_eq!(order, vec![200, 201, 1, 90, 202, 2, 203, 3]);
}

/// Within one key, its `last_good`s go in turns by who sent the
/// Revocations that wait for them (design v1.4 row 35 (e)): the node's own
/// first, then other peers, then the key itself and the nodes it
/// certified, each in id order. So a thief of key 1 who sends many
/// Revocations of it, each naming a made-up `last_good` that sorts low,
/// from the key's own node (peer 1) and from a node the key certified
/// (peer 2), holds back the honest `last_good` (250), sent by peer 9, by
/// nothing; and the `last_good` peer 7 sent, by one place.
#[test]
fn a_keys_last_goods_are_asked_for_one_sender_in_turn() {
    let p = |b: u8| Kid([b; 32]);
    let lg = |oid: u8, senders: Vec<Sender>| MissingLink {
        oid: Oid([oid; 32]),
        key: p(1),
        last_good: Oid([oid; 32]),
        undecided: Undecided::default(),
        kind: LinkKind::LastGood,
        senders,
        vouchers: vec![],
    };
    let mut links: Vec<MissingLink> = (1..=20)
        .map(|i| lg(i, vec![Sender::Under(p(1))]))
        .chain((21..=40).map(|i| lg(i, vec![Sender::Under(p(2))])))
        .collect();
    // The honest one, sent by the thief's node first and an honest peer
    // after; one more sent by peer 7, and one the node itself holds back.
    links.push(lg(250, vec![Sender::Other(p(9)), Sender::Under(p(1))]));
    links.push(lg(240, vec![Sender::Other(p(7))]));
    links.push(lg(230, vec![Sender::Own]));
    // Another key's walk link still goes first.
    links.push(missing(200, 8, LinkKind::Walk));
    let order: Vec<u8> = MissingLink::fetch_order(&links)
        .iter()
        .map(|o| o.0[0])
        .collect();
    assert_eq!(&order[..6], &[200, 230, 240, 250, 1, 21]);
    assert_eq!(order.len(), 44);
}

/// Links go in turns by the keys with standing that vouch for their keys
/// (design v1.4 row 35 (e)): each turn one walk link and then one
/// `last_good` of each such key's group, within a group one key's a turn,
/// the group's own key first. So the six keys that operator key 9 vouches
/// for (a thief of it can mint them), whose made-up `last_good`s sort
/// lowest, and their walk links, take one place of each kind a turn
/// between them: key 50's `last_good` (250), which key 3 vouches for and
/// key 9 too (the thief endorsed it), and key 3's walk link come in the
/// first turn, and key 9's own walk link (240) first of its group, though
/// its minted keys' sort lower. A link with no vouchers is its key's own;
/// keys that nobody with standing vouches for share one group, last.
#[test]
fn links_are_asked_for_one_voucher_group_in_turn() {
    use LinkKind::{LastGood, Walk};
    let vouched = |oid: u8, key: u8, kind: LinkKind, by: &[u8]| MissingLink {
        vouchers: by.iter().map(|b| Kid([*b; 32])).collect(),
        ..missing(oid, key, kind)
    };
    let mut links: Vec<MissingLink> = (1..=6).map(|k| vouched(k, k, LastGood, &[9])).collect();
    links.extend([
        vouched(7, 1, Walk, &[9]),
        vouched(8, 2, Walk, &[9]),
        vouched(240, 9, Walk, &[9]),
        vouched(250, 50, LastGood, &[3, 9]),
        vouched(230, 3, Walk, &[3]),
        missing(100, 60, LastGood),
        MissingLink {
            vouchers: vec![NO_VOUCHER],
            ..missing(101, 70, LastGood)
        },
        MissingLink {
            vouchers: vec![NO_VOUCHER],
            ..missing(102, 71, LastGood)
        },
    ]);
    let order: Vec<u8> = MissingLink::fetch_order(&links)
        .iter()
        .map(|o| o.0[0])
        .collect();
    assert_eq!(
        order,
        vec![230, 240, 250, 1, 100, 101, 7, 2, 102, 8, 3, 4, 5, 6]
    );
}

/// Within a group the group's own key's links take every other place, its
/// first place first, and the other keys' links go in turns by key in the
/// places between (design v1.4 row 35 (e)). Operator key 9's own links
/// (1, 2, 3) and those of keys 5 and 6 that it vouches for: in turns by
/// key, own first, this was 1, 10, 20, 2, 11, 3.
#[test]
fn a_groups_own_key_takes_every_other_place() {
    let lg = |oid: u8, key: u8| MissingLink {
        vouchers: vec![Kid([9; 32])],
        ..missing(oid, key, LinkKind::LastGood)
    };
    let links = vec![
        lg(1, 9),
        lg(2, 9),
        lg(3, 9),
        lg(10, 5),
        lg(11, 5),
        lg(20, 6),
    ];
    let order: Vec<u8> = MissingLink::fetch_order(&links)
        .iter()
        .map(|o| o.0[0])
        .collect();
    assert_eq!(order, vec![1, 10, 2, 20, 3, 11]);
}

/// A stolen operator key's own honest Revocation of itself is not pushed
/// back by the keys the thief mints under it (design v1.4 row 35 (e)).
/// The thief of operator key 0x80 mints 4095 node keys, all in that key's
/// group, each with a Revocation of itself naming a made-up `last_good`,
/// and signs 100 more Revocations of 0x80 itself, each naming a made-up
/// `last_good`, all sent from peer 0x10, which sorts ahead of the honest
/// peer 0x20 that sent the key's honest Revocation of itself. In turns by
/// key, own first, the honest `last_good` came at place 4096 of 4196
/// (counted from 0), past the 4096 that a fetch round asks for, half of
/// them in order; with the key's own links in every other place it comes
/// at place 2, third.
#[test]
fn a_stolen_keys_minted_keys_do_not_push_back_its_own_revocation() {
    let op = Kid([0x80; 32]);
    let (rogue, honest) = (Kid([0x10; 32]), Kid([0x20; 32]));
    let oid = |tag: u8, i: u32| {
        let mut o = [0u8; 32];
        o[0] = tag;
        o[28..].copy_from_slice(&i.to_be_bytes());
        Oid(o)
    };
    let link = |oid: Oid, key: Kid, from: Kid| MissingLink {
        oid,
        key,
        last_good: oid,
        undecided: Undecided::default(),
        kind: LinkKind::LastGood,
        senders: vec![Sender::Other(from)],
        vouchers: vec![op],
    };
    let good = Oid([0xee; 32]);
    let mut links = vec![link(good, op, honest)];
    links.extend((1..=100).map(|i| link(oid(0, i), op, rogue)));
    links.extend((1..=4095u32).map(|i| {
        let mut k = [0u8; 32];
        k[..4].copy_from_slice(&i.to_be_bytes());
        link(oid(1, i), Kid(k), rogue)
    }));
    let order = MissingLink::fetch_order(&links);
    assert_eq!(order.len(), 4196);
    let at = order.iter().position(|o| *o == good).unwrap();
    assert_eq!(at, 2, "the honest last_good at place {at}");
    // The thief's first fake of the key, then its first minted key.
    assert_eq!(&order[..2], &[oid(0, 1), oid(1, 1)]);
}

/// The edges of a group's own key's every other place (design v1.4 row
/// 35 (e)): a group whose own key alone has links keeps them in order, one
/// whose own key has none takes its keys in turns as before, and an `oid`
/// that the own key and another key of its group both wait for comes once,
/// at the first place either lane reaches it.
#[test]
fn a_groups_own_key_lane_edges() {
    let lg = |oid: u8, key: u8, by: u8| MissingLink {
        vouchers: vec![Kid([by; 32])],
        ..missing(oid, key, LinkKind::LastGood)
    };
    let order = |links: &[MissingLink]| -> Vec<u8> {
        MissingLink::fetch_order(links)
            .iter()
            .map(|o| o.0[0])
            .collect()
    };
    // Own key 9 alone.
    assert_eq!(
        order(&[lg(3, 9, 9), lg(1, 9, 9), lg(2, 9, 9)]),
        vec![1, 2, 3]
    );
    // No own links: keys 5 and 6 in turns.
    assert_eq!(
        order(&[lg(10, 5, 9), lg(11, 5, 9), lg(20, 6, 9)]),
        vec![10, 20, 11]
    );
    // Key 5 also waits for 2: the other keys' lane reaches it first, in
    // the first turn, so the own key's next turn finds nothing new.
    assert_eq!(
        order(&[
            lg(1, 9, 9),
            lg(2, 9, 9),
            lg(2, 5, 9),
            lg(11, 5, 9),
            lg(20, 6, 9),
        ]),
        vec![1, 2, 20, 11]
    );
}
