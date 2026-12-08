//! Regression tests for the Architect's second look at the admission pull
//! request (its findings K to O). Each test named after a finding's probe
//! fails on the code before its fix.
//!
//! - K: an operator that a quorum vouched runs a node can revoke it
//!   outright, so a node's current operator removes it even while a former
//!   operator's certificate is valid; such a revocation waits, rather than
//!   being dropped, when only another operator's certificate is held. As
//!   design v1.4 row 22 settles it, the revoker's NodeCert must have had a
//!   quorum (or the root) behind it, and be valid, at the revocation's own
//!   date, which never lapses.
//! - L: a renewal is outside the quota only when the same operator vouched
//!   for the NodeCert it renews, earlier in its chain, so a throwaway
//!   predecessor buys nothing; a responder keeps what keeps a renewal
//!   outside the quota, and a kit carries it (key 8).
//! - M: waiting revocations are checked only against certificates that can
//!   resolve them, and one peer may leave only a few for any one key.
//! - N: gossip bytes carry their peer, so its bounds apply; a joiner's
//!   bundle never adds to the waiting store.
//! - O: the signer refuses a falling `hlc`; a refused bundle keeps only the
//!   certificates that resolved a waiting revocation.

use crate::common;

use common::*;
use mm_admission::auth::Creds;
use mm_admission::cbor::Value;
use mm_admission::ids::Oid;
use mm_admission::mint::{self, Chain};
use mm_admission::object::{Revocation, SignedObject, revoke};
use mm_admission::rng::SeededRng;
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{
    ClockState, Inserted, MAX_PENDING_REVOCATIONS_PER_PEER, NodeStatus, Source,
};

/// A NodeCert for `key` signed by `op`.
fn cert_by(
    m: &mut Mesh,
    op: &str,
    key: &SigningKey,
    name: &str,
    renews: Option<Oid>,
    validity: (u64, u64),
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

/// `op` revokes node `subject` for key compromise.
fn op_revokes(m: &mut Mesh, op: &str, subject: mm_admission::Kid, at: u64) -> SignedObject {
    let o = m.ops.get_mut(op).unwrap();
    mint::revoke_chained(
        &o.key,
        &mut o.chain,
        m.mesh,
        Revocation {
            subject,
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: None,
            evidence: vec![],
        },
        at,
    )
    .unwrap()
}

fn n4_key(m: &Mesh) -> SigningKey {
    SigningKey::from_seed(&m.nodes["n4"].key.to_seed())
}

/// n4's original bundle: its op4 NodeCert, op1's and op2's endorsements,
/// and the OperatorCerts.
fn n4_old_bundle(m: &Mesh) -> Vec<SignedObject> {
    let mut b = vec![m.nodes["n4"].cert.clone()];
    b.extend(m.nodes["n4"].endorsements.iter().cloned());
    b.extend(m.op_certs());
    b
}

// ---------------------------------------------------------------------------
// K. A node revoked by its current operator stays revoked, whatever a former
// operator's certificate says.
// ---------------------------------------------------------------------------

/// n4 moves from op4 to op3: op3 issues it a NodeCert, endorsed by op1 and
/// op2, while the op4 one is still valid.
fn n4_moves_to_op3(m: &mut Mesh, validity: (u64, u64)) -> [SignedObject; 3] {
    let key = n4_key(m);
    let at = hlc(T0);
    let moved = cert_by(m, "op3", &key, "n4", None, validity, at);
    let e1 = m.endorse("op1", &moved, at + 1);
    let e2 = m.endorse("op2", &moved, at + 2);
    [moved, e1, e2]
}

// Probe e2_observe_* turned round: before the fix n4 stayed allied through
// the op4 certificate, and a thief with n4's key and the old bundle was
// admitted.
#[test]
fn k_the_current_operators_revocation_outlasts_a_former_operators_cert() {
    let mut m = Mesh::new(805);
    let mut rng = SeededRng::new(8050);
    let n4 = n4_key(&m);
    let moved = n4_moves_to_op3(&mut m, (T0 - DAY, T0 + 300 * DAY));
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in moved {
        assert!(t.insert(o).unwrap().is_stored());
    }
    assert!(t.judge(T0 + 10, SYNCED).node(&n4.kid()).is_allied());
    let rev = op_revokes(&mut m, "op3", n4.kid(), hlc(T0) + 3);
    assert!(t.insert(rev).unwrap().is_stored());
    assert_eq!(
        t.judge(T0 + 10, SYNCED).node(&n4.kid()),
        NodeStatus::Revoked
    );
    // The thief dials with the old op4 bundle in mode 4: 0x11, to the key
    // that is revoked.
    let init = initiator(
        &m,
        &n4,
        Creds::Bundle(n4_old_bundle(&m)),
        m.raw_target("n1"),
    );
    let resp = responder(&m, "n1", &t, T0 + 10, SYNCED);
    refused_with(handshake(&init, &resp, &mut rng), CLOSE_REVOKED);
}

// Before the fix the waiting revocation was dropped as "not authorised" the
// moment the op4 certificate arrived, so the order of arrival undid it.
#[test]
fn k_a_waiting_revocation_survives_a_former_operators_cert_arriving_first() {
    let mut m = Mesh::new(806);
    let n4 = n4_key(&m);
    let moved = n4_moves_to_op3(&mut m, (T0 - DAY, T0 + 300 * DAY));
    let rev = op_revokes(&mut m, "op3", n4.kid(), hlc(T0) + 3);
    let mut t = m.genesis_trust();
    assert_eq!(t.insert(rev.clone()).unwrap(), Inserted::Pending);
    // n4's old op4 certificate and endorsements arrive first.
    for o in n4_old_bundle(&m) {
        let _ = t.insert(o).unwrap();
    }
    assert_eq!(t.pending_len(), 1, "the revocation still waits");
    assert!(t.judge(T0 + 10, SYNCED).node(&n4.kid()).is_allied());
    // Then the op3 certificate resolves it.
    let [cert, e1, e2] = moved;
    match t.insert(cert).unwrap() {
        Inserted::Stored { also, .. } => assert_eq!(also, vec![rev.oid()]),
        other => panic!("op3's NodeCert not stored: {other:?}"),
    }
    for e in [e1, e2] {
        assert!(t.insert(e).unwrap().is_stored());
    }
    assert_eq!(t.pending_len(), 0);
    assert_eq!(
        t.judge(T0 + 10, SYNCED).node(&n4.kid()),
        NodeStatus::Revoked
    );
}

// A node that joins after the move and the revocation, by a kit, refuses n4
// too. Before the fix its kit carried op3's NodeCert of n4 but not that
// certificate's endorsements, so the joiner could not see that op3 could
// admit n4, and the old op4 bundle got in.
#[test]
fn k_a_joiner_applies_the_revocation_from_its_kit() {
    let mut m = Mesh::new(810);
    let n4 = n4_key(&m);
    let moved = n4_moves_to_op3(&mut m, (T0 - DAY, T0 + 300 * DAY));
    let rev = op_revokes(&mut m, "op3", n4.kid(), hlc(T0) + 3);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in moved.into_iter().chain([rev]) {
        assert!(t.insert(o).unwrap().is_stored());
    }
    let mut kit = m.kit_for("n1", &["n2"]);
    kit.set_revocations(t.revocation_set());
    let kit = mm_admission::JoinKit::decode(&kit.encode()).unwrap();
    let joined = kit.trust_set().unwrap();
    assert_eq!(joined.pending_len(), 0, "every revocation verifies at once");
    // The thief's old op4 bundle, judged as a mode-4 responder judges it.
    let overlay = joined.overlay(&n4_old_bundle(&m));
    assert_eq!(
        overlay.judge(T0 + 10, SYNCED).node(&n4.kid()),
        NodeStatus::Revoked
    );
}

// Design row 22 (a), turning round row 17's test of an unendorsed NodeCert:
// a NodeCert nobody endorsed gives no power to revoke the node, however it
// was minted, so a kept join request lets nobody remove the node alone. Its
// signer's revocation still strikes the NodeCert it signed (row 15).
#[test]
fn k_an_unendorsed_cert_gives_no_power_to_revoke() {
    let mut m = Mesh::new(807);
    let n4 = n4_key(&m);
    let lone = cert_by(
        &mut m,
        "op3",
        &n4,
        "n4",
        None,
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0),
    );
    let rev = op_revokes(&mut m, "op3", n4.kid(), hlc(T0) + 1);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [lone, rev] {
        assert!(t.insert(o).unwrap().is_stored());
    }
    match t.judge(T0 + 10, SYNCED).node(&n4.kid()) {
        NodeStatus::Allied(p) => assert_eq!(p.node_cert, m.nodes["n4"].cert.oid()),
        other => panic!("n4 should stay allied through op4's NodeCert: {other:?}"),
    }
}

// Row 22 (b), the Architect's gap-2 probe turned round: before it, op3's
// revocation stopped counting once op3's NodeCert expired, and n4 was allied
// again through op4's longer NodeCert. The test is made at the revocation's
// own date, so the result never changes with the clock.
#[test]
fn k_a_revocation_outlasts_the_revokers_cert() {
    let mut m = Mesh::new(812);
    let n4 = n4_key(&m);
    let moved = n4_moves_to_op3(&mut m, (T0 - DAY, T0 + 30 * DAY));
    let rev = op_revokes(&mut m, "op3", n4.kid(), hlc(T0) + 3);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in moved.into_iter().chain([rev]) {
        assert!(t.insert(o).unwrap().is_stored());
    }
    for (tau, clock) in [
        (T0 + 10, SYNCED),
        (T0 + 60 * DAY, SYNCED),
        (T0 + 60 * DAY, ClockState::Unsynced),
    ] {
        assert_eq!(
            t.judge(tau, clock).node(&n4.kid()),
            NodeStatus::Revoked,
            "at {tau} ({clock:?})"
        );
    }
}

// Row 22 (b): the quorum must be complete by the revocation's date. Here
// op1 and op2 endorse op3's NodeCert a day after op3 revoked n4, so op3 had
// no power when it revoked, and n4 stays allied through op4's NodeCert.
#[test]
fn k_a_revocation_dated_before_the_quorum_gives_no_power() {
    let mut m = Mesh::new(813);
    let n4 = n4_key(&m);
    let moved = cert_by(
        &mut m,
        "op3",
        &n4,
        "n4",
        None,
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0),
    );
    let rev = op_revokes(&mut m, "op3", n4.kid(), hlc(T0) + 1);
    let e1 = m.endorse("op1", &moved, hlc(T0 + DAY));
    let e2 = m.endorse("op2", &moved, hlc(T0 + DAY) + 1);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [moved, rev, e1, e2] {
        assert!(t.insert(o).unwrap().is_stored());
    }
    match t.judge(T0 + 2 * DAY, SYNCED).node(&n4.kid()) {
        NodeStatus::Allied(p) => assert_eq!(p.node_cert, m.nodes["n4"].cert.oid()),
        other => panic!("n4 should stay allied through op4's NodeCert: {other:?}"),
    }
}

// Row 22 (b): the revoker's NodeCert must be valid at the revocation's
// date, not at τ. op3's endorsed NodeCert starts 100 days after its
// revocation: no power then, and none later when the NodeCert is valid.
#[test]
fn k_a_revocation_dated_outside_the_certs_validity_gives_no_power() {
    let mut m = Mesh::new(808);
    let n4 = n4_key(&m);
    let later = cert_by(
        &mut m,
        "op3",
        &n4,
        "n4",
        None,
        (T0 + 100 * DAY, T0 + 300 * DAY),
        hlc(T0),
    );
    let e1 = m.endorse("op1", &later, hlc(T0) + 1);
    let e2 = m.endorse("op2", &later, hlc(T0) + 2);
    let rev = op_revokes(&mut m, "op3", n4.kid(), hlc(T0) + 3);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [later, e1, e2, rev] {
        assert!(t.insert(o).unwrap().is_stored());
    }
    for tau in [T0 + 10, T0 + 150 * DAY] {
        match t.judge(tau, SYNCED).node(&n4.kid()) {
            NodeStatus::Allied(p) => assert_eq!(p.node_cert, m.nodes["n4"].cert.oid()),
            other => panic!("n4 should stay allied through op4's NodeCert at {tau}: {other:?}"),
        }
    }
}

// Row 22 (b): a revocation that counts stops only if the vouching itself is
// struck. op1 revokes its own key with a `last_good` before its endorsement
// of op3's NodeCert: op3's NodeCert loses its quorum, and with it op3's
// power to revoke n4.
#[test]
fn k_a_struck_endorsement_ends_the_power_to_revoke() {
    let mut m = Mesh::new(814);
    let n4 = n4_key(&m);
    let op1_before = m.ops["op1"].chain.head;
    let moved = n4_moves_to_op3(&mut m, (T0 - DAY, T0 + 300 * DAY));
    let rev = op_revokes(&mut m, "op3", n4.kid(), hlc(T0) + 3);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in moved.into_iter().chain([rev]) {
        assert!(t.insert(o).unwrap().is_stored());
    }
    assert_eq!(
        t.judge(T0 + 10, SYNCED).node(&n4.kid()),
        NodeStatus::Revoked
    );
    let op1 = m.ops.get_mut("op1").unwrap();
    let op1_kid = op1.key.kid();
    let struck = mint::revoke_chained(
        &op1.key,
        &mut op1.chain,
        m.mesh,
        Revocation {
            subject: op1_kid,
            subject_kind: revoke::OPERATOR,
            reason: revoke::COMPROMISE,
            // After op1's endorsement of op3's NodeCert: only `last_good`
            // strikes it.
            effective: T0 + 5,
            last_good: op1_before,
            evidence: vec![],
        },
        hlc(T0 + 10),
    )
    .unwrap();
    assert!(t.insert(struck).unwrap().is_stored());
    match t.judge(T0 + 10, SYNCED).node(&n4.kid()) {
        NodeStatus::Allied(p) => assert_eq!(p.node_cert, m.nodes["n4"].cert.oid()),
        other => panic!("op3's revocation should no longer count: {other:?}"),
    }
}

// Row 22 (b), "whatever the clock state": a reviewer of this change found
// that an unsynced node skipped the endorsers' certification bounds (rule 2),
// so it counted a revocation that the same node, once synced, did not. Here
// op4 is certified only until a day before it endorses op3's NodeCert, so
// op3 had no quorum when it revoked n4, at every node.
#[test]
fn k_the_power_to_revoke_does_not_depend_on_the_clock_state() {
    let mut m = Mesh::new(818);
    let n4 = n4_key(&m);
    let signer = m.root.signer(&[2, 3, 4]).unwrap();
    let op4_cert = mint::operator_cert(
        &signer,
        &mut m.root_chain,
        m.mesh,
        &m.ops["op4"].key,
        "op4",
        mm_admission::object::rights::ENDORSE,
        (T0 - 20 * DAY, T0 - DAY),
        hlc(T0 - 20 * DAY),
    )
    .unwrap();
    let at = hlc(T0);
    let moved = cert_by(
        &mut m,
        "op3",
        &n4,
        "n4",
        None,
        (T0 - DAY, T0 + 300 * DAY),
        at,
    );
    let e1 = m.endorse("op1", &moved, at + 1);
    let e4 = m.endorse("op4", &moved, at + 2);
    let rev = op_revokes(&mut m, "op3", n4.kid(), at + 3);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [op4_cert, moved, e1, e4, rev] {
        assert!(t.insert(o).unwrap().is_stored());
    }
    for clock in [SYNCED, ClockState::Unsynced] {
        match t.judge(T0 + 10, clock).node(&n4.kid()) {
            NodeStatus::Allied(p) => assert_eq!(p.node_cert, m.nodes["n4"].cert.oid()),
            other => panic!("op3 had no quorum when it revoked ({clock:?}): {other:?}"),
        }
    }
}

// Row 22 (b) with a root endorsement: the root's earliest counting
// endorsement dates its vouching, whatever order the endorsements arrived
// in. A reviewer of this change found that the last one stored was used.
#[test]
fn k_the_roots_earliest_endorsement_dates_its_vouching() {
    let mut m = Mesh::new(819);
    let n4 = n4_key(&m);
    let at = hlc(T0);
    let moved = cert_by(
        &mut m,
        "op3",
        &n4,
        "n4",
        None,
        (T0 - DAY, T0 + 300 * DAY),
        at,
    );
    let signer = m.root.signer(&[1, 3, 5]).unwrap();
    let early = mint::endorse(&signer, &mut m.root_chain, m.mesh, &moved, 0, at + 1).unwrap();
    let late = mint::endorse(
        &signer,
        &mut m.root_chain,
        m.mesh,
        &moved,
        0,
        hlc(T0 + 5 * DAY),
    )
    .unwrap();
    let rev = op_revokes(&mut m, "op3", n4.kid(), at + 3);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [moved, early, late, rev] {
        assert!(t.insert(o).unwrap().is_stored());
    }
    assert_eq!(
        t.judge(T0 + 6 * DAY, SYNCED).node(&n4.kid()),
        NodeStatus::Revoked
    );
}

// The other side of the same rule: op1's key revoked with a `last_good`
// that keeps its endorsement of op3's NodeCert leaves op3's revocation
// counting.
#[test]
fn k_an_endorsers_revocation_that_keeps_its_endorsement_leaves_the_power() {
    let mut m = Mesh::new(820);
    let n4 = n4_key(&m);
    let moved = n4_moves_to_op3(&mut m, (T0 - DAY, T0 + 300 * DAY));
    let op1_after = m.ops["op1"].chain.head;
    let rev = op_revokes(&mut m, "op3", n4.kid(), hlc(T0) + 3);
    let op1 = m.ops.get_mut("op1").unwrap();
    let op1_kid = op1.key.kid();
    let retired = mint::revoke_chained(
        &op1.key,
        &mut op1.chain,
        m.mesh,
        Revocation {
            subject: op1_kid,
            subject_kind: revoke::OPERATOR,
            reason: revoke::RETIRED,
            effective: T0 + 5,
            last_good: op1_after,
            evidence: vec![],
        },
        hlc(T0 + 10),
    )
    .unwrap();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in moved.into_iter().chain([rev, retired]) {
        assert!(t.insert(o).unwrap().is_stored());
    }
    assert_eq!(
        t.judge(T0 + 10, SYNCED).node(&n4.kid()),
        NodeStatus::Revoked
    );
}

// Row 22: kit key 7 now carries the endorsements behind an operator's node
// revocation, so a joiner can see the quorum; key 8 takes NodeCerts,
// Endorsements and OperatorCerts only; a kit written before key 8 existed
// still decodes, with no renewals.
#[test]
fn k_kit_keys_7_and_8_take_the_types_row_22_names() {
    let m = Mesh::new(815);
    let mut kit = m.kit_for("n4", &["n1"]);
    kit.revocations = vec![m.nodes["n4"].endorsements[0].clone()];
    assert!(mm_admission::JoinKit::decode(&kit.encode()).is_ok());
    let mut kit = m.kit_for("n4", &["n1"]);
    kit.renewals = vec![m.nodes["n1"].keys.clone()];
    assert!(mm_admission::JoinKit::decode(&kit.encode()).is_err());
    let mut kit = m.kit_for("n4", &["n1"]);
    kit.renewals = vec![
        m.nodes["n1"].cert.clone(),
        m.nodes["n1"].endorsements[0].clone(),
    ];
    let back = mm_admission::JoinKit::decode(&kit.encode()).unwrap();
    assert_eq!(back, kit);
    let Value::Map(mut f) = mm_admission::cbor::decode(&kit.encode(), 1 << 20).unwrap() else {
        panic!("a kit is a map");
    };
    f.retain(|(k, _)| *k != 8);
    let old = mm_admission::JoinKit::decode(&mm_admission::cbor::encode(&Value::Map(f))).unwrap();
    assert!(old.renewals.is_empty());
    assert_eq!(old.node_cert, kit.node_cert);
}

// ---------------------------------------------------------------------------
// L. A renewal is outside the quota only for an operator that vouched for
// the NodeCert it renews.
// ---------------------------------------------------------------------------

// Probe c2_observe_* turned round: with quota 1 used, three new keys each
// given a never-endorsed throwaway predecessor were allied 3/3 before the
// fix.
#[test]
fn l_a_throwaway_predecessor_does_not_escape_the_quota() {
    let mut m = Mesh::new_with(803, vec![(2, Value::Uint(1))]);
    let mut ids = Vec::new();
    let mut objs = Vec::new();
    for i in 0..3 {
        let k = SigningKey::generate(&mut m.rng);
        let at = hlc(T0) + 10 * i;
        let validity = (T0 - DAY, T0 + 300 * DAY);
        let x0 = cert_by(&mut m, "op4", &k, &format!("t{i}"), None, validity, at);
        let x1 = cert_by(
            &mut m,
            "op4",
            &k,
            &format!("t{i}"),
            Some(x0.oid()),
            validity,
            at + 1,
        );
        let e1 = m.endorse("op1", &x1, at + 2);
        let e2 = m.endorse("op2", &x1, at + 3);
        ids.push(k.kid());
        objs.extend([x0, x1, e1, e2]);
    }
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in objs {
        assert!(t.insert(o).unwrap().is_stored());
    }
    let j = t.judge(T0 + 10, SYNCED);
    let allied = ids.iter().filter(|id| j.node(id).is_allied()).count();
    assert_eq!(allied, 0, "quota 1 already used by op1 and op2");
    assert!(j.node(&m.nodes["n4"].key.kid()).is_allied());
}

// An honest renewal: op1 and op2 endorsed z's first NodeCert, so their
// renewal endorsements stay outside the quota and take no slot from a later
// admission.
#[test]
fn l_a_renewal_by_operators_that_vouched_is_outside_the_quota() {
    let mut m = Mesh::new_with(809, vec![(2, Value::Uint(2))]);
    let z = SigningKey::generate(&mut m.rng);
    let w = SigningKey::generate(&mut m.rng);
    // op1 and op2 each used one slot on n4 already.
    let at = hlc(T0 - DAY) + 10;
    let x0 = cert_by(&mut m, "op4", &z, "z", None, (T0 - DAY, T0 - DAY / 2), at);
    let x0e1 = m.endorse("op1", &x0, at + 1);
    let x0e2 = m.endorse("op2", &x0, at + 2);
    let at = hlc(T0 - DAY / 2);
    let x1 = cert_by(
        &mut m,
        "op4",
        &z,
        "z",
        Some(x0.oid()),
        (T0 - DAY / 2, T0 + 100 * DAY),
        at,
    );
    let x1e1 = m.endorse("op1", &x1, at + 1);
    let x1e2 = m.endorse("op2", &x1, at + 2);
    // A third admission by op1 and op2 in the window is over quota 2.
    let wc = cert_by(
        &mut m,
        "op4",
        &w,
        "w",
        None,
        (T0 - DAY, T0 + 100 * DAY),
        at + 3,
    );
    let we1 = m.endorse("op1", &wc, at + 4);
    let we2 = m.endorse("op2", &wc, at + 5);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [x0, x0e1, x0e2, x1.clone(), x1e1, x1e2, wc, we1, we2] {
        assert!(t.insert(o).unwrap().is_stored());
    }
    let j = t.judge(T0, SYNCED);
    match j.node(&z.kid()) {
        NodeStatus::Allied(p) => assert_eq!(p.node_cert, x1.oid(), "through the renewal"),
        other => panic!("z should be allied by its renewal: {other:?}"),
    }
    assert!(
        !j.node(&w.kid()).is_allied(),
        "the renewal took no quota slot, the two admissions did"
    );
}

// ---------------------------------------------------------------------------
// M. Waiting revocations are indexed by what they wait for.
// ---------------------------------------------------------------------------

/// A revocation of a random node by a random key: waits for a NodeCert that
/// will never come.
fn junk_rev(m: &Mesh, rng: &mut SeededRng) -> SignedObject {
    let k = SigningKey::generate(rng);
    let subject = SigningKey::generate(rng).kid();
    mint::revoke_self(
        &k,
        m.mesh,
        Revocation {
            subject,
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: None,
            evidence: vec![],
        },
        hlc(T0),
    )
    .unwrap()
}

// Waiting entries are found by what they wait for: storing other
// certificates leaves them alone, and the NodeCert that names one resolves
// exactly that one, among a peer's full bound of junk.
#[test]
fn m_a_certificate_resolves_only_what_waits_for_it() {
    let mut m = Mesh::new(820);
    let mut rng = SeededRng::new(8201);
    let flooder = Source::Peer(m.nodes["n3"].key.kid());
    let n4 = m.nodes["n4"].key.kid();
    let mut t = m.genesis_trust();
    for _ in 0..MAX_PENDING_REVOCATIONS_PER_PEER {
        assert_eq!(
            t.insert_from(junk_rev(&m, &mut rng), flooder).unwrap(),
            Inserted::Pending
        );
    }
    let rev = op_revokes(&mut m, "op4", n4, hlc(T0));
    let peer = Source::Peer(m.nodes["n2"].key.kid());
    assert_eq!(t.insert_from(rev.clone(), peer).unwrap(), Inserted::Pending);
    let waiting = t.pending_len();
    m.add_node(
        "x",
        "op3",
        &["op1", "op2"],
        false,
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0 - DAY),
    );
    let x = &m.nodes["x"];
    for o in std::iter::once(&x.cert).chain(&x.endorsements) {
        match t.insert(o.clone()).unwrap() {
            Inserted::Stored { also, .. } => assert!(also.is_empty()),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(t.pending_len(), waiting);
    // Row 35 (a): op4's key gets standing from n4's NodeCert only once an
    // Endorsement anchors it, and that Endorsement resolves the Revocation.
    // One endorsement: still no quorum vouches for the NodeCert here.
    match t.insert(m.nodes["n4"].cert.clone()).unwrap() {
        Inserted::Stored { also, .. } => assert!(also.is_empty()),
        other => panic!("{other:?}"),
    }
    match t.insert(m.nodes["n4"].endorsements[0].clone()).unwrap() {
        Inserted::Stored { also, .. } => assert_eq!(also, vec![rev.oid()]),
        other => panic!("{other:?}"),
    }
    assert_eq!(t.pending_len(), waiting - 1);
    assert!(t.contains(&rev.oid()));
    // op4's Revocation strikes its own NodeCert of n4, which no quorum
    // vouched for here: not allied, 0x10, never Revoked (design v1.4 row
    // 25 (e)).
    let st = t.judge(T0 + 10, SYNCED).node(&n4);
    assert_eq!(st.refusal_code(), Some(CLOSE_REFUSED), "{st:?}");
}

// Probe b2_observe_* turned round. Timing, so behind slow-tests:
//   cargo test -p mm-admission --locked --features slow-tests --release \
//     --test review_second_look m_
#[cfg(feature = "slow-tests")]
#[test]
fn m_a_full_waiting_list_costs_a_store_or_a_joiners_attempt_nothing() {
    use mm_admission::rng::Rng;
    use std::time::Instant;

    fn time_case(waiting: usize) -> (f64, f64) {
        let mut m = Mesh::new(820);
        let mut rng = SeededRng::new(8200);
        let mut t = m.genesis_trust();
        let flooder = Source::Peer(m.nodes["n3"].key.kid());
        for _ in 0..waiting {
            assert_eq!(
                t.insert_from(junk_rev(&m, &mut rng), flooder).unwrap(),
                Inserted::Pending
            );
        }
        let mut objs = Vec::new();
        for i in 0..5 {
            m.add_node(
                &format!("x{i}"),
                "op3",
                &["op1", "op2"],
                false,
                (T0 - DAY, T0 + 300 * DAY),
                hlc(T0 - DAY + i),
            );
            let n = &m.nodes[&format!("x{i}")];
            objs.push(n.cert.clone());
            objs.extend(n.endorsements.iter().cloned());
            objs.push(n.keys.clone());
        }
        let count = objs.len();
        let start = Instant::now();
        for o in objs {
            let _ = t.insert(o).unwrap();
        }
        let per_insert = start.elapsed().as_secs_f64() * 1000.0 / count as f64;
        // A joiner's mode-4 attempt: n4 with its own kit, judged against
        // the waiting list. This junk waits for keys nobody certifies, so
        // the attempt checks none of it; junk keyed to the joiner's own
        // keys is checked once and then dropped (finding M2, in
        // trust_rows.rs).
        let n4 = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
        let kit = m.kit_for("n4", &["n1"]);
        let init = initiator(&m, &n4, Creds::Bundle(kit.bundle()), m.raw_target("n1"));
        let resp = responder(&m, "n1", &t, T0, SYNCED);
        let mut e_i = [0u8; 32];
        rng.fill(&mut e_i);
        let (bytes, _) = init.auth_init(&e_i, &mut rng).unwrap();
        let rounds = 10;
        let start = Instant::now();
        for _ in 0..rounds {
            assert!(resp.respond(&bytes, &e_i, &[8; 32], &mut rng).is_ok());
        }
        let per_attempt = start.elapsed().as_secs_f64() * 1000.0 / rounds as f64;
        (per_insert, per_attempt)
    }

    let (i0, a0) = time_case(0);
    let (i1, a1) = time_case(MAX_PENDING_REVOCATIONS_PER_PEER);
    eprintln!(
        "waiting 0: {i0:.3} ms per insert, {a0:.3} ms per attempt; \
         waiting {MAX_PENDING_REVOCATIONS_PER_PEER}: {i1:.3} ms per insert, {a1:.3} ms per attempt"
    );
    // Before the fix: about 1000 times slower. Allow noise, not growth.
    assert!(i1 < 5.0 * i0 + 1.0, "insert {i0:.3} -> {i1:.3} ms");
    assert!(a1 < 5.0 * a0 + 1.0, "attempt {a0:.3} -> {a1:.3} ms");
}

// ---------------------------------------------------------------------------
// N. The storing paths a peer can reach are bounded.
// ---------------------------------------------------------------------------

// Probe b3_observe_* turned round: before the fix insert_bytes recorded
// gossip as the node's own, and 4146 junk revocations all waited.
#[test]
fn n_gossip_bytes_carry_their_peer_and_its_bound() {
    let m = Mesh::new(821);
    let mut rng = SeededRng::new(8210);
    let mut t = m.genesis_trust();
    let peer = Source::Peer(m.nodes["n3"].key.kid());
    for _ in 0..MAX_PENDING_REVOCATIONS_PER_PEER {
        let r = junk_rev(&m, &mut rng);
        assert_eq!(
            t.insert_bytes(&r.encode(), peer).unwrap(),
            Inserted::Pending
        );
    }
    let r = junk_rev(&m, &mut rng);
    assert!(t.insert_bytes(&r.encode(), peer).is_err(), "past the bound");
    assert_eq!(t.pending_len(), MAX_PENDING_REVOCATIONS_PER_PEER);
    // The node's own objects are not bounded.
    assert_eq!(
        t.insert_bytes(&r.encode(), Source::Local).unwrap(),
        Inserted::Pending
    );
}

// Before the fix absorb held what did not verify, as the node's own.
#[test]
fn n_absorbing_a_bundle_never_adds_to_the_waiting_store() {
    let m = Mesh::new(822);
    let mut rng = SeededRng::new(8220);
    let mut t = m.genesis_trust();
    let stored = t.absorb(vec![junk_rev(&m, &mut rng), junk_rev(&m, &mut rng)]);
    assert!(stored.is_empty());
    assert_eq!(t.pending_len(), 0);
}

// ---------------------------------------------------------------------------
// O. Smaller points.
// ---------------------------------------------------------------------------

// Before the fix the signer signed a falling hlc, which forks its own chain.
#[test]
fn o_the_signer_refuses_a_falling_hlc() {
    let m = Mesh::new(823);
    let op = &m.ops["op1"];
    let mut chain = Chain::new();
    let a = mint::endorse(&op.key, &mut chain, m.mesh, &m.nodes["n1"].cert, 0, hlc(T0)).unwrap();
    let before = chain.clone();
    assert!(
        mint::endorse(
            &op.key,
            &mut chain,
            m.mesh,
            &m.nodes["n2"].cert,
            0,
            hlc(T0) - 1
        )
        .is_err()
    );
    assert_eq!(chain, before, "a refused statement leaves the chain alone");
    // The same hlc again is fine.
    let b = mint::endorse(&op.key, &mut chain, m.mesh, &m.nodes["n2"].cert, 0, hlc(T0)).unwrap();
    assert_eq!(chain.head, Some(b.oid()));
    assert_ne!(a.oid(), b.oid());
}

// Before the fix a refused bundle that resolved a waiting revocation had
// every verified certificate it carried stored, not only the resolver. An
// operator's revocation of a node also keeps the bundle's endorsements of
// that operator's NodeCert, with their endorsers' OperatorCerts, which
// §6.8's test needs (finding F7 of the review of pull request #13).
#[test]
fn o_a_refused_bundle_keeps_only_the_resolvers() {
    let mut m = Mesh::new(824);
    let mut rng = SeededRng::new(8240);
    let n4 = n4_key(&m);
    let rev = op_revokes(&mut m, "op4", n4.kid(), hlc(T0));
    // A genuine NodeCert of another node, with nothing to resolve.
    let x = SigningKey::generate(&mut m.rng);
    let extra = cert_by(&mut m, "op3", &x, "x", None, (T0 - DAY, T0 + DAY), hlc(T0));
    let mut t = m.genesis_trust();
    assert_eq!(t.insert(rev.clone()).unwrap(), Inserted::Pending);
    let mut bundle = n4_old_bundle(&m);
    bundle.push(extra.clone());
    let init = initiator(&m, &n4, Creds::Bundle(bundle), m.raw_target("n1"));
    let resp = responder(&m, "n1", &t, T0 + 10, SYNCED);
    let r = refused_with(handshake(&init, &resp, &mut rng), CLOSE_REVOKED);
    let mut kept: Vec<Oid> = r.store.iter().map(SignedObject::oid).collect();
    kept.sort();
    // The endorsers' OperatorCerts are held already, so the bundle's are
    // not kept again.
    let mut want: Vec<Oid> = vec![m.nodes["n4"].cert.oid(), rev.oid()];
    want.extend(m.nodes["n4"].endorsements.iter().map(SignedObject::oid));
    want.sort();
    assert_eq!(kept, want);
    t.absorb(r.store);
    assert_eq!(t.pending_len(), 0);
    assert!(!t.contains(&extra.oid()));
    for e in &m.nodes["n4"].endorsements {
        assert!(t.contains(&e.oid()));
    }
}

// Design row 17 and §8.3: a renewal admitted in mode 4 on rule L stays
// allied once stored, so the responder keeps the predecessor and the
// renewing operators' endorsements of it from the bundle.
#[test]
fn l_mode_4_keeps_what_keeps_a_renewal_outside_the_quota() {
    let mut m = Mesh::new_with(811, vec![(2, Value::Uint(1))]);
    let mut rng = SeededRng::new(8110);
    let n4 = n4_key(&m);
    let old = m.nodes["n4"].cert.clone();
    let renewed = cert_by(
        &mut m,
        "op4",
        &n4,
        "n4",
        Some(old.oid()),
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0),
    );
    // op1 and op2 used their quota of 1 on n4's admission.
    let e1 = m.endorse("op1", &renewed, hlc(T0) + 1);
    let e2 = m.endorse("op2", &renewed, hlc(T0) + 2);
    // The responder holds none of n4's objects.
    let mut t = m.genesis_trust();
    let mut bundle = vec![renewed.clone(), e1, e2];
    bundle.extend(m.op_certs());
    bundle.push(old.clone());
    bundle.extend(m.nodes["n4"].endorsements.iter().cloned());
    let a = {
        let init = initiator(&m, &n4, Creds::Bundle(bundle), m.raw_target("n1"));
        let resp = responder(&m, "n1", &t, T0, SYNCED);
        handshake(&init, &resp, &mut rng).expect("renewed n4 admitted")
    };
    for e in &m.nodes["n4"].endorsements {
        assert!(a.to_store.iter().any(|o| o.oid() == e.oid()));
    }
    t.absorb(a.to_store);
    match t.judge(T0, SYNCED).node(&n4.kid()) {
        NodeStatus::Allied(p) => assert_eq!(p.node_cert, renewed.oid()),
        other => panic!("still allied once its bundle is stored: {other:?}"),
    }
}

/// Node z, renewed: its earlier NodeCert (expired before T0) endorsed by
/// op1 and op2 after their endorsements of n4, so with a quota of 2 per
/// operator those two count and op1's and op2's later admission of node x
/// is over quota; then z's renewal, with op1's and op2's kind-2
/// endorsements, outside the quota only while z's earlier endorsements are
/// held.
struct Renewal {
    key: SigningKey,
    old: SignedObject,
    old_endorsements: Vec<SignedObject>,
    renewed: SignedObject,
    endorsements: Vec<SignedObject>,
    x: Vec<SignedObject>,
}

fn renewal_with_quota_used(m: &mut Mesh) -> Renewal {
    let key = SigningKey::generate(&mut m.rng);
    let at = hlc(T0 - DAY) + 10;
    let old = cert_by(m, "op4", &key, "z", None, (T0 - 2 * DAY, T0 - DAY / 2), at);
    let old_endorsements = vec![
        m.endorse("op1", &old, at + 1),
        m.endorse("op2", &old, at + 2),
    ];
    m.add_node(
        "x",
        "op3",
        &["op1", "op2"],
        false,
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0 - DAY / 2),
    );
    let xn = &m.nodes["x"];
    let x: Vec<SignedObject> = std::iter::once(xn.cert.clone())
        .chain(xn.endorsements.iter().cloned())
        .collect();
    let renewed = cert_by(
        m,
        "op4",
        &key,
        "z",
        Some(old.oid()),
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0),
    );
    let endorsements = vec![
        m.endorse("op1", &renewed, hlc(T0) + 1),
        m.endorse("op2", &renewed, hlc(T0) + 2),
    ];
    Renewal {
        key,
        old,
        old_endorsements,
        renewed,
        endorsements,
        x,
    }
}

// Task "keep held predecessors' endorsements in mode 4", from a review of
// this pull request: a responder that already holds z's earlier NodeCert,
// but none of its endorsements, admits the renewal on the bundle's
// endorsements of it. Before the fix it then dropped them, since it kept
// only endorsements of earlier NodeCerts that came in the bundle, and the
// stored renewal fell back under the quota: z was refused until gossip
// brought them.
#[test]
fn l_mode_4_keeps_the_predecessors_endorsements_when_it_holds_the_predecessor() {
    let mut m = Mesh::new_with(816, vec![(2, Value::Uint(2))]);
    let mut rng = SeededRng::new(8160);
    let z = renewal_with_quota_used(&mut m);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in &z.x {
        assert!(t.insert(o.clone()).unwrap().is_stored());
    }
    // The responder holds z's earlier NodeCert, but not its endorsements.
    assert!(t.insert(z.old.clone()).unwrap().is_stored());
    let mut bundle = vec![z.renewed.clone()];
    bundle.extend(z.endorsements.iter().cloned());
    bundle.extend(m.op_certs());
    bundle.push(z.old.clone());
    bundle.extend(z.old_endorsements.iter().cloned());
    let a = {
        let init = initiator(&m, &z.key, Creds::Bundle(bundle), m.raw_target("n1"));
        let resp = responder(&m, "n1", &t, T0, SYNCED);
        handshake(&init, &resp, &mut rng).expect("renewed z admitted")
    };
    for e in &z.old_endorsements {
        assert!(
            a.to_store.iter().any(|o| o.oid() == e.oid()),
            "the predecessor's endorsement is kept"
        );
    }
    t.absorb(a.to_store);
    match t.judge(T0, SYNCED).node(&z.key.kid()) {
        NodeStatus::Allied(p) => assert_eq!(p.node_cert, z.renewed.oid()),
        other => panic!("still allied once its bundle is stored: {other:?}"),
    }
}

// Row 22 (c): kit key 8 carries a renewal's predecessor and its renewing
// operators' endorsements of it, and the joiner's mode-4 bundle takes them
// from there. Without them a responder whose quota view is full refuses the
// renewed node, which errs toward refusing.
#[test]
fn l_a_kit_carries_a_renewals_predecessor_into_the_bundle() {
    let mut m = Mesh::new_with(817, vec![(2, Value::Uint(2))]);
    let mut rng = SeededRng::new(8170);
    let z = renewal_with_quota_used(&mut m);
    // The exporting node holds everything.
    let mut full = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in
        z.x.iter()
            .chain([&z.old])
            .chain(&z.old_endorsements)
            .chain([&z.renewed])
            .chain(&z.endorsements)
    {
        assert!(full.insert(o.clone()).unwrap().is_stored());
    }
    let mut kit = m.kit_for("n4", &["n1"]);
    kit.node_cert = z.renewed.clone();
    kit.endorsements = z.endorsements.clone();
    kit.endorsements
        .extend(m.nodes["n1"].endorsements.iter().cloned());
    kit.renewals = full.renewal_set(&[z.renewed.oid(), m.nodes["n1"].cert.oid()]);
    let mut want: Vec<Oid> = vec![z.old.oid()];
    want.extend(z.old_endorsements.iter().map(SignedObject::oid));
    want.extend(m.ops["op1"].cert.iter().map(SignedObject::oid));
    want.extend(m.ops["op2"].cert.iter().map(SignedObject::oid));
    let mut got: Vec<Oid> = kit.renewals.iter().map(SignedObject::oid).collect();
    want.sort();
    got.sort();
    assert_eq!(
        got, want,
        "the predecessor, its endorsements, their OperatorCerts"
    );
    let kit = mm_admission::JoinKit::decode(&kit.encode()).unwrap();
    match kit.check(&z.key.public_key(), T0, SYNCED) {
        Ok(p) => assert_eq!(p.node_cert, z.renewed.oid()),
        Err(e) => panic!("the kit makes renewed z allied: {e:?}"),
    }
    // A responder that holds x's admission but nothing of z.
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in &z.x {
        assert!(t.insert(o.clone()).unwrap().is_stored());
    }
    // Without key 8 the renewal counts under the full quota: refused.
    let mut bare = kit.clone();
    bare.renewals.clear();
    {
        let init = initiator(&m, &z.key, Creds::Bundle(bare.bundle()), m.raw_target("n1"));
        let resp = responder(&m, "n1", &t, T0, SYNCED);
        refused_with(handshake(&init, &resp, &mut rng), CLOSE_REFUSED);
    }
    let a = {
        let init = initiator(&m, &z.key, Creds::Bundle(kit.bundle()), m.raw_target("n1"));
        let resp = responder(&m, "n1", &t, T0, SYNCED);
        handshake(&init, &resp, &mut rng).expect("renewed z admitted from its kit")
    };
    t.absorb(a.to_store);
    match t.judge(T0, SYNCED).node(&z.key.kid()) {
        NodeStatus::Allied(p) => assert_eq!(p.node_cert, z.renewed.oid()),
        other => panic!("still allied once its bundle is stored: {other:?}"),
    }
}

// From a review of this change: while a renewed node's earlier NodeCert is
// still valid (an operator renews from 30 days before expiry), a kit that
// carries the earlier one in key 8 must still make the joiner allied
// through the kit's own NodeCert, and its bundle carries the earlier one.
#[test]
fn l_a_kit_renewed_before_expiry_is_judged_by_its_own_cert() {
    let mut m = Mesh::new(821);
    let n4 = n4_key(&m);
    let old = m.nodes["n4"].cert.clone();
    let renewed = cert_by(
        &mut m,
        "op4",
        &n4,
        "n4",
        Some(old.oid()),
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0),
    );
    let e1 = m.endorse("op1", &renewed, hlc(T0) + 1);
    let e2 = m.endorse("op2", &renewed, hlc(T0) + 2);
    let mut full = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [renewed.clone(), e1.clone(), e2.clone()] {
        assert!(full.insert(o).unwrap().is_stored());
    }
    let mut kit = m.kit_for("n4", &["n1"]);
    kit.node_cert = renewed.clone();
    kit.endorsements = vec![e1, e2];
    kit.endorsements
        .extend(m.nodes["n1"].endorsements.iter().cloned());
    kit.renewals = full.renewal_set(&[renewed.oid()]);
    match kit.check(&n4.public_key(), T0, SYNCED) {
        Ok(p) => assert_eq!(p.node_cert, renewed.oid()),
        Err(e) => panic!("the kit makes n4 allied through its own NodeCert: {e:?}"),
    }
    let bundle: Vec<Oid> = kit.bundle().iter().map(SignedObject::oid).collect();
    assert_eq!(bundle[0], renewed.oid());
    assert!(bundle.contains(&old.oid()));
    for e in &m.nodes["n4"].endorsements {
        assert!(bundle.contains(&e.oid()));
    }
}

// From a review of this change: the responder keeps only what §8.3 names.
// Bundle endorsements of another NodeCert of the joiner that it holds, one
// the admitted NodeCert does not renew, are dropped.
#[test]
fn l_mode_4_drops_endorsements_of_a_held_cert_the_renewal_does_not_renew() {
    let mut m = Mesh::new(822);
    let mut rng = SeededRng::new(8220);
    let n4 = n4_key(&m);
    let lone = cert_by(
        &mut m,
        "op3",
        &n4,
        "n4",
        None,
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0),
    );
    let stray = m.endorse("op1", &lone, hlc(T0) + 1);
    let mut t = m.genesis_trust();
    assert!(t.insert(lone).unwrap().is_stored());
    let mut bundle = n4_old_bundle(&m);
    bundle.push(stray.clone());
    let a = {
        let init = initiator(&m, &n4, Creds::Bundle(bundle), m.raw_target("n1"));
        let resp = responder(&m, "n1", &t, T0 + 10, SYNCED);
        handshake(&init, &resp, &mut rng).expect("n4 admitted")
    };
    assert!(!a.to_store.iter().any(|o| o.oid() == stray.oid()));
    assert!(
        a.to_store
            .iter()
            .any(|o| o.oid() == m.nodes["n4"].cert.oid())
    );
}

// From a review of this change: a long chain of renewals never pushes a
// joiner's bundle past the responder's bound of 33 objects; the nearest
// earlier NodeCerts go in whole, the rest are left out.
#[test]
fn l_a_long_renewal_chain_keeps_the_bundle_within_its_bound() {
    let mut m = Mesh::new(823);
    let n4 = n4_key(&m);
    let mut full = m.trust(&["n1", "n2", "n3", "n4"]);
    let mut prev = m.nodes["n4"].cert.clone();
    let mut chain = vec![prev.oid()];
    let mut last_endorsements = Vec::new();
    for i in 0..12 {
        let at = hlc(T0) + 10 * i;
        let next = cert_by(
            &mut m,
            "op4",
            &n4,
            "n4",
            Some(prev.oid()),
            (T0 - DAY, T0 + 300 * DAY),
            at,
        );
        let e1 = m.endorse("op1", &next, at + 1);
        let e2 = m.endorse("op2", &next, at + 2);
        for o in [next.clone(), e1.clone(), e2.clone()] {
            assert!(full.insert(o).unwrap().is_stored());
        }
        chain.push(next.oid());
        last_endorsements = vec![e1, e2];
        prev = next;
    }
    let mut kit = m.kit_for("n4", &[]);
    kit.node_cert = prev.clone();
    kit.endorsements = last_endorsements;
    kit.renewals = full.renewal_set(&[prev.oid()]);
    let bundle: Vec<Oid> = kit.bundle().iter().map(SignedObject::oid).collect();
    assert!(bundle.len() <= 33, "{} objects", bundle.len());
    assert_eq!(bundle[0], prev.oid());
    let nearest = chain[chain.len() - 2];
    assert!(bundle.contains(&nearest), "the nearest earlier NodeCert");
    assert!(!bundle.contains(&chain[0]), "the farthest is left out");
}

// Design v1.4 row 25 (d), from the Architect's look at this pull request
// (its probe v): a kind-3 (succession) endorsement is outside the quota, so
// if it vouched for a throwaway predecessor, the renewal's kind-2
// endorsements escaped the quota again. With the quota already used, three
// fresh keys were allied 3/3 before the fix.
fn kind3_endorsement(
    m: &mut Mesh,
    op: &str,
    subject: &SignedObject,
    subject_node: mm_admission::Kid,
    at: u64,
) -> SignedObject {
    use mm_admission::object::{Body, Endorsement, endorse_kind};
    let o = m.ops.get_mut(op).unwrap();
    let body = Body::Endorsement(Endorsement {
        subject: subject.oid(),
        subject_node,
        kind: endorse_kind::SUCCESSION,
        checked: 3,
        note: None,
    });
    if subject_node == mm_admission::Kid([0; 32]) {
        mint::sign_chained(&o.key, &mut o.chain, m.mesh, at, body).unwrap()
    } else {
        // Malformed (§6.5): only a tool without row 33 (h)'s check signs it.
        let mut probe = o.chain.clone();
        assert!(mint::sign_chained(&o.key, &mut probe, m.mesh, at, body.clone()).is_err());
        assert_eq!(probe, o.chain, "a refused statement takes no position");
        sign_unchecked(&o.key, &mut o.chain, m.mesh, at, body)
    }
}

#[test]
fn l_a_succession_endorsement_vouches_for_no_predecessor() {
    let mut m = Mesh::new_with(825, vec![(2, Value::Uint(1))]);
    let mut ids = Vec::new();
    let mut objs = Vec::new();
    let mut renewals = Vec::new();
    for i in 0..3 {
        let k = SigningKey::generate(&mut m.rng);
        let at = hlc(T0) + 10 * i;
        let validity = (T0 - DAY, T0 + 300 * DAY);
        let x0 = cert_by(&mut m, "op4", &k, &format!("t{i}"), None, validity, at);
        // Well formed: a succession endorsement names no node.
        let s1 = kind3_endorsement(&mut m, "op1", &x0, mm_admission::Kid([0; 32]), at + 1);
        let s2 = kind3_endorsement(&mut m, "op2", &x0, mm_admission::Kid([0; 32]), at + 2);
        let x1 = cert_by(
            &mut m,
            "op4",
            &k,
            &format!("t{i}"),
            Some(x0.oid()),
            validity,
            at + 3,
        );
        let e1 = m.endorse("op1", &x1, at + 4);
        let e2 = m.endorse("op2", &x1, at + 5);
        ids.push(k.kid());
        renewals.push((x1.oid(), [s1.oid(), s2.oid()]));
        objs.extend([x0, s1, s2, x1, e1, e2]);
    }
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in objs {
        assert!(t.insert(o).unwrap().is_stored());
    }
    let j = t.judge(T0 + 10, SYNCED);
    let allied = ids.iter().filter(|id| j.node(id).is_allied()).count();
    assert_eq!(allied, 0, "quota 1 already used by op1 and op2");
    assert!(j.node(&m.nodes["n4"].key.kid()).is_allied());
    // Nor does key 8 carry them as a renewal's predecessor endorsements.
    for (x1, succession) in &renewals {
        let part: Vec<Oid> = t
            .renewal_set(&[*x1])
            .iter()
            .map(SignedObject::oid)
            .collect();
        assert!(succession.iter().all(|s| !part.contains(s)), "{part:?}");
    }
}

// Row 25 (d): a succession endorsement whose `subject_node` names a node is
// malformed (§6.5), so the probe's form of it is never stored at all.
#[test]
fn l_a_succession_endorsement_naming_a_node_is_malformed() {
    let mut m = Mesh::new_with(826, vec![(2, Value::Uint(1))]);
    let k = SigningKey::generate(&mut m.rng);
    let x0 = cert_by(
        &mut m,
        "op4",
        &k,
        "t0",
        None,
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0),
    );
    let s = kind3_endorsement(&mut m, "op1", &x0, k.kid(), hlc(T0) + 1);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    assert!(t.insert(x0).unwrap().is_stored());
    let err = t.insert(s.clone()).expect_err("malformed");
    assert!(format!("{err:?}").contains("succession"), "{err:?}");
    assert!(
        t.insert_bytes(&s.encode(), Source::Peer(m.nodes["n1"].key.kid()))
            .is_err()
    );
}

/// z's earlier NodeCert, still valid for 20 days and endorsed by op1 and
/// op2, and its renewal with their kind-2 endorsements: a renewal made
/// before the old NodeCert expires, as nodes normally renew.
fn renewal_before_expiry(
    m: &mut Mesh,
) -> (
    SigningKey,
    SignedObject,
    [SignedObject; 2],
    SignedObject,
    [SignedObject; 2],
) {
    let z = SigningKey::generate(&mut m.rng);
    let at = hlc(T0 - DAY) + 100;
    let old = cert_by(m, "op4", &z, "z", None, (T0 - 2 * DAY, T0 + 20 * DAY), at);
    let oe = [
        m.endorse("op1", &old, at + 1),
        m.endorse("op2", &old, at + 2),
    ];
    let at = hlc(T0 - DAY / 2);
    let new = cert_by(
        m,
        "op4",
        &z,
        "z",
        Some(old.oid()),
        (T0 - DAY / 2, T0 + 300 * DAY),
        at,
    );
    let ne = [
        m.endorse("op1", &new, at + 1),
        m.endorse("op2", &new, at + 2),
    ];
    (z, old, oe, new, ne)
}

// Row 25 (f), from the Architect's look at this pull request (its probe vi):
// a responder that holds z's earlier NodeCert, still valid and with its
// quorum, admitted z on that one and stored nothing of the renewal z
// presented, though a mode-4 AuthAccept tells z its NodeCert is held (row
// 13). z's next dial, in mode 1 with the renewal's oid, was refused 0x10.
#[test]
fn l_mode_4_stores_the_renewal_when_it_holds_a_valid_predecessor() {
    let mut m = Mesh::new(827);
    let mut rng = SeededRng::new(8270);
    let (z, old, oe, new, ne) = renewal_before_expiry(&mut m);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in std::iter::once(&old).chain(&oe) {
        assert!(t.insert(o.clone()).unwrap().is_stored());
    }
    let mut bundle = vec![new.clone()];
    bundle.extend(ne.iter().cloned());
    bundle.extend(m.op_certs());
    bundle.push(old.clone());
    bundle.extend(oe.iter().cloned());
    let a = {
        let init = initiator(&m, &z, Creds::Bundle(bundle), m.raw_target("n1"));
        let resp = responder(&m, "n1", &t, T0, SYNCED);
        handshake(&init, &resp, &mut rng).expect("z admitted in mode 4")
    };
    for o in std::iter::once(&new).chain(&ne) {
        assert!(
            a.to_store.iter().any(|s| s.oid() == o.oid()),
            "the renewal and its endorsements are kept"
        );
    }
    t.absorb(a.to_store);
    assert!(t.contains(&new.oid()));
    let init = initiator(&m, &z, Creds::Cert(new.oid()), m.raw_target("n1"));
    let resp = responder(&m, "n1", &t, T0, SYNCED);
    handshake(&init, &resp, &mut rng).expect("the next dial, in mode 1, is accepted");
    match t.judge(T0, SYNCED).node(&z.kid()) {
        NodeStatus::Allied(_) => {}
        other => panic!("z allied: {other:?}"),
    }
}

// Row 25 (f): the NodeCert the bundle starts with is stored even when it is
// not allied on the bundle and another NodeCert of the node, held here,
// admitted it; so the mode-1 dial that follows names a NodeCert held here.
#[test]
fn l_mode_4_stores_the_first_cert_when_another_admitted_the_node() {
    let mut m = Mesh::new(828);
    let mut rng = SeededRng::new(8280);
    let (z, old, oe, new, _ne) = renewal_before_expiry(&mut m);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in std::iter::once(&old).chain(&oe) {
        assert!(t.insert(o.clone()).unwrap().is_stored());
    }
    // The renewal without its endorsements: not allied by itself.
    let a = {
        let init = initiator(&m, &z, Creds::Bundle(vec![new.clone()]), m.raw_target("n1"));
        let resp = responder(&m, "n1", &t, T0, SYNCED);
        handshake(&init, &resp, &mut rng).expect("z admitted on its held NodeCert")
    };
    assert_eq!(a.provenance.node_cert, old.oid());
    assert_eq!(
        a.to_store.iter().map(SignedObject::oid).collect::<Vec<_>>(),
        vec![new.oid()],
        "only the presented NodeCert is new here"
    );
    t.absorb(a.to_store);
    let init = initiator(&m, &z, Creds::Cert(new.oid()), m.raw_target("n1"));
    let resp = responder(&m, "n1", &t, T0, SYNCED);
    handshake(&init, &resp, &mut rng).expect("the next dial, in mode 1, is accepted");
}

// Design v1.4 row 35 (a), from the Cryptographer's look at pull request
// #41: a thief of z's key, z admitted on a NodeCert held here, starts its
// bundle with a NodeCert of z under a fresh operator key that nobody
// endorsed, or one that claims to renew the held one. Neither is stored:
// the join is refused. A renewal by the held NodeCert's own operator still
// is (row 25 (f), above).
#[test]
fn l_mode_4_refuses_a_first_cert_without_an_endorsement() {
    let mut m = Mesh::new(829);
    let mut rng = SeededRng::new(8290);
    let (z, old, oe, _new, _ne) = renewal_before_expiry(&mut m);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in std::iter::once(&old).chain(&oe) {
        assert!(t.insert(o.clone()).unwrap().is_stored());
    }
    for renews in [None, Some(old.oid())] {
        let rogue = SigningKey::generate(&mut m.rng);
        let req = mint::join_request(&z, &m.mesh, &rogue.kid(), "z", &mut m.rng);
        let fake = mint::node_cert(
            &rogue,
            &mut Chain::new(),
            m.mesh,
            &req,
            "rogue",
            3,
            (T0 - DAY, T0 + 300 * DAY),
            renews,
            hlc(T0 - DAY) + 500,
        )
        .unwrap();
        let init = initiator(
            &m,
            &z,
            Creds::Bundle(vec![fake.clone()]),
            m.raw_target("n1"),
        );
        let resp = responder(&m, "n1", &t, T0, SYNCED);
        let r = handshake(&init, &resp, &mut rng);
        assert!(r.is_err(), "renews {renews:?}: admitted");
        assert!(!t.contains(&fake.oid()));
    }
}
