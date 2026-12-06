//! Regression tests for the Architect's second look at the admission pull
//! request (its findings K to O). Each test named after a finding's probe
//! fails on the code before its fix.
//!
//! - K: an operator that could admit a node can revoke it outright, so a
//!   node's current operator removes it even while a former operator's
//!   certificate is valid; such a revocation waits, rather than being
//!   dropped, when only another operator's certificate is held.
//! - L: a renewal is outside the quota only when the same operator vouched
//!   for the NodeCert it renews, so a throwaway predecessor buys nothing.
//! - M: waiting revocations are checked only against certificates that can
//!   resolve them, and one peer may leave only a few for any one key.
//! - N: gossip bytes carry their peer, so its bounds apply; a joiner's
//!   bundle never adds to the waiting store.
//! - O: the signer refuses a falling `hlc`; a refused bundle keeps only the
//!   certificates that resolved a waiting revocation.

mod common;

use common::*;
use mm_admission::auth::Creds;
use mm_admission::cbor::Value;
use mm_admission::ids::Oid;
use mm_admission::mint::{self, Chain};
use mm_admission::object::{Revocation, SignedObject, revoke};
use mm_admission::rng::SeededRng;
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{Inserted, MAX_PENDING_REVOCATIONS_PER_PEER, NodeStatus, Source};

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
    kit.revocations = t.revocation_set();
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

// Design row 17: a revocation counts against all the node's NodeCerts when
// its signer signed a held NodeCert of the node valid at τ, endorsed or not.
// Before the fix op3's revocation struck only the certificate op3 signed.
#[test]
fn k_an_operator_with_a_valid_cert_of_the_node_revokes_it_outright() {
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
    assert!(t.insert(lone).unwrap().is_stored());
    assert!(t.judge(T0 + 10, SYNCED).node(&n4.kid()).is_allied());
    assert!(t.insert(rev).unwrap().is_stored());
    assert_eq!(
        t.judge(T0 + 10, SYNCED).node(&n4.kid()),
        NodeStatus::Revoked
    );
}

// Its NodeCert must be valid at τ: one not valid yet gives no such power.
#[test]
fn k_an_operator_whose_cert_is_not_valid_at_tau_revokes_only_that_cert() {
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
    let rev = op_revokes(&mut m, "op3", n4.kid(), hlc(T0) + 1);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [later, rev] {
        assert!(t.insert(o).unwrap().is_stored());
    }
    match t.judge(T0 + 10, SYNCED).node(&n4.kid()) {
        NodeStatus::Allied(p) => assert_eq!(p.node_cert, m.nodes["n4"].cert.oid()),
        other => panic!("n4 should stay allied through op4's NodeCert: {other:?}"),
    }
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
    match t.insert(m.nodes["n4"].cert.clone()).unwrap() {
        Inserted::Stored { also, .. } => assert_eq!(also, vec![rev.oid()]),
        other => panic!("{other:?}"),
    }
    assert_eq!(t.pending_len(), waiting - 1);
    assert_eq!(t.judge(T0 + 10, SYNCED).node(&n4), NodeStatus::Revoked);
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
        // the waiting list (a stranger is refused before that).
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
// every verified certificate it carried stored, not only the resolver.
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
    let kept: Vec<Oid> = r.store.iter().map(SignedObject::oid).collect();
    assert_eq!(kept, vec![m.nodes["n4"].cert.oid(), rev.oid()]);
    t.absorb(r.store);
    assert_eq!(t.pending_len(), 0);
    assert!(!t.contains(&extra.oid()));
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
