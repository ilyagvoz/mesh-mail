//! Regression tests from the Architect's review of the admission pull
//! request (its probes A to E, now asserting the design's answer, and its
//! session probes H), plus the design rows they led to: waiting revocations
//! are applied before a mode-4 judgement and never evicted (row 14), the
//! renewal, fork and operator-revocation rules (row 15), and join kit key 7.

use crate::common;

use common::*;
use mm_admission::auth::Creds;
use mm_admission::cbor::{self, Value};
use mm_admission::ids::Oid;
use mm_admission::kit::JoinKit;
use mm_admission::mint::{self, Chain};
use mm_admission::object::{Endorsement, Revocation, SignedObject, revoke};
use mm_admission::rng::SeededRng;
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{
    Inserted, MAX_PENDING, MAX_PENDING_REVOCATIONS_PER_PEER, NodeStatus, Source, TrustSet,
};

fn seed(base: u64) -> u64 {
    base
}

fn op4_revokes_n4(m: &Mesh) -> SignedObject {
    let op4 = &m.ops["op4"];
    mint::revoke_chained(
        &op4.key,
        &mut op4.chain.clone(),
        m.mesh,
        Revocation {
            subject: m.nodes["n4"].key.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: None,
            evidence: vec![],
        },
        hlc(T0 + 1),
    )
    .unwrap()
}

fn n4_revokes_itself(m: &Mesh) -> SignedObject {
    mint::revoke_self(
        &m.nodes["n4"].key,
        m.mesh,
        Revocation {
            subject: m.nodes["n4"].key.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: None,
            evidence: vec![],
        },
        hlc(T0 + 1),
    )
    .unwrap()
}

fn cert_with_renews(m: &mut Mesh, name: &str, renews: Option<Oid>) -> (SigningKey, SignedObject) {
    let key = SigningKey::generate(&mut m.rng);
    let op = m.ops.get_mut("op4").unwrap();
    let req = mint::join_request(&key, &m.mesh, &op.key.kid(), name, &mut m.rng);
    let cert = mint::node_cert(
        &op.key,
        &mut op.chain,
        m.mesh,
        &req,
        "op4",
        3,
        (T0 - DAY, T0 + 300 * DAY),
        renews,
        hlc(T0),
    )
    .unwrap();
    (key, cert)
}

// ---------------------------------------------------------------------------
// HOLDS: rogue variants through the session check, each must get 0x10 with
// nothing stored (the ones the PR's suite does not run through a session).
// ---------------------------------------------------------------------------

fn refused_clean(m: &Mesh, t: &TrustSet, bytes: &[u8], code: u64, rng: &mut SeededRng) {
    let before = (t.len(), t.pending_len());
    let resp = responder(m, "n1", t, T0, SYNCED);
    let r = resp.respond(bytes, &[7; 32], &[8; 32], rng);
    refused_with(r, code);
    assert_eq!((t.len(), t.pending_len()), before, "nothing stored");
}

fn init_bytes(m: &Mesh, key: &dyn Signer, creds: Creds, rng: &mut SeededRng) -> Vec<u8> {
    initiator(m, key, creds, m.raw_target("n1"))
        .auth_init(&[7; 32], rng)
        .unwrap()
        .0
}

#[test]
fn h_rogue_variants_through_the_session() {
    let mut m = Mesh::new(seed(806));
    let mut rng = SeededRng::new(8060);
    let t = m.genesis_trust();

    // Duplicate endorser: op1 twice.
    m.add_node(
        "dup",
        "op4",
        &["op1", "op1"],
        false,
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0 - DAY),
    );
    let d = &m.nodes["dup"];
    let mut b = vec![d.cert.clone()];
    b.extend(d.endorsements.iter().cloned());
    b.extend(m.op_certs());
    let bytes = init_bytes(&m, &d.key, Creds::Bundle(b), &mut rng);
    refused_clean(&m, &t, &bytes, CLOSE_REFUSED, &mut rng);

    // Endorsed by op1 and by an admitted node's own key (n2).
    m.add_node(
        "nk",
        "op4",
        &["op1"],
        false,
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0 - DAY),
    );
    let nk = &m.nodes["nk"];
    let by_node = mint::sign_chained(
        &m.nodes["n2"].key,
        &mut Chain::new(),
        m.mesh,
        hlc(T0 - DAY) + 5,
        mm_admission::object::Body::Endorsement(Endorsement {
            subject: nk.cert.oid(),
            subject_node: nk.key.kid(),
            kind: 1,
            checked: 3,
            note: None,
        }),
    )
    .unwrap();
    let mut b = vec![nk.cert.clone(), by_node];
    b.extend(nk.endorsements.iter().cloned());
    b.extend(m.op_certs());
    let bytes = init_bytes(&m, &nk.key, Creds::Bundle(b), &mut rng);
    refused_clean(&m, &t, &bytes, CLOSE_REFUSED, &mut rng);

    // Forged: n4's bundle with one byte of the NodeCert's signature flipped.
    let n4 = &m.nodes["n4"];
    let mut sig = *n4.cert.sig();
    sig[5] ^= 1;
    let forged = SignedObject::from_parts(n4.cert.object_type(), n4.cert.body().to_vec(), sig);
    let mut b = vec![forged];
    b.extend(n4.endorsements.iter().cloned());
    b.extend(m.op_certs());
    let bytes = init_bytes(&m, &n4.key, Creds::Bundle(b), &mut rng);
    refused_clean(&m, &t, &bytes, CLOSE_REFUSED, &mut rng);

    // Wrong mesh: a complete, valid admission from another mesh, sealed to
    // this mesh's n1 with this mesh's id.
    let other = Mesh::new(seed(806) + 1000);
    let on4 = &other.nodes["n4"];
    let bytes = init_bytes(
        &m,
        &on4.key,
        Creds::Bundle(other.kit_for("n4", &[]).bundle()),
        &mut rng,
    );
    refused_clean(&m, &t, &bytes, CLOSE_REFUSED, &mut rng);
    // ... and sealed with the other mesh's id.
    let bytes = initiator(
        &other,
        &on4.key,
        Creds::Bundle(other.kit_for("n4", &[]).bundle()),
        m.raw_target("n1"),
    )
    .auth_init(&[7; 32], &mut rng)
    .unwrap()
    .0;
    refused_clean(&m, &t, &bytes, CLOSE_REFUSED, &mut rng);

    // Valid n4 bundle: replay into another session, reflection, downgrade.
    let kit = m.kit_for("n4", &["n1"]);
    let good = init_bytes(&m, &n4.key, Creds::Bundle(kit.bundle()), &mut rng);
    {
        let resp = responder(&m, "n1", &t, T0, SYNCED);
        let a = resp
            .respond(&good, &[7; 32], &[8; 32], &mut rng)
            .expect("valid joiner admitted");
        // Reflection: the responder's own AuthAccept fed back as an AuthInit.
        refused_clean(&m, &t, &a.accept, CLOSE_REFUSED, &mut rng);
        // Replay into a session with other exporters.
        let resp = responder(&m, "n1", &t, T0, SYNCED);
        refused_with(
            resp.respond(&good, &[9; 32], &[8; 32], &mut rng),
            CLOSE_REFUSED,
        );
    }
    let tamper = |key: u64, val: Value| -> Vec<u8> {
        let v = cbor::decode(&good, 16 * 1024).unwrap();
        let Value::Map(mut e) = v else { unreachable!() };
        for (k, x) in e.iter_mut() {
            if *k == key {
                *x = val.clone();
            }
        }
        cbor::encode(&Value::Map(e))
    };
    for (k, v) in [
        (1, Value::Uint(1)),             // mode 4 → 1
        (4, Value::Uint(2)),             // suite 1 → 2
        (3, Value::Uint(1 + (1 << 32))), // epoch alias of 1 in the u32 info
    ] {
        refused_clean(&m, &t, &tamper(k, v), CLOSE_REFUSED, &mut rng);
    }

    // A stranger replaying a revoked node's public certificate gets 0x10,
    // never 0x11 (no membership oracle).
    let mut tr = m.trust(&["n1", "n2", "n3", "n4"]);
    assert!(tr.insert(op4_revokes_n4(&m)).unwrap().is_stored());
    let rogue = SigningKey::generate(&mut rng);
    for creds in [Creds::Cert(n4.cert.oid()), Creds::Bundle(kit.bundle())] {
        let bytes = init_bytes(&m, &rogue, creds, &mut rng);
        refused_clean(&m, &tr, &bytes, CLOSE_REFUSED, &mut rng);
    }
    // The real n4 gets 0x11 there, in both modes.
    for creds in [Creds::Cert(n4.cert.oid()), Creds::Bundle(kit.bundle())] {
        let bytes = init_bytes(&m, &n4.key, creds, &mut rng);
        refused_clean(&m, &tr, &bytes, CLOSE_REVOKED, &mut rng);
    }
    eprintln!("[probe H] all rogue session variants refused as the design requires");
}

// HOLDS: an endorser revoked by the root with last_good before its
// endorsement: the joiner it endorsed is refused with 0x10 in a session.
#[test]
fn h_revoked_endorser_through_the_session() {
    let mut m = Mesh::new(seed(807));
    let mut rng = SeededRng::new(8070);
    let op2 = m.ops["op2"].key.kid();
    let op2_head = m.ops["op2"].chain.head.expect("op2 endorsed n4");
    m.add_node(
        "n5",
        "op4",
        &["op1", "op2"],
        false,
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0 - DAY / 2),
    );
    let rev = {
        let signer = m.root.signer(&[1, 2, 3]).unwrap();
        mint::revoke_chained(
            &signer,
            &mut m.root_chain,
            m.mesh,
            Revocation {
                subject: op2,
                subject_kind: revoke::OPERATOR,
                reason: revoke::COMPROMISE,
                effective: T0 - DAY,
                last_good: Some(op2_head),
                evidence: vec![],
            },
            hlc(T0),
        )
        .unwrap()
    };
    let mut t = m.genesis_trust();
    assert!(t.insert(rev).unwrap().is_stored());
    let n5 = &m.nodes["n5"];
    let mut b = vec![n5.cert.clone()];
    b.extend(n5.endorsements.iter().cloned());
    b.extend(m.op_certs());
    let bytes = init_bytes(&m, &n5.key, Creds::Bundle(b), &mut rng);
    refused_clean(&m, &t, &bytes, CLOSE_REFUSED, &mut rng);
    eprintln!("[probe H2] joiner endorsed by a revoked endorser refused with 0x10");
}

// ---------------------------------------------------------------------------
// A. A revocation waiting for its signer is applied before the mode-4
// judgement: the revoked node is refused with 0x11, and the revocation is
// kept with the certificate that resolved it, although the session is
// refused (§6.6, §8.3 step 2).
// ---------------------------------------------------------------------------

fn revoked_joiner_case(rev: SignedObject, label: &str) {
    let m = Mesh::new(seed(801));
    let mut rng = SeededRng::new(8010);
    let mut t = m.genesis_trust(); // n1 has never seen n4's NodeCert
    assert_eq!(t.insert(rev.clone()).unwrap(), Inserted::Pending, "{label}");
    let n4 = &m.nodes["n4"];
    let kit = m.kit_for("n4", &["n1"]);
    let init = initiator(&m, &n4.key, Creds::Bundle(kit.bundle()), m.raw_target("n1"));
    let refusal = {
        let resp = responder(&m, "n1", &t, T0, SYNCED);
        refused_with(handshake(&init, &resp, &mut rng), CLOSE_REVOKED)
    };
    assert!(
        refusal.store.iter().any(|o| o.oid() == rev.oid()),
        "{label}"
    );
    assert!(
        refusal.store.iter().any(|o| o.oid() == n4.cert.oid()),
        "{label}"
    );
    t.absorb(refusal.store);
    assert!(t.contains(&rev.oid()), "{label}: the revocation is stored");
    assert_eq!(t.pending_len(), 0, "{label}");
    assert_eq!(t.judge(T0, SYNCED).node(&n4.key.kid()), NodeStatus::Revoked);
}

#[test]
fn a_revoked_joiner_with_a_waiting_operator_revocation_is_refused() {
    let m = Mesh::new(seed(801));
    revoked_joiner_case(op4_revokes_n4(&m), "operator revocation");
}

#[test]
fn a_revoked_joiner_with_a_waiting_self_revocation_is_refused() {
    let m = Mesh::new(seed(801));
    revoked_joiner_case(n4_revokes_itself(&m), "self revocation");
}

#[test]
fn a_a_valid_joiner_stores_nothing_extra_on_refusal_paths() {
    // A rogue with n4's stolen bundle: no waiting revocation is resolved,
    // so nothing at all is kept (§19.3 rogue (c)).
    let m = Mesh::new(seed(808));
    let mut rng = SeededRng::new(8080);
    let t = m.genesis_trust();
    let rogue = SigningKey::generate(&mut rng);
    let kit = m.kit_for("n4", &["n1"]);
    let init = initiator(&m, &rogue, Creds::Bundle(kit.bundle()), m.raw_target("n1"));
    let resp = responder(&m, "n1", &t, T0, SYNCED);
    let r = refused_with(handshake(&init, &resp, &mut rng), CLOSE_REFUSED);
    assert!(r.store.is_empty());
}

// ---------------------------------------------------------------------------
// B. Waiting revocations are never evicted, and are bounded per sending
// peer; kit ones are not bounded.
// ---------------------------------------------------------------------------

#[test]
fn b_a_waiting_revocation_survives_any_amount_of_junk() {
    let m = Mesh::new(seed(802));
    let mut rng = SeededRng::new(8020);
    let mut t = m.genesis_trust();
    let honest = Source::Peer(m.nodes["n2"].key.kid());
    let member = Source::Peer(m.nodes["n3"].key.kid());
    assert_eq!(
        t.insert_from(op4_revokes_n4(&m), honest).unwrap(),
        Inserted::Pending
    );
    for _ in 0..(MAX_PENDING + 100) {
        let k = SigningKey::generate(&mut rng);
        let junk = mint::node_keys(&k, m.mesh, 1, [9; 32], (T0, T0 + DAY), hlc(T0)).unwrap();
        assert_eq!(t.insert_from(junk, member).unwrap(), Inserted::Pending);
    }
    let n4 = &m.nodes["n4"];
    for o in std::iter::once(&n4.cert).chain(&n4.endorsements) {
        let _ = t.insert(o.clone()).unwrap();
    }
    assert_eq!(t.judge(T0, SYNCED).node(&n4.key.kid()), NodeStatus::Revoked);
}

#[test]
fn b_waiting_revocations_are_bounded_per_sending_peer() {
    let m = Mesh::new(seed(809));
    let mut rng = SeededRng::new(8090);
    let mut t = m.genesis_trust();
    let flooder = Source::Peer(m.nodes["n3"].key.kid());
    let honest = Source::Peer(m.nodes["n2"].key.kid());
    // Revocations whose signer nobody names: they wait.
    let junk_rev = |rng: &mut SeededRng| {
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
    };
    for _ in 0..MAX_PENDING_REVOCATIONS_PER_PEER {
        let r = junk_rev(&mut rng);
        assert_eq!(t.insert_from(r, flooder).unwrap(), Inserted::Pending);
    }
    // The flooder is past its bound; nothing it sent is dropped.
    assert!(t.insert_from(junk_rev(&mut rng), flooder).is_err());
    assert_eq!(t.pending_len(), MAX_PENDING_REVOCATIONS_PER_PEER);
    // Another peer, and a kit, are not affected.
    assert_eq!(
        t.insert_from(op4_revokes_n4(&m), honest).unwrap(),
        Inserted::Pending
    );
    assert_eq!(
        t.insert_from(junk_rev(&mut rng), Source::Kit).unwrap(),
        Inserted::Pending
    );
    let n4 = &m.nodes["n4"];
    for o in std::iter::once(&n4.cert).chain(&n4.endorsements) {
        let _ = t.insert(o.clone()).unwrap();
    }
    assert_eq!(t.judge(T0, SYNCED).node(&n4.key.kid()), NodeStatus::Revoked);
}

// ---------------------------------------------------------------------------
// C. A kind-2 endorsement escapes the quota only when its NodeCert renews a
// held NodeCert of the same key; otherwise it counts as kind 1.
// ---------------------------------------------------------------------------

#[test]
fn c_a_renewal_of_nothing_counts_under_the_quota() {
    let mut m = Mesh::new_with(seed(803), vec![(2, Value::Uint(1))]);
    let mut objs = Vec::new();
    for i in 0..3 {
        let (k, c) = cert_with_renews(&mut m, &format!("r{i}"), Some(Oid([0x5a; 32])));
        let e1 = m.endorse("op1", &c, hlc(T0) + 1);
        let e2 = m.endorse("op2", &c, hlc(T0) + 2);
        objs.push((k.kid(), vec![c, e1, e2]));
    }
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for (_, os) in &objs {
        for o in os {
            let _ = t.insert(o.clone()).unwrap();
        }
    }
    let j = t.judge(T0, SYNCED);
    let allied = objs.iter().filter(|(id, _)| j.node(id).is_allied()).count();
    assert_eq!(
        allied, 0,
        "quota 1 already used: no renewal-of-nothing is allied"
    );
}

#[test]
fn c_a_true_renewal_is_outside_the_quota() {
    let mut m = Mesh::new_with(seed(810), vec![(2, Value::Uint(1))]);
    let n4_key = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
    let old = m.nodes["n4"].cert.clone();
    let renewed = {
        let op = m.ops.get_mut("op4").unwrap();
        let req = mint::join_request(&n4_key, &m.mesh, &op.key.kid(), "n4", &mut m.rng);
        mint::node_cert(
            &op.key,
            &mut op.chain,
            m.mesh,
            &req,
            "op4",
            3,
            (T0 - DAY, T0 + 300 * DAY),
            Some(old.oid()),
            hlc(T0),
        )
        .unwrap()
    };
    let e1 = m.endorse("op1", &renewed, hlc(T0) + 1);
    let e2 = m.endorse("op2", &renewed, hlc(T0) + 2);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [renewed.clone(), e1, e2] {
        assert!(t.insert(o).unwrap().is_stored());
    }
    match t.judge(T0, SYNCED).node(&n4_key.kid()) {
        NodeStatus::Allied(p) => assert!(p.endorsements.len() >= 2),
        other => panic!("renewed n4 should be allied: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// D. A falling hlc within one chain is a fork at its cseq.
// ---------------------------------------------------------------------------

#[test]
fn d_a_falling_hlc_is_a_fork_and_escapes_no_quota() {
    let mut m = Mesh::new_with(seed(804), vec![(2, Value::Uint(1))]);
    // The falling hlc is the point: mint refuses it unless told.
    m.backdating = true;
    let mut ids = Vec::new();
    let mut objs = Vec::new();
    for i in 0..3u64 {
        let (k, c) = cert_with_renews(&mut m, &format!("b{i}"), None);
        let at = hlc(T0 - (2 + i) * DAY);
        let e1 = m.endorse("op1", &c, at);
        let e2 = m.endorse("op2", &c, at + 1);
        ids.push(k.kid());
        objs.extend([c, e1, e2]);
    }
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in objs {
        let _ = t.insert(o).unwrap();
    }
    let j = t.judge(T0, SYNCED);
    let allied = ids.iter().filter(|id| j.node(id).is_allied()).count();
    assert_eq!(allied, 0, "quota 1 already used, falling hlc");
    // Statements before the fork still count.
    assert!(j.node(&m.nodes["n4"].key.kid()).is_allied());
}

// ---------------------------------------------------------------------------
// E. An operator-signed node revocation counts only from the NodeCert's
// signer, and only while that key's statements count.
// ---------------------------------------------------------------------------

#[test]
fn e_a_revoked_operator_key_cannot_revoke_its_nodes() {
    let mut m = Mesh::new(seed(805));
    let n4 = m.nodes["n4"].key.kid();
    let op4 = m.ops["op4"].key.kid();
    let last_good = m.nodes["n4"].cert.oid();
    let root_rev = {
        let signer = m.root.signer(&[1, 2, 3]).unwrap();
        mint::revoke_chained(
            &signer,
            &mut m.root_chain,
            m.mesh,
            Revocation {
                subject: op4,
                subject_kind: revoke::OPERATOR,
                reason: revoke::COMPROMISE,
                effective: T0,
                last_good: Some(last_good),
                evidence: vec![],
            },
            hlc(T0),
        )
        .unwrap()
    };
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    assert!(t.insert(root_rev).unwrap().is_stored());
    assert!(t.judge(T0 + 10, SYNCED).node(&n4).is_allied());
    // The thief signs the next statement in op4's chain.
    let _ = t.insert(op4_revokes_n4(&m));
    assert!(
        t.judge(T0 + 10, SYNCED).node(&n4).is_allied(),
        "a revocation past last_good does not count"
    );
}

#[test]
fn e_a_forked_operator_key_cannot_revoke_its_nodes() {
    let m = Mesh::new(seed(811));
    let n4 = m.nodes["n4"].key.kid();
    let op4 = &m.ops["op4"];
    // Two statements at the next position: a fork there. The first is a
    // NodeCert for some other key, the second the revocation of n4.
    let fork = {
        let mut rng = SeededRng::new(8110);
        let k = SigningKey::generate(&mut rng);
        let req = mint::join_request(&k, &m.mesh, &op4.key.kid(), "x", &mut rng);
        mint::node_cert(
            &op4.key,
            &mut op4.chain.clone(),
            m.mesh,
            &req,
            "op4",
            3,
            (T0 - DAY, T0 + 300 * DAY),
            None,
            hlc(T0),
        )
        .unwrap()
    };
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    assert!(t.insert(fork).unwrap().is_stored());
    assert!(t.insert(op4_revokes_n4(&m)).unwrap().is_stored());
    assert!(
        t.judge(T0 + 10, SYNCED).node(&n4).is_allied(),
        "a revocation at a fork point does not count"
    );
}

#[test]
fn e_the_operator_that_signed_the_cert_still_revokes_it() {
    let m = Mesh::new(seed(812));
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    assert!(t.insert(op4_revokes_n4(&m)).unwrap().is_stored());
    assert_eq!(
        t.judge(T0 + 10, SYNCED).node(&m.nodes["n4"].key.kid()),
        NodeStatus::Revoked
    );
}

// ---------------------------------------------------------------------------
// Join kit key 7 (§6.7): each revocation not signed by the root comes with
// the certificates that resolve its signer, so nothing waits.
// ---------------------------------------------------------------------------

#[test]
fn kit_key_7_carries_the_certificates_that_resolve_each_revocation() {
    let mut m = Mesh::new(seed(813));
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    assert!(t.insert(op4_revokes_n4(&m)).unwrap().is_stored());
    let set = t.revocation_set().objects;
    assert!(set.iter().any(|o| o.oid() == m.nodes["n4"].cert.oid()));
    m.add_node(
        "n5",
        "op3",
        &["op1", "op2"],
        false,
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0 - DAY / 4),
    );
    let mut kit = m.kit_for("n5", &["n1"]);
    kit.revocations = set;
    let kit = JoinKit::decode(&kit.encode()).unwrap();
    let t5 = kit.trust_set().unwrap();
    assert_eq!(
        t5.pending_len(),
        0,
        "every revocation in the kit verifies at once"
    );
    assert_eq!(
        t5.judge(T0, SYNCED).node(&m.nodes["n4"].key.kid()),
        NodeStatus::Revoked
    );
    assert!(
        t5.judge(T0, SYNCED)
            .node(&m.nodes["n5"].key.kid())
            .is_allied()
    );
}

#[test]
fn kit_key_7_refuses_other_object_types() {
    let m = Mesh::new(seed(814));
    let mut kit = m.kit_for("n4", &["n1"]);
    // Design v1.4 row 22 lets key 7 carry Endorsements (those behind an
    // operator's node revocation); NodeKeys stay another type.
    kit.revocations = vec![m.nodes["n4"].keys.clone()];
    assert!(JoinKit::decode(&kit.encode()).is_err());
}
