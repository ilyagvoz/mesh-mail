//! Regression tests for the follow-ups of the Architect's review of the
//! admission pull request (its findings F to J). Each test fails on the
//! code before its fix.
//!
//! - F: 0x11 goes only to a key that is itself the subject of a counting
//!   Revocation, never to a fresh key under a revoked operator.
//! - H: SignedObjects inside kits and mode-4 credentials are byte strings.
//! - J: a failed signature never advances a chain; a root fork by `cseq`
//!   freezes the Charter; a suspended operator's votes do not count; a
//!   mode-4 bundle must lead with the initiator's NodeCert and only what
//!   made it allied is stored; a handshake key is used only in its window.
//!
//! G (the per-host refusal limit) is tested in mm-net, I (the beacon cache)
//! in `beacon.rs`, and the CBOR reservation bound in `tests/cbor_alloc.rs`.

mod common;

use common::*;
use mm_admission::auth::Creds;
use mm_admission::cbor::{self, Value};
use mm_admission::error::Error;
use mm_admission::kit::JoinKit;
use mm_admission::mint;
use mm_admission::object::{Revocation, SignedObject, SuspensionVote, revoke, rights};
use mm_admission::rng::SeededRng;
use mm_admission::sig::{PublicKey, Signer, SigningKey};
use mm_admission::trust::NodeStatus;

/// The root revokes op4's key, keeping its chain up to its current head
/// (n4's NodeCert).
fn root_revokes_op4(m: &mut Mesh) -> SignedObject {
    let op4 = m.ops["op4"].key.kid();
    let head = m.ops["op4"].chain.head.expect("op4 signed n4's NodeCert");
    let signer = m.root.signer(&[1, 2, 3]).unwrap();
    mint::revoke_chained(
        &signer,
        &mut m.root_chain,
        m.mesh,
        Revocation {
            subject: op4,
            subject_kind: revoke::OPERATOR,
            reason: revoke::COMPROMISE,
            effective: T0 - DAY / 2,
            last_good: Some(head),
            evidence: vec![],
        },
        hlc(T0 - DAY / 2),
    )
    .unwrap()
}

// ---------------------------------------------------------------------------
// F. No status oracle for a stolen, revoked operator key.
// ---------------------------------------------------------------------------

#[test]
fn f_a_fresh_key_under_a_revoked_operator_gets_0x10_not_0x11() {
    let mut m = Mesh::new(901);
    let mut rng = SeededRng::new(9010);
    let rev = root_revokes_op4(&mut m);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    assert!(t.insert(rev).unwrap().is_stored());
    // n4's certificate lies within op4's last_good: still allied.
    assert!(
        t.judge(T0, SYNCED)
            .node(&m.nodes["n4"].key.kid())
            .is_allied()
    );

    // A thief holding op4's revoked key mints a NodeCert for a fresh key.
    let thief = SigningKey::generate(&mut rng);
    let cert = m.cert_for(&thief, "thief", "op4", (T0 - DAY, T0 + 300 * DAY), hlc(T0));
    let mut probe = t.clone();
    assert!(probe.insert(cert.clone()).unwrap().is_stored());
    let status = probe.judge(T0, SYNCED).node(&thief.kid());
    assert!(
        matches!(status, NodeStatus::NotAllied(_)),
        "a NodeCert its operator's revocation excludes is not a revoked node: {status:?}"
    );

    // Through the session, in mode 4: the plain refusal, nothing stored.
    let before = (t.len(), t.pending_len());
    let init = initiator(&m, &thief, Creds::Bundle(vec![cert]), m.raw_target("n1"));
    let resp = responder(&m, "n1", &t, T0, SYNCED);
    let r = refused_with(handshake(&init, &resp, &mut rng), CLOSE_REFUSED);
    assert!(r.store.is_empty());
    assert_eq!((t.len(), t.pending_len()), before);
}

#[test]
fn f_a_node_whose_own_key_is_revoked_still_gets_0x11() {
    let m = Mesh::new(902);
    let mut rng = SeededRng::new(9020);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let n4 = &m.nodes["n4"];
    let own = mint::revoke_self(
        &n4.key,
        m.mesh,
        Revocation {
            subject: n4.key.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: None,
            evidence: vec![],
        },
        hlc(T0),
    )
    .unwrap();
    assert!(t.insert(own).unwrap().is_stored());
    let init = initiator(&m, &n4.key, Creds::Cert(n4.cert.oid()), m.raw_target("n1"));
    let resp = responder(&m, "n1", &t, T0, SYNCED);
    refused_with(handshake(&init, &resp, &mut rng), CLOSE_REVOKED);
}

// ---------------------------------------------------------------------------
// H. Embedded SignedObjects are byte strings holding the exact encoding.
// ---------------------------------------------------------------------------

#[test]
fn h_a_kit_carries_each_object_as_a_byte_string() {
    let m = Mesh::new(903);
    let kit = m.kit_for("n4", &["n1"]);
    let v = cbor::decode(&kit.encode(), mm_admission::kit::MAX_KIT_BYTES).unwrap();
    let f = v.as_map().unwrap();
    assert_eq!(
        f.get(2),
        Some(&Value::Bytes(kit.node_cert.encode())),
        "key 2 holds the NodeCert's exact encoding"
    );
    for key in [1, 3, 4, 7] {
        for item in f.array(key).unwrap() {
            assert!(matches!(item, Value::Bytes(_)), "key {key}: {item:?}");
        }
    }
    for c in f.array(5).unwrap() {
        let c = c.as_map().unwrap();
        for k in [0, 1, 2] {
            assert!(matches!(c.get(k), Some(Value::Bytes(_))), "contact key {k}");
        }
    }
    assert_eq!(JoinKit::decode(&kit.encode()).unwrap(), kit);

    // The old nested-array form is refused.
    let Value::Map(mut entries) = v else {
        unreachable!()
    };
    for (k, x) in entries.iter_mut() {
        if *k == 2 {
            *x = kit.node_cert.to_value();
        }
    }
    assert!(JoinKit::decode(&cbor::encode(&Value::Map(entries))).is_err());
}

#[test]
fn h_an_embedded_object_must_be_exact() {
    let m = Mesh::new(904);
    let cert = &m.nodes["n4"].cert;
    let limit = mm_admission::object::MAX_OBJECT_BYTES;
    assert_eq!(
        &SignedObject::from_embedded(&cert.embed(), limit).unwrap(),
        cert
    );
    // A nested array, trailing bytes, or a body over the limit: refused.
    assert!(SignedObject::from_embedded(&cert.to_value(), limit).is_err());
    let mut padded = cert.encode();
    padded.push(0);
    assert!(SignedObject::from_embedded(&Value::Bytes(padded), limit).is_err());
    assert!(SignedObject::from_embedded(&cert.embed(), cert.body().len() - 1).is_err());
}

// ---------------------------------------------------------------------------
// J. Smaller points.
// ---------------------------------------------------------------------------

/// A signer that fails without saying so, as the root's FROST round could.
struct Broken(PublicKey);

impl Signer for Broken {
    fn public_key(&self) -> PublicKey {
        self.0
    }

    fn sign_bytes(&self, _msg: &[u8]) -> [u8; 64] {
        [0u8; 64]
    }
}

#[test]
fn j_a_failed_signature_never_advances_a_chain() {
    let m = Mesh::new(905);
    let broken = Broken(m.root.public_key());
    let mut chain = m.root_chain.clone();
    let before = chain.clone();
    let r = mint::next_charter(
        &broken,
        &mut chain,
        m.mesh,
        (m.genesis.oid(), &m.charter),
        None,
        None,
        hlc(T0),
    );
    assert!(matches!(r, Err(Error::Crypto(_))), "{r:?}");
    assert_eq!(chain, before, "the chain did not advance");
}

#[test]
fn j_a_root_fork_by_cseq_freezes_the_charter() {
    let mut m = Mesh::new(906);
    let mut t = m.genesis_trust();
    let signer = m.root.signer(&[1, 2, 3]).unwrap();
    // Two root statements at one cseq: a Charter v2 and an OperatorCert.
    let v2 = mint::next_charter(
        &signer,
        &mut m.root_chain.clone(),
        m.mesh,
        (m.genesis.oid(), &m.charter),
        None,
        None,
        hlc(T0 - DAY),
    )
    .unwrap();
    let op5 = SigningKey::generate(&mut m.rng);
    let fork = mint::operator_cert(
        &signer,
        &mut m.root_chain.clone(),
        m.mesh,
        &op5,
        "op5",
        rights::ENDORSE,
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0 - DAY),
    )
    .unwrap();
    assert!(t.insert(v2.clone()).unwrap().is_stored());
    assert_eq!(t.judge(T0, SYNCED).charter(), v2.oid(), "no fork yet");
    assert!(t.insert(fork).unwrap().is_stored());
    let j = t.judge(T0, SYNCED);
    assert!(j.root_frozen(), "a fork at one cseq freezes the Charter");
    assert_eq!(j.charter(), m.genesis.oid(), "the Charter before the fork");
    assert!(!j.operator_certified(&op5.kid(), rights::ENDORSE));
}

fn vote(m: &mut Mesh, by: &str, subject: mm_admission::Kid, kind: u64, at: u64) -> SignedObject {
    let o = m.ops.get_mut(by).unwrap();
    mint::suspension_vote(
        &o.key,
        &mut o.chain,
        m.mesh,
        SuspensionVote {
            subject,
            subject_kind: kind,
            reason: 1,
            evidence: vec![],
            note: String::new(),
        },
        hlc(at),
    )
    .unwrap()
}

#[test]
fn j_a_suspended_operators_votes_do_not_count() {
    let mut m = Mesh::new(907);
    let op3 = m.ops["op3"].key.kid();
    let n2 = m.nodes["n2"].key.kid();
    let n3 = m.nodes["n3"].key.kid();
    // op1 and op2 suspend op3 (quorum 2)...
    let s1 = vote(&mut m, "op1", op3, revoke::OPERATOR, T0 - DAY / 2);
    let s2 = vote(&mut m, "op2", op3, revoke::OPERATOR, T0 - DAY / 2 + 1);
    // ...then op3, while suspended, and op1 vote against n2 (op2's node).
    let v3 = vote(&mut m, "op3", n2, revoke::NODE, T0 - DAY / 4);
    let v1 = vote(&mut m, "op1", n2, revoke::NODE, T0 - DAY / 4 + 1);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [v3, v1] {
        assert!(t.insert(o).unwrap().is_stored());
    }
    // Before op3's suspension is known, two operators voted: n2 suspended.
    assert_eq!(t.judge(T0, SYNCED).node(&n2), NodeStatus::Suspended);
    for o in [s1, s2] {
        assert!(t.insert(o).unwrap().is_stored());
    }
    let j = t.judge(T0, SYNCED);
    assert_eq!(
        j.node(&n3),
        NodeStatus::Suspended,
        "op3's node is suspended"
    );
    assert!(
        j.node(&n2).is_allied(),
        "op3 was suspended when it voted, so only one vote counts"
    );
}

#[test]
fn j_operators_voting_against_each_other_do_not_loop() {
    let mut m = Mesh::new(908);
    let op1 = m.ops["op1"].key.kid();
    let op2 = m.ops["op2"].key.kid();
    let a = vote(&mut m, "op1", op2, revoke::OPERATOR, T0 - DAY / 2);
    let b = vote(&mut m, "op2", op1, revoke::OPERATOR, T0 - DAY / 2);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [a, b] {
        assert!(t.insert(o).unwrap().is_stored());
    }
    let j = t.judge(T0, SYNCED);
    // One vote each: neither reaches the quorum.
    assert!(j.operator_certified(&op1, rights::ENDORSE));
    assert!(j.operator_certified(&op2, rights::ENDORSE));
    assert!(j.node(&m.nodes["n1"].key.kid()).is_allied());
}

#[test]
fn j_mode_4_stores_only_what_made_the_joiner_allied() {
    let mut m = Mesh::new(909);
    let mut rng = SeededRng::new(9090);
    m.add_node(
        "n5",
        "op4",
        &["op1", "op2"],
        false,
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0 - DAY / 2),
    );
    let t = m.genesis_trust();
    let n4 = &m.nodes["n4"];
    let n5 = &m.nodes["n5"];
    let mut bundle = m.kit_for("n4", &[]).bundle();
    bundle.push(n5.cert.clone());
    bundle.extend(n5.endorsements.iter().cloned());
    let init = initiator(&m, &n4.key, Creds::Bundle(bundle), m.raw_target("n1"));
    let resp = responder(&m, "n1", &t, T0, SYNCED);
    let a = handshake(&init, &resp, &mut rng).expect("n4 admitted");
    let stored: Vec<_> = a.to_store.iter().map(SignedObject::oid).collect();
    assert!(stored.contains(&n4.cert.oid()));
    for e in &n4.endorsements {
        assert!(stored.contains(&e.oid()), "n4's endorsement kept");
    }
    assert!(!stored.contains(&n5.cert.oid()), "another node's NodeCert");
    for e in &n5.endorsements {
        assert!(!stored.contains(&e.oid()), "another node's endorsement");
    }
}

#[test]
fn j_mode_4_bundle_must_lead_with_the_initiators_own_cert() {
    let mut m = Mesh::new(910);
    let mut rng = SeededRng::new(9100);
    m.add_node(
        "n5",
        "op4",
        &["op1", "op2"],
        false,
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0 - DAY / 2),
    );
    let t = m.genesis_trust();
    let n4 = &m.nodes["n4"];
    let n5 = &m.nodes["n5"];
    let mut bundle = vec![n5.cert.clone()];
    bundle.extend(m.kit_for("n4", &[]).bundle());
    let before = (t.len(), t.pending_len());
    let init = initiator(&m, &n4.key, Creds::Bundle(bundle), m.raw_target("n1"));
    let resp = responder(&m, "n1", &t, T0, SYNCED);
    refused_with(handshake(&init, &resp, &mut rng), CLOSE_REFUSED);
    assert_eq!((t.len(), t.pending_len()), before);
}

#[test]
fn j_a_handshake_key_is_used_only_within_its_window() {
    let m = Mesh::new(911);
    let mut rng = SeededRng::new(9110);
    let t = m.genesis_trust();
    let n4 = &m.nodes["n4"];
    let bundle = m.kit_for("n4", &[]).bundle();
    // n1's NodeKeys run to T0 + 30 d, and the key is accepted for
    // node_kem_overlap (7 d) beyond.
    for (tau, ok) in [
        (T0, true),
        (T0 + 36 * DAY, true),
        (T0 + 38 * DAY, false),
        (T0 - 31 * DAY, false),
    ] {
        let init = initiator(
            &m,
            &n4.key,
            Creds::Bundle(bundle.clone()),
            m.raw_target("n1"),
        );
        let resp = responder(&m, "n1", &t, tau, SYNCED);
        let r = handshake(&init, &resp, &mut rng);
        if ok {
            assert!(r.is_ok(), "at {tau}: {:?}", r.err());
        } else {
            refused_with(r, CLOSE_REFUSED);
        }
    }
}

// From a bot review of the follow-up pull request: a renewal admitted
// because its predecessor rode in the bundle must keep that predecessor
// when stored, or its renewal endorsements fall under the quota afterwards.
#[test]
fn j_mode_4_keeps_a_renewals_predecessor() {
    let mut m = Mesh::new_with(913, vec![(2, Value::Uint(1))]);
    let mut rng = SeededRng::new(9130);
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
    // op1 and op2 used their quota of 1 on n4's admission.
    let e1 = m.endorse("op1", &renewed, hlc(T0) + 1);
    let e2 = m.endorse("op2", &renewed, hlc(T0) + 2);
    let mut t = m.genesis_trust();
    // The responder holds the endorsers' chains up to n4's admission, but
    // not n4's old NodeCert.
    for e in m.nodes["n4"].endorsements.clone() {
        assert!(t.insert(e).unwrap().is_stored());
    }
    let mut bundle = vec![renewed.clone(), e1, e2];
    bundle.extend(m.op_certs());
    bundle.push(old.clone());
    let a = {
        let init = initiator(&m, &n4_key, Creds::Bundle(bundle), m.raw_target("n1"));
        let resp = responder(&m, "n1", &t, T0, SYNCED);
        handshake(&init, &resp, &mut rng).expect("renewed n4 admitted")
    };
    assert!(a.to_store.iter().any(|o| o.oid() == old.oid()));
    t.absorb(a.to_store);
    assert!(
        t.judge(T0, SYNCED).node(&n4_key.kid()).is_allied(),
        "still allied once its bundle is stored"
    );
}
