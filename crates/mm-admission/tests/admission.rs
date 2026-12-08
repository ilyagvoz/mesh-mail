//! Admission end to end: genesis, a joiner that joins on its own with its
//! kit, and every rogue variant refused before it learns anything.

use crate::common;

use common::*;
use mm_admission::auth::Creds;
use mm_admission::cbor::{self, Value};
use mm_admission::ids::{Kid, Oid};
use mm_admission::mint::{self, Chain};
use mm_admission::object::{Revocation, revoke};
use mm_admission::rng::SeededRng;
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{ClockState, Inserted, NodeStatus, Source, TrustSet};
use mm_admission::{JoinKit, Responder};

#[test]
fn genesis_nodes_are_allied_with_root_provenance() {
    let m = Mesh::new(1);
    let t = m.genesis_trust();
    let j = t.judge(T0, SYNCED);
    let allied = j.allied_nodes();
    assert_eq!(allied.len(), 3);
    for p in &allied {
        assert!(
            p.root_endorsement.is_some(),
            "{} endorsed by the root",
            p.name
        );
        assert_eq!(p.charter_chain, vec![m.mesh]);
    }
    // N4's NodeCert is not known yet.
    assert!(matches!(
        j.node(&m.nodes["n4"].key.kid()),
        NodeStatus::NotAllied(_)
    ));
}

#[test]
fn genesis_nodes_authenticate_each_other_in_mode_1() {
    let m = Mesh::new(2);
    let t = m.genesis_trust();
    let mut rng = SeededRng::new(20);
    let n1 = &m.nodes["n1"];
    let init = initiator(&m, &n1.key, Creds::Cert(n1.cert.oid()), m.target(&t, "n2"));
    let resp = responder(&m, "n2", &t, T0, SYNCED);
    let a = handshake(&init, &resp, &mut rng).expect("admitted");
    assert_eq!(a.peer, n1.key.kid());
    assert!(a.to_store.is_empty());
}

/// The goal's check, at this layer: a 4th node with a valid admission joins
/// on its own with only its kit, and becomes allied everywhere by gossip.
#[test]
fn joiner_with_valid_admission_joins_and_spreads() {
    let m = Mesh::new(3);
    let mut rng = SeededRng::new(30);
    let n4 = &m.nodes["n4"];
    let kit = JoinKit::decode(&m.kit_for("n4", &["n2", "n1"]).encode()).unwrap();

    // The joiner checks its kit before dialling anyone.
    let prov = kit
        .check(&n4.key.public_key(), T0, SYNCED)
        .expect("kit makes n4 allied");
    let mut names: Vec<&str> = prov.endorsements.iter().map(|v| v.label.as_str()).collect();
    names.sort();
    assert_eq!(names, ["op1", "op2"], "who vouched for n4");
    assert!(prov.root_endorsement.is_none());

    // It dials a contact from its kit, in joiner mode.
    let kit_trust = kit.trust_set().unwrap();
    let target = m.target(&kit_trust, "n2");
    let mut t2 = m.genesis_trust();
    let before = t2.len();
    let admitted = {
        let init = initiator(&m, &n4.key, Creds::Bundle(kit.bundle()), target);
        let resp = responder(&m, "n2", &t2, T0, SYNCED);
        handshake(&init, &resp, &mut rng).expect("joiner admitted")
    };
    assert_eq!(admitted.peer, n4.key.kid());
    assert_eq!(admitted.provenance.endorsements.len(), 2);
    // n2 stores the bundle as mesh state; n4 is now allied in its view.
    let stored = t2.absorb(admitted.to_store);
    assert_eq!(stored.len(), 3, "NodeCert and two endorsements");
    assert_eq!(t2.len(), before + 3);
    assert!(t2.judge(T0, SYNCED).node(&n4.key.kid()).is_allied());

    // Gossip carries it to n1 and n3, and n4 can then use mode 1 anywhere.
    for other in ["n1", "n3"] {
        let mut t = m.genesis_trust();
        for o in t2.objects() {
            t.insert(o.clone()).unwrap();
        }
        assert!(
            t.judge(T0, SYNCED).node(&n4.key.kid()).is_allied(),
            "{other}"
        );
        let init = initiator(&m, &n4.key, Creds::Cert(n4.cert.oid()), m.target(&t, other));
        let resp = responder(&m, other, &t, T0, SYNCED);
        handshake(&init, &resp, &mut rng).expect("mode 1 after gossip");
    }
}

/// What a refused session must look like: the agreed close code, no
/// AuthAccept bytes, and nothing stored.
fn assert_refused_cleanly(
    m: &Mesh,
    trust: &TrustSet,
    auth_init: &[u8],
    code: u64,
    rng: &mut SeededRng,
) -> &'static str {
    let before = (trust.len(), trust.pending_len());
    let resp = responder(m, "n2", trust, T0, SYNCED);
    let r = resp.respond(auth_init, &[7; 32], &[8; 32], rng);
    let e = refused_with(r, code);
    assert_eq!((trust.len(), trust.pending_len()), before, "nothing stored");
    e.reason
}

fn auth_init_for(m: &Mesh, key: &dyn Signer, creds: Creds, rng: &mut SeededRng) -> Vec<u8> {
    let init = initiator(m, key, creds, m.raw_target("n2"));
    init.auth_init(&[7; 32], rng).unwrap().0
}

#[test]
fn rogue_without_any_certificate_is_refused() {
    let m = Mesh::new(4);
    let t = m.genesis_trust();
    let mut rng = SeededRng::new(40);
    let rogue = SigningKey::generate(&mut rng);
    // Garbage, an empty map, and random bytes the size of an AuthInit.
    for junk in [vec![], vec![0xa0], vec![0xff; 300]] {
        assert_refused_cleanly(&m, &t, &junk, CLOSE_REFUSED, &mut rng);
    }
    // A well-sealed AuthInit with an empty bundle.
    let init = auth_init_for(&m, &rogue, Creds::Bundle(vec![]), &mut rng);
    assert_refused_cleanly(&m, &t, &init, CLOSE_REFUSED, &mut rng);
    // Mode 1 naming a NodeCert id nobody holds.
    let init = auth_init_for(&m, &rogue, Creds::Cert(Oid([3; 32])), &mut rng);
    assert_refused_cleanly(&m, &t, &init, CLOSE_REFUSED, &mut rng);
}

#[test]
fn self_signed_certificate_is_refused() {
    let mut m = Mesh::new(5);
    // Dated before the operators' chain heads; this trust set never holds
    // those heads.
    m.backdating = true;
    let t = m.genesis_trust();
    let mut rng = SeededRng::new(50);
    let rogue = SigningKey::generate(&mut rng);
    // The node acts as its own operator and endorses itself.
    let mut chain = Chain::new();
    let req = mint::join_request(&rogue, &m.mesh, &rogue.kid(), "spy", &mut rng);
    let cert = mint::node_cert(
        &rogue,
        &mut chain,
        m.mesh,
        &req,
        "me",
        3,
        (T0 - DAY, T0 + DAY),
        None,
        hlc(T0 - DAY),
    )
    .unwrap();
    let self_e = mint::endorse(&rogue, &mut chain, m.mesh, &cert, 7, hlc(T0 - DAY)).unwrap();
    let init = auth_init_for(
        &m,
        &rogue,
        Creds::Bundle(vec![cert.clone(), self_e]),
        &mut rng,
    );
    assert_refused_cleanly(&m, &t, &init, CLOSE_REFUSED, &mut rng);
    // Signed by an uncertified operator with one certified endorsement: too
    // few.
    let cert = m.cert_for(&rogue, "spy", "op4", (T0 - DAY, T0 + DAY), hlc(T0 - DAY));
    let e1 = m.endorse("op1", &cert, hlc(T0 - DAY));
    let init = auth_init_for(&m, &rogue, Creds::Bundle(vec![cert, e1]), &mut rng);
    assert_refused_cleanly(&m, &t, &init, CLOSE_REFUSED, &mut rng);
}

#[test]
fn too_few_endorsements_are_refused_and_quorum_admits() {
    let mut m = Mesh::new(6);
    // Dated before the operators' chain heads; this trust set never holds
    // those heads.
    m.backdating = true;
    let t = m.genesis_trust();
    let mut rng = SeededRng::new(60);
    let key = SigningKey::generate(&mut rng);
    let cert = m.cert_for(&key, "n5", "op4", (T0 - DAY, T0 + 100 * DAY), hlc(T0 - DAY));
    let e1 = m.endorse("op1", &cert, hlc(T0 - DAY));
    // The same operator endorsing twice is still one operator.
    let e1b = m.endorse("op1", &cert, hlc(T0 - DAY + 5));
    let init = auth_init_for(
        &m,
        &key,
        Creds::Bundle(vec![cert.clone(), e1.clone(), e1b.clone()]),
        &mut rng,
    );
    assert_refused_cleanly(&m, &t, &init, CLOSE_REFUSED, &mut rng);
    // A second distinct certified operator completes the quorum of 2.
    let e3 = m.endorse("op3", &cert, hlc(T0 - DAY + 9));
    let init = auth_init_for(&m, &key, Creds::Bundle(vec![cert, e1, e1b, e3]), &mut rng);
    let resp = responder(&m, "n2", &t, T0, SYNCED);
    let a = resp
        .respond(&init, &[7; 32], &[8; 32], &mut rng)
        .expect("quorum admits");
    let ops: Vec<&str> = a
        .provenance
        .endorsements
        .iter()
        .map(|v| v.label.as_str())
        .collect();
    assert_eq!(ops, ["op1", "op3"]);
}

#[test]
fn endorsements_by_non_operators_are_refused() {
    let mut m = Mesh::new(7);
    let t = m.genesis_trust();
    let mut rng = SeededRng::new(70);
    let rogue = SigningKey::generate(&mut rng);
    let cert = m.cert_for(&rogue, "spy", "op4", (T0 - DAY, T0 + DAY), hlc(T0 - DAY));
    // Endorsements by random keys, and by op4 (who runs nodes but holds no
    // OperatorCert), plus forged OperatorCerts from a fake root.
    let fake_root = SigningKey::generate(&mut rng);
    let mut fake_chain = Chain::new();
    let mut bundle = vec![cert.clone()];
    for _ in 0..2 {
        let k = SigningKey::generate(&mut rng);
        bundle.push(mint::endorse(&k, &mut Chain::new(), m.mesh, &cert, 7, hlc(T0 - DAY)).unwrap());
        bundle.push(
            mint::operator_cert(
                &fake_root,
                &mut fake_chain,
                m.mesh,
                &k,
                "fake",
                7,
                (T0 - DAY, T0 + DAY),
                hlc(T0 - DAY),
            )
            .unwrap(),
        );
    }
    bundle.push(m.endorse("op4", &cert, hlc(T0 - DAY)));
    let init = auth_init_for(&m, &rogue, Creds::Bundle(bundle), &mut rng);
    assert_refused_cleanly(&m, &t, &init, CLOSE_REFUSED, &mut rng);
}

#[test]
fn expired_and_not_yet_valid_certificates() {
    let mut m = Mesh::new(8);
    // Dated before the operators' chain heads; this trust set never holds
    // those heads.
    m.backdating = true;
    let t = m.genesis_trust();
    let mut rng = SeededRng::new(80);
    let key = SigningKey::generate(&mut rng);
    let cert = m.cert_for(
        &key,
        "old",
        "op4",
        (T0 - 25 * DAY, T0 - 2 * DAY),
        hlc(T0 - 25 * DAY),
    );
    let e1 = m.endorse("op1", &cert, hlc(T0 - 24 * DAY));
    let e2 = m.endorse("op2", &cert, hlc(T0 - 24 * DAY));
    let bundle = vec![cert, e1, e2];
    // It proved its key and has a quorum: it learns only its own status.
    let init = auth_init_for(&m, &key, Creds::Bundle(bundle.clone()), &mut rng);
    assert_refused_cleanly(&m, &t, &init, CLOSE_EXPIRED, &mut rng);
    // A node whose clock is unsynced does not enforce expiry (§13.3).
    let resp = responder(&m, "n2", &t, T0, ClockState::Unsynced);
    assert!(resp.respond(&init, &[7; 32], &[8; 32], &mut rng).is_ok());
    // Within the skew tolerance it is still valid.
    let resp = responder(&m, "n2", &t, T0 - 2 * DAY + 30 * 60_000, SYNCED);
    let init = auth_init_for(&m, &key, Creds::Bundle(bundle), &mut rng);
    assert!(resp.respond(&init, &[7; 32], &[8; 32], &mut rng).is_ok());
    // Endorsements made while their signer held no OperatorCert never count,
    // whatever the certificate's dates.
    let key2 = SigningKey::generate(&mut rng);
    let early = m.cert_for(
        &key2,
        "early",
        "op4",
        (T0 - 60 * DAY, T0 + DAY),
        hlc(T0 - 60 * DAY),
    );
    let e1 = m.endorse("op1", &early, hlc(T0 - 59 * DAY));
    let e2 = m.endorse("op2", &early, hlc(T0 - 59 * DAY));
    let init = auth_init_for(&m, &key2, Creds::Bundle(vec![early, e1, e2]), &mut rng);
    assert_refused_cleanly(&m, &t, &init, CLOSE_REFUSED, &mut rng);
    // A certificate whose validity starts tomorrow is not valid yet.
    let key3 = SigningKey::generate(&mut rng);
    let future = m.cert_for(
        &key3,
        "soon",
        "op4",
        (T0 + DAY, T0 + 9 * DAY),
        hlc(T0 - DAY),
    );
    let e1 = m.endorse("op1", &future, hlc(T0 - DAY));
    let e2 = m.endorse("op2", &future, hlc(T0 - DAY));
    let init = auth_init_for(&m, &key3, Creds::Bundle(vec![future, e1, e2]), &mut rng);
    assert_refused_cleanly(&m, &t, &init, CLOSE_EXPIRED, &mut rng);
}

#[test]
fn revoked_node_is_refused_including_revocation_that_arrives_late_by_gossip() {
    let m = Mesh::new(9);
    let mut rng = SeededRng::new(90);
    let n4 = &m.nodes["n4"];
    // n4 is admitted everywhere.
    let mut views: Vec<TrustSet> = (0..3).map(|_| m.trust(&["n1", "n2", "n3", "n4"])).collect();
    for v in &views {
        assert!(v.judge(T0, SYNCED).node(&n4.key.kid()).is_allied());
    }
    // A session n4 → n1 is up.
    {
        let init = initiator(
            &m,
            &n4.key,
            Creds::Cert(n4.cert.oid()),
            m.target(&views[0], "n1"),
        );
        let resp = responder(&m, "n1", &views[0], T0, SYNCED);
        handshake(&init, &resp, &mut rng).expect("admitted before the revocation");
    }
    // Its operator revokes it; the revocation reaches only n3 at first.
    let op4 = &m.ops["op4"];
    let mut op4_chain = op4.chain.clone();
    let rev = mint::revoke_chained(
        &op4.key,
        &mut op4_chain,
        m.mesh,
        Revocation {
            subject: n4.key.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: None,
            evidence: vec![],
        },
        hlc(T0 + 1),
    )
    .unwrap();
    assert!(views[2].insert(rev.clone()).unwrap().is_stored());
    assert_eq!(
        views[2].judge(T0, SYNCED).node(&n4.key.kid()),
        NodeStatus::Revoked
    );
    // n1 has not heard yet: n4 still gets in there (no faster bound exists
    // without trusted time, §6.8).
    assert!(views[0].judge(T0, SYNCED).node(&n4.key.kid()).is_allied());
    // Gossip n3 → n2 → n1, revocations first.
    let from3: Vec<_> = views[2].objects().into_iter().cloned().collect();
    assert_eq!(
        from3[0].oid(),
        rev.oid(),
        "revocations lead the gossip order"
    );
    for o in from3 {
        views[1].insert(o).unwrap();
    }
    let from2: Vec<_> = views[1].objects().into_iter().cloned().collect();
    for o in from2 {
        views[0].insert(o).unwrap();
    }
    // Now n1 refuses n4 with 0x11, in either mode, and closes the live
    // session (its status is no longer allied).
    assert_eq!(
        views[0].judge(T0, SYNCED).node(&n4.key.kid()),
        NodeStatus::Revoked
    );
    let init = initiator(&m, &n4.key, Creds::Cert(n4.cert.oid()), m.raw_target("n1"));
    let resp = responder(&m, "n1", &views[0], T0, SYNCED);
    refused_with(handshake(&init, &resp, &mut rng), CLOSE_REVOKED);
    let kit = m.kit_for("n4", &["n1"]);
    let init = initiator(&m, &n4.key, Creds::Bundle(kit.bundle()), m.raw_target("n1"));
    refused_with(handshake(&init, &resp, &mut rng), CLOSE_REVOKED);
}

#[test]
fn node_can_revoke_itself_and_strangers_cannot_revoke_it() {
    let m = Mesh::new(10);
    let mut rng = SeededRng::new(100);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let n3 = m.nodes["n3"].key.kid();
    let r = Revocation {
        subject: n3,
        subject_kind: revoke::NODE,
        reason: revoke::MISBEHAVIOUR,
        effective: T0,
        last_good: None,
        evidence: vec![],
    };
    // op1 did not sign n3's NodeCert: never stored. It waits for a NodeCert
    // of n3 signed by op1, which needs n3's own proof of possession naming
    // op1, so it never counts (a node may move to another operator, so such
    // a revocation is kept rather than dropped, §6.6).
    let op1 = &m.ops["op1"];
    let bad =
        mint::revoke_chained(&op1.key, &mut op1.chain.clone(), m.mesh, r.clone(), hlc(T0)).unwrap();
    assert_eq!(t.insert(bad).unwrap(), Inserted::Pending);
    // A random key: never stored either.
    let k = SigningKey::generate(&mut rng);
    let bad = mint::revoke_chained(&k, &mut Chain::new(), m.mesh, r.clone(), hlc(T0)).unwrap();
    assert_eq!(t.insert(bad).unwrap(), Inserted::Pending);
    assert!(t.judge(T0, SYNCED).node(&n3).is_allied());
    // n3 revokes itself.
    let own = mint::revoke_self(&m.nodes["n3"].key, m.mesh, r, hlc(T0)).unwrap();
    assert!(t.insert(own).unwrap().is_stored());
    assert_eq!(t.judge(T0, SYNCED).node(&n3), NodeStatus::Revoked);
}

#[test]
fn replayed_certificate_of_another_node_is_refused() {
    let m = Mesh::new(11);
    let t = m.trust(&["n1", "n2", "n3", "n4"]);
    let mut rng = SeededRng::new(110);
    let rogue = SigningKey::generate(&mut rng);
    // N4's whole kit, but the rogue's own key: mode 4 and mode 1.
    let kit = m.kit_for("n4", &["n2"]);
    let init = auth_init_for(&m, &rogue, Creds::Bundle(kit.bundle()), &mut rng);
    assert_refused_cleanly(&m, &t, &init, CLOSE_REFUSED, &mut rng);
    let init = auth_init_for(&m, &rogue, Creds::Cert(m.nodes["n4"].cert.oid()), &mut rng);
    assert_refused_cleanly(&m, &t, &init, CLOSE_REFUSED, &mut rng);
    // A genesis node's certificate replayed by n4's real key: also refused.
    let n4 = &m.nodes["n4"];
    let init = auth_init_for(&m, &n4.key, Creds::Cert(m.nodes["n1"].cert.oid()), &mut rng);
    assert_refused_cleanly(&m, &t, &init, CLOSE_REFUSED, &mut rng);
}

#[test]
fn valid_certificate_with_wrong_key_at_the_handshake_is_refused() {
    let m = Mesh::new(12);
    let t = m.trust(&["n1", "n2", "n3", "n4"]);
    let mut rng = SeededRng::new(120);
    let n4 = &m.nodes["n4"];
    // A relay (man in the middle) between two TLS sessions: the exporters
    // differ, so the seal does not open.
    let init = initiator(&m, &n4.key, Creds::Cert(n4.cert.oid()), m.target(&t, "n2"));
    let (bytes, _) = init.auth_init(&[1; 32], &mut rng).unwrap();
    let resp = responder(&m, "n2", &t, T0, SYNCED);
    refused_with(
        resp.respond(&bytes, &[2; 32], &[3; 32], &mut rng),
        CLOSE_REFUSED,
    );
    // Sealed to another node's handshake key, or naming another responder.
    let init = initiator(&m, &n4.key, Creds::Cert(n4.cert.oid()), m.target(&t, "n3"));
    let (bytes, _) = init.auth_init(&[1; 32], &mut rng).unwrap();
    refused_with(
        resp.respond(&bytes, &[1; 32], &[3; 32], &mut rng),
        CLOSE_REFUSED,
    );
    // A stale handshake epoch.
    let mut target = m.target(&t, "n2");
    target.kem_epoch = 9;
    let init = initiator(&m, &n4.key, Creds::Cert(n4.cert.oid()), target);
    let (bytes, _) = init.auth_init(&[1; 32], &mut rng).unwrap();
    refused_with(
        resp.respond(&bytes, &[1; 32], &[3; 32], &mut rng),
        CLOSE_REFUSED,
    );
}

/// Every generic refusal is the same to the peer: one code, no bytes. Only
/// the local log reason differs.
#[test]
fn all_refusal_causes_look_the_same_to_the_peer() {
    let m = Mesh::new(13);
    let t = m.genesis_trust();
    let mut rng = SeededRng::new(130);
    let rogue = SigningKey::generate(&mut rng);
    let kit = m.kit_for("n4", &["n2"]);
    let mut reasons = std::collections::BTreeSet::new();
    let cases: Vec<Vec<u8>> = vec![
        vec![0x00],
        auth_init_for(&m, &rogue, Creds::Bundle(vec![]), &mut rng),
        auth_init_for(&m, &rogue, Creds::Bundle(kit.bundle()), &mut rng),
        auth_init_for(&m, &rogue, Creds::Cert(Oid([1; 32])), &mut rng),
    ];
    for c in cases {
        reasons.insert(assert_refused_cleanly(&m, &t, &c, CLOSE_REFUSED, &mut rng));
    }
    assert!(reasons.len() >= 3, "distinct causes, one face: {reasons:?}");
}

#[test]
fn initiator_refuses_an_impostor_responder() {
    let m = Mesh::new(14);
    let t = m.genesis_trust();
    let mut rng = SeededRng::new(140);
    let n1 = &m.nodes["n1"];
    let init = initiator(&m, &n1.key, Creds::Cert(n1.cert.oid()), m.target(&t, "n2"));
    let (bytes, state) = init.auth_init(&[1; 32], &mut rng).unwrap();
    // The impostor cannot open AuthInit (no handshake key), so it can only
    // send something of its own; n3 answering in n2's place fails too.
    let resp3 = Responder {
        identity: &m.nodes["n3"].key,
        handshake: std::slice::from_ref(&m.nodes["n2"].hs),
        trust: &t,
        tau_ms: T0,
        clock: SYNCED,
        hello: hello(3),
        link_rate: None,
    };
    assert!(
        resp3.respond(&bytes, &[1; 32], &[2; 32], &mut rng).is_err(),
        "names n2 as responder"
    );
    let real = responder(&m, "n2", &t, T0, SYNCED);
    let ok = real.respond(&bytes, &[1; 32], &[2; 32], &mut rng).unwrap();
    // A good AuthAccept bound to another exporter fails.
    assert_eq!(
        state.finish(&ok.accept, &[9; 32]).unwrap_err().code,
        CLOSE_REFUSED
    );
    assert!(state.finish(&ok.accept, &[2; 32]).is_ok());
    assert!(state.finish(&[0xa0], &[2; 32]).is_err());
}

#[test]
fn hostile_bytes_never_panic_or_allocate_wildly() {
    let m = Mesh::new(15);
    let mut t = m.genesis_trust();
    let mut rng = SeededRng::new(150);
    // 1 KiB that claims 2^32 array elements and 2^64-byte strings.
    let mut huge = vec![0x9b];
    huge.extend_from_slice(&u64::MAX.to_be_bytes());
    huge.resize(1024, 0);
    let mut huge_map = vec![0xba, 0x7f, 0xff, 0xff, 0xff];
    huge_map.resize(1024, 0);
    for b in [&huge, &huge_map] {
        assert!(t.insert_bytes(b, Source::Local).is_err());
        assert_refused_cleanly(&m, &t, b, CLOSE_REFUSED, &mut rng);
    }
    // Random inputs and random mutations of real objects.
    let real = m.nodes["n1"].cert.encode();
    let fixed = m.genesis_trust();
    let resp = responder(&m, "n2", &fixed, T0, SYNCED);
    let mut buf = vec![0u8; 512];
    for i in 0..3000 {
        let input: Vec<u8> = if i % 2 == 0 {
            let n = (i * 7) % 512;
            mm_admission::rng::Rng::fill(&mut rng, &mut buf[..n]);
            buf[..n].to_vec()
        } else {
            let mut v = real.clone();
            let at = (i * 31) % v.len();
            v[at] ^= 1 << (i % 8);
            v
        };
        let _ = TrustSet::insert_bytes(&mut t, &input, Source::Local);
        assert!(resp.respond(&input, &[0; 32], &[0; 32], &mut rng).is_err());
    }
    // Oversized frames are refused before decoding.
    let big = vec![0x40; mm_admission::auth::MAX_AUTH_FRAME + 1];
    assert_refused_cleanly(&m, &m.genesis_trust(), &big, CLOSE_REFUSED, &mut rng);
}

#[test]
fn kit_round_trip_and_its_own_check() {
    let m = Mesh::new(16);
    let kit = m.kit_for("n4", &["n1", "n2"]);
    let bytes = kit.encode();
    let back = JoinKit::decode(&bytes).unwrap();
    assert_eq!(back, kit);
    // Its NodeCert, its own two endorsements, and the OperatorCerts of
    // those two endorsers only (op4 has none): key 4 also holds op3's,
    // which the bundle leaves out (the bundle bound of the review of pull
    // request #13).
    assert_eq!(
        back.bundle().len(),
        1 + 2 + 2,
        "own endorsements and their endorsers' OperatorCerts only"
    );
    // Another key cannot use it.
    let other = SigningKey::generate(&mut SeededRng::new(160));
    assert!(back.check(&other.public_key(), T0, SYNCED).is_err());
    // A kit missing one endorsement is incomplete: the node must not dial.
    let mut short = kit.clone();
    short
        .endorsements
        .retain(|e| e.oid() != m.nodes["n4"].endorsements[0].oid());
    assert!(
        short
            .check(&m.nodes["n4"].key.public_key(), T0, SYNCED)
            .is_err()
    );
    // Contacts in the kit are themselves allied, so the joiner can dial them.
    let kt = back.trust_set().unwrap();
    for c in ["n1", "n2"] {
        assert!(
            kt.judge(T0, SYNCED).node(&m.nodes[c].key.kid()).is_allied(),
            "{c}"
        );
        assert!(
            mm_admission::DialTarget::from_trust(&kt, &m.nodes[c].key.kid(), T0, SYNCED).is_some()
        );
    }
    // A kit with no discovery key still decodes (a rogue (c) holds one).
    let mut nokey = kit;
    nokey.disc_key = None;
    assert!(JoinKit::decode(&nokey.encode()).unwrap().disc_key.is_none());
}

#[test]
fn objects_arriving_out_of_order_wait_as_pending() {
    let m = Mesh::new(17);
    let mut t = TrustSet::new(m.genesis.clone()).unwrap();
    let n4 = &m.nodes["n4"];
    // Endorsements before the OperatorCerts that make their signers known.
    for e in &n4.endorsements {
        assert_eq!(t.insert(e.clone()).unwrap(), Inserted::Pending);
    }
    assert!(t.insert(n4.cert.clone()).unwrap().is_stored());
    let mut unlocked = 0;
    for oc in m.op_certs() {
        if let Inserted::Stored { also, .. } = t.insert(oc).unwrap() {
            unlocked += also.len();
        }
    }
    assert_eq!(unlocked, 2);
    assert_eq!(t.pending_len(), 0);
    assert!(t.judge(T0, SYNCED).node(&n4.key.kid()).is_allied());
}

#[test]
fn every_node_reaches_the_same_answer_whatever_the_order() {
    let m = Mesh::new(18);
    let all = m.trust(&["n1", "n2", "n3", "n4"]);
    let mut objs: Vec<_> = all.objects().into_iter().cloned().collect();
    objs.reverse();
    let mut t = TrustSet::new(m.genesis.clone()).unwrap();
    for o in objs {
        let _ = t.insert(o);
    }
    let a: Vec<Kid> = all
        .judge(T0, SYNCED)
        .allied_nodes()
        .iter()
        .map(|p| p.node)
        .collect();
    let b: Vec<Kid> = t
        .judge(T0, SYNCED)
        .allied_nodes()
        .iter()
        .map(|p| p.node)
        .collect();
    assert_eq!(a, b);
    assert_eq!(a.len(), 4);
}

#[test]
fn peer_records_keep_the_newest_and_need_an_allied_signer() {
    let m = Mesh::new(19);
    let mut t = m.genesis_trust();
    let n1 = &m.nodes["n1"];
    let mut rec = match mm_admission::object::Statement::parse(n1.record.clone(), Some(&m.mesh))
        .unwrap()
        .body
    {
        mm_admission::object::Body::PeerRecord(p) => p,
        _ => unreachable!(),
    };
    rec.seq = 2;
    rec.addrs[0].port = 47710;
    let newer = mint::peer_record(&n1.key, m.mesh, rec.clone(), hlc(T0)).unwrap();
    assert!(t.insert(newer).unwrap().is_stored());
    assert_eq!(t.peer_record(&n1.key.kid()).unwrap().addrs[0].port, 47710);
    assert_eq!(t.insert(n1.record.clone()).unwrap(), Inserted::Stale);
    // A stranger's PeerRecord is never stored.
    let k = SigningKey::generate(&mut SeededRng::new(190));
    let stray = mint::peer_record(&k, m.mesh, rec, hlc(T0)).unwrap();
    assert_eq!(t.insert(stray).unwrap(), Inserted::Pending);
    assert!(t.peer_record(&k.kid()).is_none());
}

#[test]
fn provenance_reads_for_an_operator() {
    let m = Mesh::new(21);
    let t = m.trust(&["n1", "n2", "n3", "n4"]);
    let NodeStatus::Allied(p) = t.judge(T0, SYNCED).node(&m.nodes["n4"].key.kid()) else {
        panic!("n4 allied");
    };
    let text = p.describe();
    assert!(text.contains("node n4"));
    assert!(text.contains("endorsed by op1"));
    assert!(text.contains("endorsed by op2"));
    assert!(text.contains("root chain: 1 Charter(s)"));
}

#[test]
fn wire_hello_is_carried_both_ways() {
    let m = Mesh::new(22);
    let t = m.genesis_trust();
    let mut rng = SeededRng::new(220);
    let n1 = &m.nodes["n1"];
    let init = initiator(&m, &n1.key, Creds::Cert(n1.cert.oid()), m.target(&t, "n2"));
    let (bytes, state) = init.auth_init(&[4; 32], &mut rng).unwrap();
    let resp = responder(&m, "n2", &t, T0, SYNCED);
    let a = resp.respond(&bytes, &[4; 32], &[5; 32], &mut rng).unwrap();
    assert_eq!(a.peer_hello, hello(1));
    let acc = state.finish(&a.accept, &[5; 32]).unwrap();
    assert_eq!(acc.hello, hello(2));
    assert_eq!(acc.nonce_r, a.nonce_r);
    // The AuthAccept is strict CBOR.
    assert!(cbor::decode(&a.accept, 1 << 14).is_ok());
    let _ = Value::Null;
}
