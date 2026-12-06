//! The deterministic allied rule (design §6.2–§6.8): root chain and
//! rotation, root forks, operator chains, revocation with `last_good`,
//! quotas, the timing rule, and suspensions.

mod common;

use common::*;
use mm_admission::cbor::Value;
use mm_admission::mint::{self, Chain};
use mm_admission::object::{
    Body, Revocation, Statement, SuspensionLift, SuspensionVote, revoke, rights,
};
use mm_admission::rng::SeededRng;
use mm_admission::root::ThresholdRoot;
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{ClockState, NodeStatus};

fn charter_of(m: &Mesh, obj: &mm_admission::SignedObject) -> mm_admission::object::Charter {
    match Statement::parse(obj.clone(), Some(&m.mesh)).unwrap().body {
        Body::Charter(c) => c,
        _ => unreachable!(),
    }
}

#[test]
fn root_rotation_ends_the_old_keys_chain() {
    let mut m = Mesh::new(31);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let new_root = ThresholdRoot::dkg(5, 3, &mut SeededRng::new(311)).unwrap();
    let old = m.root.signer(&[1, 2, 3]).unwrap();
    let v2 = mint::next_charter(
        &old,
        &mut m.root_chain,
        m.mesh,
        (m.genesis.oid(), &m.charter),
        Some(new_root.public_key().to_bytes()),
        None,
        hlc(T0 - DAY),
    )
    .unwrap();
    assert!(t.insert(v2.clone()).unwrap().is_stored());
    let j = t.judge(T0, SYNCED);
    assert_eq!(j.charter(), v2.oid());
    // Everything the old key signed before the rotation still counts.
    assert_eq!(j.allied_nodes().len(), 4);
    drop(j);

    // After the rotation, the old key's statements count for nothing...
    let op5 = SigningKey::generate(&mut m.rng);
    let late = mint::operator_cert(
        &old,
        &mut m.root_chain,
        m.mesh,
        &op5,
        "op5",
        rights::ENDORSE,
        (T0 - DAY, T0 + 9 * DAY),
        hlc(T0),
    )
    .unwrap();
    assert!(t.insert(late).unwrap().is_stored(), "stored as evidence");
    assert!(
        !t.judge(T0, SYNCED)
            .operator_certified(&op5.kid(), rights::ENDORSE)
    );
    // ...while the new root's do.
    let new = new_root.signer(&[2, 4, 5]).unwrap();
    let mut new_chain = Chain::new();
    let good = mint::operator_cert(
        &new,
        &mut new_chain,
        m.mesh,
        &op5,
        "op5",
        rights::ENDORSE,
        (T0 - DAY, T0 + 9 * DAY),
        hlc(T0),
    )
    .unwrap();
    assert!(t.insert(good).unwrap().is_stored());
    assert!(
        t.judge(T0, SYNCED)
            .operator_certified(&op5.kid(), rights::ENDORSE)
    );
    // A joiner's kit carries the superseded root's statements, so a fresh
    // node can check the old chain too.
    let mut fresh = mm_admission::TrustSet::new(m.genesis.clone()).unwrap();
    for o in t.objects() {
        let _ = fresh.insert(o.clone());
    }
    assert_eq!(fresh.judge(T0, SYNCED).allied_nodes().len(), 4);
}

#[test]
fn a_root_fork_freezes_the_charter() {
    let mut m = Mesh::new(32);
    let mut t = m.genesis_trust();
    let signer = m.root.signer(&[1, 2, 3]).unwrap();
    let mut a = m.root_chain.clone();
    let mut b = m.root_chain.clone();
    let mut pa = m.charter.params.clone();
    pa.push((99, Value::Uint(1)));
    let va = mint::next_charter(
        &signer,
        &mut a,
        m.mesh,
        (m.genesis.oid(), &m.charter),
        None,
        Some(pa),
        hlc(T0 - DAY),
    )
    .unwrap();
    let vb = mint::next_charter(
        &signer,
        &mut b,
        m.mesh,
        (m.genesis.oid(), &m.charter),
        None,
        None,
        hlc(T0 - DAY + 7),
    )
    .unwrap();
    assert_ne!(va.oid(), vb.oid());
    t.insert(va).unwrap();
    t.insert(vb).unwrap();
    let j = t.judge(T0, SYNCED);
    assert!(j.root_frozen());
    assert_eq!(
        j.charter(),
        m.mesh,
        "the last Charter before the fork stays current"
    );
    // Earlier root statements still count; the genesis nodes stay allied.
    assert_eq!(j.allied_nodes().len(), 3);
    drop(j);
    // A root statement after the fork position does not count.
    let op5 = SigningKey::generate(&mut m.rng);
    let after = mint::operator_cert(
        &signer,
        &mut a,
        m.mesh,
        &op5,
        "op5",
        rights::ENDORSE,
        (T0 - DAY, T0 + DAY),
        hlc(T0),
    )
    .unwrap();
    t.insert(after).unwrap();
    assert!(
        !t.judge(T0, SYNCED)
            .operator_certified(&op5.kid(), rights::ENDORSE)
    );
}

#[test]
fn charter_parameters_come_from_the_current_charter() {
    let mut m = Mesh::new(33);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    assert!(
        t.judge(T0, SYNCED)
            .node(&m.nodes["n4"].key.kid())
            .is_allied()
    );
    let signer = m.root.signer(&[3, 4, 5]).unwrap();
    let mut p = m.charter.params.clone();
    p.retain(|(k, _)| *k != 1);
    p.push((1, Value::Uint(3)));
    let v2 = mint::next_charter(
        &signer,
        &mut m.root_chain,
        m.mesh,
        (m.genesis.oid(), &m.charter),
        None,
        Some(p),
        hlc(T0 - 1000),
    )
    .unwrap();
    assert_eq!(charter_of(&m, &v2).version, 2);
    t.insert(v2).unwrap();
    let j = t.judge(T0, SYNCED);
    assert_eq!(j.params().admission_quorum, 3);
    assert!(
        !j.node(&m.nodes["n4"].key.kid()).is_allied(),
        "two endorsements no longer make a quorum"
    );
    // A Charter dated beyond mesh time does not count yet.
    let j_before = t.judge(T0 - 2 * 3_600_000, SYNCED);
    assert_eq!(j_before.params().admission_quorum, 2);
}

#[test]
fn operator_revocation_keeps_only_its_chain_up_to_last_good() {
    let mut m = Mesh::new(34);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let last_good = m.ops["op1"].chain.head.unwrap();
    // After last_good, op1 endorses a new node n5 (with op3).
    m.add_node(
        "n5",
        "op4",
        &["op1", "op3"],
        false,
        (T0 - DAY, T0 + 9 * DAY),
        hlc(T0 - DAY / 2),
    );
    for o in std::iter::once(&m.nodes["n5"].cert).chain(&m.nodes["n5"].endorsements) {
        t.insert(o.clone()).unwrap();
    }
    assert!(
        t.judge(T0, SYNCED)
            .node(&m.nodes["n5"].key.kid())
            .is_allied()
    );
    // The root revokes op1 for misbehaviour, keeping its chain up to the
    // endorsement of n4.
    let signer = m.root.signer(&[1, 2, 5]).unwrap();
    let rev = mint::revoke_chained(
        &signer,
        &mut m.root_chain,
        m.mesh,
        Revocation {
            subject: m.ops["op1"].key.kid(),
            subject_kind: revoke::OPERATOR,
            reason: revoke::MISBEHAVIOUR,
            effective: T0,
            last_good: Some(last_good),
            evidence: vec![],
        },
        hlc(T0),
    )
    .unwrap();
    assert!(t.insert(rev).unwrap().is_stored());
    let j = t.judge(T0, SYNCED);
    assert!(
        j.node(&m.nodes["n4"].key.kid()).is_allied(),
        "endorsed within last_good"
    );
    assert!(
        !j.node(&m.nodes["n5"].key.kid()).is_allied(),
        "op1's later endorsement is out"
    );
    // n1's NodeCert, signed by op1 before last_good, still counts.
    assert!(j.node(&m.nodes["n1"].key.kid()).is_allied());
    assert!(!j.operator_certified(&m.ops["op1"].key.kid(), rights::ENDORSE));
}

#[test]
fn operator_chain_fork_stops_counting_until_resolved() {
    let mut m = Mesh::new(35);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let n4 = m.nodes["n4"].key.kid();
    // op2's chain: NodeCert(n2) at cseq 1, endorsement of n4 at cseq 2. A
    // second statement at cseq 2 is a fork.
    let op2 = &m.ops["op2"];
    let n2_cert = m.nodes["n2"].cert.oid();
    let mut forked = Chain {
        next: 2,
        head: Some(n2_cert),
        ..Chain::new()
    };
    let other = m.nodes["n1"].cert.clone();
    let fork = mint::endorse(&op2.key, &mut forked, m.mesh, &other, 0, hlc(T0 - DAY + 50)).unwrap();
    t.insert(fork).unwrap();
    let j = t.judge(T0, SYNCED);
    assert!(
        !j.node(&n4).is_allied(),
        "op2's endorsement at the fork point is out"
    );
    assert!(
        j.node(&m.nodes["n2"].key.kid()).is_allied(),
        "below the fork still counts"
    );
    drop(j);
    // The root resolves it with a revocation naming the good branch.
    let good_head = m.nodes["n4"].endorsements[1].oid();
    let signer = m.root.signer(&[1, 2, 3]).unwrap();
    let rev = mint::revoke_chained(
        &signer,
        &mut m.root_chain,
        m.mesh,
        Revocation {
            subject: m.ops["op2"].key.kid(),
            subject_kind: revoke::OPERATOR,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: Some(good_head),
            evidence: vec![],
        },
        hlc(T0),
    )
    .unwrap();
    t.insert(rev).unwrap();
    assert!(t.judge(T0, SYNCED).node(&n4).is_allied());
}

#[test]
fn endorsement_quota_limits_each_operator() {
    let mut m = Mesh::new_with(36, vec![(2, Value::Uint(1))]);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    m.add_node(
        "n5",
        "op4",
        &["op1", "op3"],
        false,
        (T0 - DAY, T0 + 9 * DAY),
        hlc(T0 - DAY / 2),
    );
    for o in std::iter::once(&m.nodes["n5"].cert).chain(&m.nodes["n5"].endorsements) {
        t.insert(o.clone()).unwrap();
    }
    let j = t.judge(T0, SYNCED);
    assert!(j.node(&m.nodes["n4"].key.kid()).is_allied());
    assert!(
        !j.node(&m.nodes["n5"].key.kid()).is_allied(),
        "op1 is over its quota of 1"
    );
    // After the window, op1 may endorse again.
    drop(j);
    m.add_node(
        "n6",
        "op4",
        &["op1", "op3"],
        false,
        (T0 + 31 * DAY, T0 + 60 * DAY),
        hlc(T0 + 31 * DAY),
    );
    for o in std::iter::once(&m.nodes["n6"].cert).chain(&m.nodes["n6"].endorsements) {
        t.insert(o.clone()).unwrap();
    }
    assert!(
        t.judge(T0 + 32 * DAY, SYNCED)
            .node(&m.nodes["n6"].key.kid())
            .is_allied()
    );
}

#[test]
fn future_dated_statements_count_only_once_mesh_time_reaches_them() {
    let mut m = Mesh::new(37);
    let mut t = m.trust(&["n1", "n2", "n3"]);
    m.add_node(
        "n7",
        "op4",
        &["op1", "op2"],
        false,
        (T0 - DAY, T0 + 9 * DAY),
        hlc(T0 + 2 * 3_600_000),
    );
    for o in std::iter::once(&m.nodes["n7"].cert).chain(&m.nodes["n7"].endorsements) {
        t.insert(o.clone()).unwrap();
    }
    let id = m.nodes["n7"].key.kid();
    assert!(
        !t.judge(T0, SYNCED).node(&id).is_allied(),
        "two hours ahead, tolerance one hour"
    );
    assert!(t.judge(T0 + 3_600_000 + 1, SYNCED).node(&id).is_allied());
    // A loose clock widens the tolerance by its half width.
    assert!(
        t.judge(
            T0,
            ClockState::Loose {
                half_width_ms: 2 * 3_600_000
            }
        )
        .node(&id)
        .is_allied()
    );
}

fn vote(
    m: &mut Mesh,
    by: &str,
    subject: mm_admission::Kid,
    kind: u64,
    at: u64,
) -> mm_admission::SignedObject {
    let o = m.ops.get_mut(by).unwrap();
    mint::suspension_vote(
        &o.key,
        &mut o.chain,
        m.mesh,
        SuspensionVote {
            subject,
            subject_kind: kind,
            reason: 2,
            evidence: vec![],
            note: "suspected".into(),
        },
        hlc(at),
    )
    .unwrap()
}

#[test]
fn suspension_by_a_quorum_is_bounded_and_liftable() {
    let mut m = Mesh::new(38);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let n3 = m.nodes["n3"].key.kid();
    // n3's own operator cannot help suspend it.
    let own = vote(&mut m, "op3", n3, revoke::NODE, T0 - 1000);
    let v1 = vote(&mut m, "op1", n3, revoke::NODE, T0 - 900);
    t.insert(own).unwrap();
    t.insert(v1.clone()).unwrap();
    assert!(
        t.judge(T0, SYNCED).node(&n3).is_allied(),
        "one vote that counts is not a quorum"
    );
    let v2 = vote(&mut m, "op2", n3, revoke::NODE, T0 - 800);
    t.insert(v2.clone()).unwrap();
    assert_eq!(t.judge(T0, SYNCED).node(&n3), NodeStatus::Suspended);
    // The session check answers 0x13 to n3 once it has proven its key.
    let mut rng = SeededRng::new(380);
    let n3n = &m.nodes["n3"];
    let init = initiator(
        &m,
        &n3n.key,
        mm_admission::Creds::Cert(n3n.cert.oid()),
        m.raw_target("n2"),
    );
    let resp = responder(&m, "n2", &t, T0, SYNCED);
    refused_with(handshake(&init, &resp, &mut rng), CLOSE_SUSPENDED);
    // It ends by itself after suspension_period (14 d)...
    assert!(t.judge(T0 + 15 * DAY, SYNCED).node(&n3).is_allied());
    // ...or earlier, when the root lifts it.
    let signer = m.root.signer(&[1, 2, 3]).unwrap();
    let lift = mint::suspension_lift(
        &signer,
        &mut m.root_chain,
        m.mesh,
        SuspensionLift {
            subject: n3,
            votes: vec![v1.oid(), v2.oid()],
        },
        hlc(T0),
    )
    .unwrap();
    t.insert(lift).unwrap();
    assert!(t.judge(T0, SYNCED).node(&n3).is_allied());
}

#[test]
fn a_suspended_operator_suspends_its_nodes_and_vote_quota_holds() {
    let mut m = Mesh::new(39);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let op4 = m.ops["op4"].key.kid();
    let n4 = m.nodes["n4"].key.kid();
    for by in ["op1", "op2"] {
        let v = vote(&mut m, by, op4, revoke::OPERATOR, T0 - 500);
        t.insert(v).unwrap();
    }
    assert_eq!(t.judge(T0, SYNCED).node(&n4), NodeStatus::Suspended);

    // suspend_quota: op1's third vote within 30 days does not count.
    let mut m = Mesh::new(40);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let n2 = m.nodes["n2"].key.kid();
    let decoy = SigningKey::generate(&mut m.rng).kid();
    for at in [T0 - 3000, T0 - 2000] {
        let v = vote(&mut m, "op1", decoy, revoke::NODE, at);
        t.insert(v).unwrap();
    }
    let v_op1 = vote(&mut m, "op1", n2, revoke::NODE, T0 - 1000);
    let v_op3 = vote(&mut m, "op3", n2, revoke::NODE, T0 - 900);
    t.insert(v_op1).unwrap();
    t.insert(v_op3).unwrap();
    assert!(
        t.judge(T0, SYNCED).node(&n2).is_allied(),
        "op1 spent its quota on the decoy"
    );
}

#[test]
fn revocations_are_enforced_even_when_unsynced() {
    let m = Mesh::new(41);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let n1 = &m.nodes["n1"];
    let r = mint::revoke_self(
        &n1.key,
        m.mesh,
        Revocation {
            subject: n1.key.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::RETIRED,
            effective: T0 + 10 * DAY,
            last_good: Some(n1.cert.oid()),
            evidence: vec![],
        },
        // Even dated far ahead: a revocation counts as soon as it is valid.
        hlc(T0 + 10 * DAY),
    )
    .unwrap();
    t.insert(r).unwrap();
    assert_eq!(
        t.judge(T0, ClockState::Unsynced).node(&n1.key.kid()),
        NodeStatus::Revoked
    );
}

#[test]
fn malformed_trust_statements_are_rejected_before_storage() {
    let m = Mesh::new(42);
    let mut t = m.genesis_trust();
    let op1 = &m.ops["op1"];
    // An operator revocation must carry last_good. The operator's tool
    // refuses to sign it (design v1.4 row 33 (h)); a broken one that does
    // finds it refused.
    let no_last_good = Revocation {
        subject: op1.key.kid(),
        subject_kind: revoke::OPERATOR,
        reason: revoke::COMPROMISE,
        effective: T0,
        last_good: None,
        evidence: vec![],
    };
    assert!(
        mint::revoke_chained(
            &op1.key,
            &mut op1.chain.clone(),
            m.mesh,
            no_last_good.clone(),
            hlc(T0),
        )
        .is_err()
    );
    let bad = sign_unchecked(
        &op1.key,
        &mut op1.chain.clone(),
        m.mesh,
        hlc(T0),
        mm_admission::object::Body::Revocation(no_last_good),
    );
    assert!(t.insert(bad).is_err());
    // A statement of another mesh.
    let other = Mesh::new(43);
    assert!(t.insert(other.nodes["n1"].cert.clone()).is_err());
    // A NodeCert whose proof of possession is for another name.
    let mut rng = SeededRng::new(420);
    let k = SigningKey::generate(&mut rng);
    let mut req = mint::join_request(&k, &m.mesh, &op1.key.kid(), "honest", &mut rng);
    req.name = "evil".into();
    assert!(
        mint::node_cert(
            &op1.key,
            &mut op1.chain.clone(),
            m.mesh,
            &req,
            "op1",
            1,
            (T0, T0 + DAY),
            None,
            hlc(T0),
        )
        .is_err()
    );
    let cert = sign_unchecked(
        &op1.key,
        &mut op1.chain.clone(),
        m.mesh,
        hlc(T0),
        mm_admission::object::Body::NodeCert(mm_admission::object::NodeCert {
            node_pk: req.node_pk,
            pop: req.pop,
            name: req.name.clone(),
            op_label: "op1".into(),
            roles: 1,
            not_before: T0,
            not_after: T0 + DAY,
            nonce: req.nonce,
            renews: None,
            kit_hint: Vec::new(),
            op_pk: op1.key.public_key().to_bytes(),
        }),
    );
    assert!(t.insert(cert).is_err());
    // A signature that does not verify.
    let good = m.nodes["n1"].cert.clone();
    let mut sig = *good.sig();
    sig[5] ^= 1;
    let forged =
        mm_admission::SignedObject::from_parts(good.object_type(), good.body().to_vec(), sig);
    let mut fresh = mm_admission::TrustSet::new(m.genesis.clone()).unwrap();
    assert!(fresh.insert(forged).is_err());
    let _ = k.kid();
}
