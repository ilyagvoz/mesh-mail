//! Design v1.4 row 35: bounds on mesh-state intake. One allied node, or a
//! thief of its key, can no longer make every node store junk without
//! limit. Each rule, (a) to (f), has its tests here; the Architect's and
//! the Cryptographer's probes of the gaps (`reviews/intake-bounds-row35-*`)
//! are turned round below, each asserting that its gap is closed.
use crate::common;
use common::*;
use mm_admission::cbor::Value;
use mm_admission::ids::{Kid, Oid};
use mm_admission::mint::{self, Chain};
use mm_admission::object::{
    self, Body, Header, NodeKeys, PeerAddr, PeerRecord, Revocation, SignedObject, revoke,
};
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{
    ClockState, Inserted, MAX_PENDING_BYTES_PER_PEER, MAX_PENDING_PER_PEER,
    MAX_PENDING_REVOCATION_BYTES_PER_PEER, MAX_UNVOUCHED_PER_PEER, Source, TrustSet,
};
use mm_admission::{Error, NodeStatus};

fn peer(m: &Mesh, n: &str) -> Source {
    Source::Peer(m.nodes[n].key.kid())
}

/// A NodeCert of a fresh node key under a fresh operator key: what any
/// allied node can mint, which nobody endorsed.
fn junk_cert(
    m: &mut Mesh,
    o: &SigningKey,
    oc: &mut Chain,
    k: &SigningKey,
    validity: (u64, u64),
    at: u64,
) -> SignedObject {
    let req = mint::join_request(k, &m.mesh, &o.kid(), "junk", &mut m.rng);
    mint::node_cert(o, oc, m.mesh, &req, "junk", 3, validity, None, hlc(at)).unwrap()
}

fn link(fill: u8, n: usize) -> Value {
    Value::map([
        (0, Value::bytes(vec![fill; 32])),
        (1, Value::Bool(true)),
        (2, Value::Uint(80)),
        (3, Value::Uint(5)),
        (4, Value::Uint(9600)),
        (5, Value::Uint(990)),
        (6, Value::Uint(30)),
        (7, Value::Uint(T0)),
        (8, Value::bytes(vec![0; n])),
    ])
}

fn record(
    k: &SigningKey,
    m: &Mesh,
    seq: u64,
    addrs: usize,
    links: usize,
    sw: usize,
    at: u64,
) -> SignedObject {
    // Signed as is, not trimmed as `mint::peer_record` trims.
    mint::sign_plain(
        k,
        m.mesh,
        hlc(at),
        Body::PeerRecord(PeerRecord {
            seq,
            addrs: (0..addrs)
                .map(|i| PeerAddr {
                    ip: vec![0x20 + i as u8; 16],
                    port: 47700,
                    kind: 2,
                })
                .collect(),
            links: vec![link(7, 4); links],
            queue: None,
            time: None,
            disc_epoch: 1,
            sw: "m".repeat(sw),
            elog: None,
        }),
    )
    .unwrap()
}

fn keys(k: &SigningKey, m: &Mesh, epoch: u64, nb: u64, na: u64, at: u64) -> SignedObject {
    mint::node_keys(k, m.mesh, epoch, [epoch as u8; 32], (nb, na), hlc(at)).unwrap()
}

fn self_revocation(k: &SigningKey, m: &Mesh, effective: u64, at: u64) -> SignedObject {
    mint::revoke_self(
        k,
        m.mesh,
        Revocation {
            subject: k.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective,
            last_good: None,
            evidence: vec![],
        },
        hlc(at),
    )
    .unwrap()
}

fn op_self_revocation(
    key: &SigningKey,
    chain: &mut Chain,
    m: &Mesh,
    last_good: Oid,
    at: u64,
) -> SignedObject {
    mint::revoke_chained(
        key,
        chain,
        m.mesh,
        Revocation {
            subject: key.kid(),
            subject_kind: revoke::OPERATOR,
            reason: revoke::RETIRED,
            effective: T0,
            last_good: Some(last_good),
            evidence: vec![],
        },
        at,
    )
    .unwrap()
}

/// The trust set every test starts from, at τ = T0, synced.
/// Which of `objs` `t` keeps as links at `tau`: the answers of
/// [`TrustSet::kept_as_link`], read from one keep plan. Each call of
/// `kept_as_link` builds its own plan, so asking it of every object of a
/// long list takes seconds in an unoptimised build; it is still asked of
/// each one kept.
fn kept_of<'o>(t: &TrustSet, objs: &'o [SignedObject], tau: u64) -> Vec<&'o SignedObject> {
    let live: std::collections::HashSet<Oid> = t.kept_links(tau).into_iter().collect();
    let kept: Vec<&SignedObject> = objs
        .iter()
        .filter(|o| t.contains(&o.oid()) && live.contains(&o.oid()))
        .collect();
    for o in &kept {
        assert!(t.kept_as_link(&o.oid(), tau), "one keep plan, one answer");
    }
    kept
}

fn at_t0(t: &mut TrustSet) {
    t.set_now(T0, SYNCED);
}

// ---------------------------------------------------------------------------
// (a) The anchor.
// ---------------------------------------------------------------------------

/// The Architect's gap 1, turned round: 200 families under fresh operator
/// and node keys (NodeCert nobody endorsed, its NodeKeys, PeerRecord, the
/// node's and the operator's Revocations of themselves) from one allied
/// peer: nothing is stored, nothing is kept, and the peer's pending store
/// stays within its bound.
#[test]
fn a_junk_families_are_stored_nowhere() {
    let mut m = Mesh::new(35_001);
    let mut t = m.genesis_trust();
    at_t0(&mut t);
    let from = peer(&m, "n1");
    let before = t.kept_links(T0 + 50 * 365 * DAY).len();
    let mut stored = 0;
    for i in 0..200u64 {
        let o = SigningKey::generate(&mut m.rng);
        let mut oc = Chain::new();
        let k = SigningKey::generate(&mut m.rng);
        let c = junk_cert(&mut m, &o, &mut oc, &k, (T0, T0 + 300 * DAY), T0 + i);
        let ro = op_self_revocation(&o, &mut oc, &m, c.oid(), hlc(T0 + i + 1));
        for obj in [
            c,
            keys(&k, &m, 1, T0, T0 + 30 * DAY, T0 + i),
            record(&k, &m, 1, 2, 8, 8, T0 + i),
            self_revocation(&k, &m, T0, T0 + i),
            ro,
        ] {
            if t.insert_from(obj, from).is_ok_and(|r| r.is_stored()) {
                stored += 1;
            }
        }
    }
    assert_eq!(stored, 0);
    assert_eq!(t.kept_links(T0 + 50 * 365 * DAY).len(), before);
    assert_eq!(t.judge(T0, SYNCED).allied_nodes().len(), 3);
    // The NodeCerts wait, bounded per peer; the rest waits for a key that
    // no NodeCert gives standing, the Revocations bounded too.
    assert!(t.pending_len() <= MAX_PENDING_PER_PEER + 2 * 200);
}

/// The honest order: a NodeCert that comes before its Endorsements waits,
/// and the first Endorsement stores it, with what its node sent meanwhile.
#[test]
fn a_a_nodecert_waits_for_its_endorsement_then_is_stored() {
    let m = Mesh::new(35_002);
    let mut t = m.genesis_trust();
    at_t0(&mut t);
    let from = peer(&m, "n1");
    let n4 = &m.nodes["n4"];
    assert_eq!(
        t.insert_from(n4.cert.clone(), from).unwrap(),
        Inserted::Pending
    );
    assert_eq!(
        t.insert_from(n4.keys.clone(), from).unwrap(),
        Inserted::Pending
    );
    assert!(!t.contains(&n4.cert.oid()));
    match t.insert_from(n4.endorsements[0].clone(), from).unwrap() {
        Inserted::Stored { also, .. } => {
            assert!(also.contains(&n4.cert.oid()));
            assert!(
                also.contains(&n4.keys.oid()),
                "the node's NodeKeys follow its anchor"
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(
        t.insert_from(n4.endorsements[1].clone(), from)
            .unwrap()
            .is_stored()
    );
    assert!(t.judge(T0, SYNCED).node(&n4.key.kid()).is_allied());
}

/// An answer to a GetObjects that this set does not want as a link (no
/// stored Endorsement names it, no held chain statement of its key, no
/// waiting Revocation of its own signer) meets every rule, as if sent:
/// an unendorsed NodeCert waits.
#[test]
fn a_an_asked_for_nodecert_nobody_wants_waits_like_one_sent() {
    let mut m = Mesh::new(35_003);
    let mut t = m.genesis_trust();
    at_t0(&mut t);
    let n1 = m.nodes["n1"].key.kid();
    let o = SigningKey::generate(&mut m.rng);
    let k = SigningKey::generate(&mut m.rng);
    let c = junk_cert(&mut m, &o, &mut Chain::new(), &k, (T0, T0 + 300 * DAY), T0);
    assert_eq!(
        t.insert_from(c.clone(), Source::Asked(n1)).unwrap(),
        Inserted::Pending
    );
    assert!(!t.contains(&c.oid()));
}

/// The Cryptographer's objection 2 to pull request #41, turned round: a
/// node key's Revocation of itself whose `last_good` names an unendorsed
/// NodeCert under a fresh key. The node asks for it; the answer is not the
/// revoking key's, so it is not stored, and the Revocation, which can
/// place nothing, waits no more.
#[test]
fn a_a_last_good_signed_by_another_key_is_no_link() {
    let mut m = Mesh::new(35_777);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    t.set_now(T0 + DAY, SYNCED);
    let n4 = m.nodes["n4"].key.kid();
    let rogue = Source::Peer(n4);
    for i in 0..20u64 {
        let o = SigningKey::generate(&mut m.rng);
        let k = SigningKey::generate(&mut m.rng);
        let c = junk_cert(
            &mut m,
            &o,
            &mut Chain::new(),
            &k,
            (T0, T0 + 300 * DAY),
            T0 + i,
        );
        let r = mint::revoke_self(
            &m.nodes["n4"].key,
            m.mesh,
            Revocation {
                subject: n4,
                subject_kind: revoke::NODE,
                reason: revoke::COMPROMISE,
                effective: T0 + 1 + i,
                last_good: Some(c.oid()),
                evidence: vec![],
            },
            hlc(T0 + 100 + i),
        )
        .unwrap();
        assert_eq!(t.insert_from(r.clone(), rogue).unwrap(), Inserted::Pending);
        assert!(t.missing_links(T0 + DAY).contains(&c.oid()));
        assert_eq!(
            t.insert_from(c.clone(), Source::Asked(n4)).unwrap(),
            Inserted::Pending
        );
        assert!(!t.contains(&c.oid()));
        assert!(!t.is_pending(&r.oid()), "the Revocation waits no more");
        assert!(!t.missing_links(T0 + DAY).contains(&c.oid()));
    }
}

/// A stored Endorsement whose NodeCert is not held names that NodeCert to
/// fetch, as a link; once fetched it is stored, anchored, and lives.
#[test]
fn a_an_endorsements_subject_is_fetched_and_stored() {
    let m = Mesh::new(35_004);
    let mut t = m.genesis_trust();
    at_t0(&mut t);
    let n4 = &m.nodes["n4"];
    let n1 = m.nodes["n1"].key.kid();
    assert!(
        t.insert_from(n4.endorsements[0].clone(), Source::Peer(n1))
            .unwrap()
            .is_stored()
    );
    assert_eq!(t.missing_subjects(T0), vec![n4.cert.oid()]);
    assert!(
        t.missing_subjects(T0 + 8 * DAY).is_empty(),
        "while the Endorsement lives"
    );
    assert!(
        t.insert_from(n4.cert.clone(), Source::Asked(n1))
            .unwrap()
            .is_stored()
    );
    assert!(t.missing_subjects(T0).is_empty());
    assert!(t.kept_as_link(&n4.cert.oid(), T0));
}

/// The keep rule: a NodeCert lives in its own right only while anchored,
/// and to min(`not_after`, `not_before` + `node_cert_max_life`) + 365 d.
#[test]
fn a_an_anchored_nodecert_lives_to_the_life_it_may_claim() {
    let mut m = Mesh::new(35_005);
    let k = SigningKey::generate(&mut m.rng);
    let o1 = m.ops.get_mut("op1").unwrap();
    let req = mint::join_request(&k, &m.mesh, &o1.key.kid(), "far", &mut m.rng);
    // Valid from 200 days on, to 100 years on: it claims a year of life
    // from its `not_before`, so lives to T0 + 930 d, past the 730 days for
    // which op1's chain keeps its links.
    let nb = T0 + 200 * DAY;
    let far = mint::node_cert(
        &o1.key,
        &mut o1.chain,
        m.mesh,
        &req,
        "op1",
        3,
        (nb, T0 + 36_500 * DAY),
        None,
        hlc(T0),
    )
    .unwrap();
    let e = m.endorse("op2", &far, hlc(T0) + 1);
    let tau = T0 + 900 * DAY;
    let mut t = m.genesis_trust();
    t.insert(far.clone()).unwrap();
    assert!(
        !t.kept_as_link(&far.oid(), tau),
        "not anchored, nothing keeps it"
    );
    t.insert(e).unwrap();
    assert!(t.kept_as_link(&far.oid(), tau));
    assert!(t.kept_as_link(&far.oid(), nb + 730 * DAY));
    assert!(!t.kept_as_link(&far.oid(), nb + 730 * DAY + 1));
}

/// The Architect's gap 5, turned round: a PendingAdmission by a key with
/// no OperatorCert carrying right 4 is not stored from a peer; one by a key
/// that has it is; one asked for is stored as a link.
#[test]
fn a_a_pending_admission_needs_a_sponsor_with_right_4() {
    let mut m = Mesh::new(35_006);
    let mut t = m.genesis_trust();
    at_t0(&mut t);
    let from = peer(&m, "n1");
    let o = SigningKey::generate(&mut m.rng);
    let mut oc = Chain::new();
    let k = SigningKey::generate(&mut m.rng);
    let c = junk_cert(&mut m, &o, &mut oc, &k, (T0, T0 + 300 * DAY), T0);
    let pa =
        mint::pending_admission(&o, &mut oc, m.mesh, &c, T0 + 13 * DAY, "x", hlc(T0 + 1)).unwrap();
    assert_eq!(t.insert_from(c.clone(), from).unwrap(), Inserted::Pending);
    assert_eq!(t.insert_from(pa, from).unwrap(), Inserted::Pending);
    // op1 has right 4.
    let subject = m.nodes["n4"].cert.clone();
    let o1 = m.ops.get_mut("op1").unwrap();
    let good = mint::pending_admission(
        &o1.key,
        &mut o1.chain,
        m.mesh,
        &subject,
        T0 + 13 * DAY,
        "please",
        hlc(T0 + 2),
    )
    .unwrap();
    assert!(t.insert_from(good.clone(), from).unwrap().is_stored());
    assert!(t.kept_as_link(&good.oid(), T0));
    // A PendingAdmission by op4 (no OperatorCert, its key known from n4's
    // anchored NodeCert) is not stored from a peer, and is when asked for
    // as a link (it is then kept only as a link of op4's chain).
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    at_t0(&mut t);
    let o4 = m.ops.get_mut("op4").unwrap();
    let pa4 = mint::pending_admission(
        &o4.key,
        &mut o4.chain,
        m.mesh,
        &subject,
        T0 + 13 * DAY,
        "x",
        hlc(T0 + 3),
    )
    .unwrap();
    let n1 = m.nodes["n1"].key.kid();
    assert_eq!(
        t.insert_from(pa4.clone(), Source::Peer(n1)).unwrap(),
        Inserted::Pending
    );
    // Asked for while nothing wants it: as if sent.
    assert_eq!(
        t.insert_from(pa4.clone(), Source::Asked(n1)).unwrap(),
        Inserted::Pending
    );
    // op4's Revocation of itself names it as `last_good`: the answer is
    // then a link of op4's own and is stored, and the Revocation with it.
    let o4 = m.ops.get_mut("op4").unwrap();
    let r = mint::revoke_chained(
        &o4.key,
        &mut o4.chain,
        m.mesh,
        Revocation {
            subject: o4.key.kid(),
            subject_kind: revoke::OPERATOR,
            reason: revoke::RETIRED,
            effective: T0,
            last_good: Some(pa4.oid()),
            evidence: vec![],
        },
        hlc(T0 + 4),
    )
    .unwrap();
    assert_eq!(
        t.insert_from(r.clone(), Source::Peer(n1)).unwrap(),
        Inserted::Pending
    );
    match t.insert_from(pa4.clone(), Source::Asked(n1)).unwrap() {
        Inserted::Stored { also, .. } => assert!(also.contains(&r.oid()), "{also:?}"),
        other => panic!("{other:?}"),
    }
}

/// A refused joiner's bundle stores the revocation it resolved with its
/// resolver only when that resolver's Endorsements come too.
#[test]
fn a_a_resolver_is_stored_only_with_its_endorsements() {
    let mut m = Mesh::new(35_007);
    let mut t = m.genesis_trust();
    let o = SigningKey::generate(&mut m.rng);
    let k = SigningKey::generate(&mut m.rng);
    let c = junk_cert(&mut m, &o, &mut Chain::new(), &k, (T0, T0 + 300 * DAY), T0);
    let r = self_revocation(&k, &m, T0, T0);
    assert!(t.absorb_resolved(vec![c.clone(), r.clone()]).is_empty());
    assert!(!t.contains(&c.oid()));
    let e = m.endorse("op1", &c, hlc(T0) + 1);
    let stored = t.absorb_resolved(vec![c.clone(), e, r.clone()]);
    assert!(
        stored.contains(&c.oid()) && stored.contains(&r.oid()),
        "{stored:?}"
    );
}

// ---------------------------------------------------------------------------
// (b) NodeKeys.
// ---------------------------------------------------------------------------

/// The Architect's gap 2, turned round: 1000 epochs, a far `not_after`, a
/// second NodeKeys for one epoch: none stored.
#[test]
fn b_nodekeys_of_any_life_and_a_second_of_one_epoch_are_refused() {
    let m = Mesh::new(35_010);
    let mut t = m.genesis_trust();
    at_t0(&mut t);
    let k = &m.nodes["n1"].key;
    let from = Source::Peer(k.kid());
    let mut stored = 0;
    for e in 2..1002u64 {
        let nk = keys(k, &m, e, T0, u64::MAX / 2, T0 + e);
        if t.insert_from(nk, from).is_ok_and(|r| r.is_stored()) {
            stored += 1;
        }
    }
    assert_eq!(stored, 0);
    // n1's own NodeKeys is epoch 1 (T0 − 30 d to T0 + 30 d).
    let again = keys(k, &m, 1, T0, T0 + 30 * DAY, T0);
    assert!(matches!(t.insert_from(again, from), Err(Error::Invalid(_))));
}

/// One publishing the current and next epoch every rotation never meets
/// the bounds; a new epoch sooner than rotation/8 after the last is
/// refused, so is one whose epoch order is unlike its `not_before` order,
/// and past `node_keys_max` live ones, one below them all.
#[test]
fn b_nodekeys_spacing_order_and_cap() {
    let m = Mesh::new(35_011);
    let mut t = m.genesis_trust();
    at_t0(&mut t);
    let k = &m.nodes["n1"].key;
    let from = Source::Peer(k.kid());
    let rot = 30 * DAY;
    // Epoch 1 is held: not_before T0 − 30 d. The next, as a node rotates.
    for e in 2..=4u64 {
        let nb = T0 - 30 * DAY + (e - 1) * rot / 4;
        let r = t.insert_from(keys(k, &m, e, nb, nb + 2 * rot, T0), from);
        assert!(
            r.as_ref().is_ok_and(Inserted::is_stored),
            "epoch {e}: {r:?}"
        );
    }
    // Too soon after epoch 4 (within rot/8).
    let nb4 = T0 - 30 * DAY + 3 * rot / 4;
    let soon = keys(k, &m, 5, nb4 + rot / 8 - 1, nb4 + rot, T0);
    assert!(matches!(t.insert_from(soon, from), Err(Error::Invalid(_))));
    // Out of order: a higher epoch with an earlier `not_before`.
    let back = keys(k, &m, 9, T0 - 29 * DAY, T0 + DAY, T0);
    assert!(matches!(t.insert_from(back, from), Err(Error::Invalid(_))));
    // Four live are held (1 to 4); an epoch below them all is refused even
    // where it would fit the spacing: none fits below epoch 1 here, so
    // check the cap with a fifth above and then a stale low one.
    let five = keys(k, &m, 5, nb4 + rot / 4, nb4 + rot / 4 + rot, T0);
    assert!(t.insert_from(five, from).unwrap().is_stored());
    // The pruner keeps the four highest epochs.
    let kept = t.kept_objects(T0);
    let held: Vec<Oid> = t
        .objects()
        .into_iter()
        .filter(|o| o.object_type() == object::ObjectType::NodeKeys)
        .filter(|o| Statement_signer(&m, o) == k.kid())
        .map(SignedObject::oid)
        .collect();
    assert_eq!(held.len(), 5);
    assert_eq!(held.iter().filter(|o| kept.contains(o)).count(), 4);
}

#[allow(non_snake_case)]
fn Statement_signer(m: &Mesh, o: &SignedObject) -> Kid {
    object::Statement::parse(o.clone(), Some(&m.mesh))
        .unwrap()
        .header
        .signer
}

/// With `node_keys_max` live NodeKeys held, one whose epoch is below all
/// of them is refused.
#[test]
fn b_nodekeys_below_the_live_cap_are_refused() {
    let mut m = Mesh::new(35_012);
    let k = SigningKey::generate(&mut m.rng);
    let rot = 30 * DAY;
    // A node of op1's, with no NodeKeys yet.
    let o1 = m.ops.get_mut("op1").unwrap();
    let req = mint::join_request(&k, &m.mesh, &o1.key.kid(), "z", &mut m.rng);
    let c = mint::node_cert(
        &o1.key,
        &mut o1.chain,
        m.mesh,
        &req,
        "op1",
        3,
        (T0 - DAY, T0 + 300 * DAY),
        None,
        hlc(T0),
    )
    .unwrap();
    let e = m.endorse("op2", &c, hlc(T0) + 1);
    let mut t = m.genesis_trust();
    t.insert(c).unwrap();
    t.insert(e).unwrap();
    at_t0(&mut t);
    let from = peer(&m, "n1");
    for (ep, i) in [(10u64, 0u64), (11, 1), (12, 2), (13, 3)] {
        let nb = T0 - 30 * DAY + i * rot / 4;
        assert!(
            t.insert_from(keys(&k, &m, ep, nb, nb + rot, T0), from)
                .unwrap()
                .is_stored()
        );
    }
    // Epoch 5 with an earlier `not_before` than all four: the order fits,
    // the spacing fits, the cap refuses it.
    let low = keys(&k, &m, 5, T0 - 60 * DAY, T0 + DAY, T0);
    assert!(matches!(t.insert_from(low, from), Err(Error::Invalid(_))));
}

/// The Architect's gap 6 for NodeKeys: one dead at τ is refused (synced,
/// within the tolerance), one more than a rotation ahead too; an unsynced
/// node refuses nothing as expired.
#[test]
fn b_nodekeys_dead_or_far_ahead_are_refused_unless_unsynced() {
    let mut m = Mesh::new(35_013);
    // A node of op1's, anchored, with no NodeKeys yet: no order or
    // spacing rule bears on its first.
    let k = SigningKey::generate(&mut m.rng);
    let o1 = m.ops.get_mut("op1").unwrap();
    let req = mint::join_request(&k, &m.mesh, &o1.key.kid(), "z", &mut m.rng);
    let c = mint::node_cert(
        &o1.key,
        &mut o1.chain,
        m.mesh,
        &req,
        "op1",
        3,
        (T0 - 100 * DAY, T0 + 300 * DAY),
        None,
        hlc(T0),
    )
    .unwrap();
    let e = m.endorse("op2", &c, hlc(T0) + 1);
    let fresh = |now: Option<(u64, ClockState)>| {
        let mut t = m.genesis_trust();
        t.insert(c.clone()).unwrap();
        t.insert(e.clone()).unwrap();
        if let Some((tau, clock)) = now {
            t.set_now(tau, clock);
        }
        t
    };
    let from = peer(&m, "n1");
    let dead = keys(&k, &m, 9, T0 - 90 * DAY, T0 - 60 * DAY, T0);
    let ahead = keys(&k, &m, 9, T0 + 31 * DAY + 2 * 3_600_000, T0 + 61 * DAY, T0);
    let mut t = fresh(Some((T0, SYNCED)));
    assert!(matches!(
        t.insert_from(dead.clone(), from),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(t.insert_from(ahead, from), Err(Error::Invalid(_))));
    let mut t = fresh(Some((T0, ClockState::Unsynced)));
    assert!(t.insert_from(dead, from).unwrap().is_stored());
    // Dead by less than a loose clock's tolerance: not refused.
    let mut t = fresh(Some((
        T0 + 30 * DAY + 1_000,
        ClockState::Loose {
            half_width_ms: 2_000,
        },
    )));
    let edge = keys(&k, &m, 9, T0, T0 + 30 * DAY, T0);
    assert!(t.insert_from(edge, from).unwrap().is_stored());
}

/// A NodeKeys key of the wrong length for its suite is refused on its
/// content alone, and counts as junk; the other NodeKeys refusals do not.
#[test]
fn b_a_wrong_key_length_counts_as_junk() {
    let m = Mesh::new(35_014);
    let k = &m.nodes["n1"].key;
    let bad = mint::sign_plain(
        k,
        m.mesh,
        hlc(T0),
        Body::NodeKeys(NodeKeys {
            epoch: 7,
            suite: 2,
            handshake_pk: vec![1; 32],
            release_pk: vec![1; 32],
            not_before: T0,
            not_after: T0 + DAY,
            bundle_pk: vec![1; 32],
        }),
    )
    .unwrap();
    let mut t = m.genesis_trust();
    let e = t.insert_from(bad, Source::Peer(k.kid())).unwrap_err();
    assert!(
        matches!(e, Error::OverBound(_)) && e.counts_as_junk(),
        "{e:?}"
    );
    let again = keys(k, &m, 1, T0, T0 + DAY, T0);
    let e = t.insert_from(again, Source::Peer(k.kid())).unwrap_err();
    assert!(
        !e.counts_as_junk(),
        "a second NodeKeys of an epoch reads what is held"
    );
}

// ---------------------------------------------------------------------------
// (c) PeerRecords.
// ---------------------------------------------------------------------------

/// Counts, `sw` and size: over any, refused on content, as junk. The
/// largest record the counts allow (4,455 B, the Architect's measure)
/// fits.
#[test]
fn c_peer_records_over_their_counts_or_size_are_refused() {
    let m = Mesh::new(35_020);
    let k = &m.nodes["n1"].key;
    let from = Source::Peer(k.kid());
    let mut t = m.genesis_trust();
    at_t0(&mut t);
    for (addrs, links, sw) in [(17, 2, 8), (2, 33, 8), (2, 2, 65)] {
        let e = t
            .insert_from(record(k, &m, 10, addrs, links, sw, T0), from)
            .unwrap_err();
        assert!(
            matches!(e, Error::OverBound(_)) && e.counts_as_junk(),
            "{e:?}"
        );
    }
    // Within the counts but over 4.5 KiB: links with long fields.
    let big = mint::peer_record(
        k,
        m.mesh,
        PeerRecord {
            seq: 11,
            addrs: vec![PeerAddr {
                ip: vec![192, 0, 2, 1],
                port: 1,
                kind: 2,
            }],
            links: vec![link(1, 200); 32],
            queue: None,
            time: None,
            disc_epoch: 1,
            sw: "x".into(),
            elog: None,
        },
        hlc(T0),
    )
    .unwrap();
    assert!(big.encode().len() > 4608);
    assert!(matches!(t.insert_from(big, from), Err(Error::OverBound(_))));
    // The largest record the rules allow.
    let a: Vec<PeerAddr> = (0..16)
        .map(|i| PeerAddr {
            ip: vec![0x20 + i as u8; 32],
            port: 65535,
            kind: 4,
        })
        .collect();
    let max = Value::map([
        (0, Value::bytes(vec![7u8; 32])),
        (1, Value::Bool(true)),
        (2, Value::Uint(u64::MAX)),
        (3, Value::Uint(u64::MAX)),
        (4, Value::Uint(u64::MAX)),
        (5, Value::Uint(u64::MAX)),
        (6, Value::Uint(u64::MAX)),
        (7, Value::Uint(u64::MAX)),
        (8, Value::Uint(u64::MAX)),
    ]);
    let largest = mint::peer_record(
        k,
        m.mesh,
        PeerRecord {
            seq: u64::MAX,
            addrs: a,
            links: vec![max; 32],
            queue: Some(Value::map([
                (0, Value::Uint(u64::MAX)),
                (1, Value::Uint(u64::MAX)),
            ])),
            time: Some(Value::map([
                (0, Value::Bool(true)),
                (1, Value::Uint(3_600_000)),
            ])),
            disc_epoch: u64::MAX,
            sw: "m".repeat(64),
            elog: Some(Value::map([
                (0, Value::Uint(u64::MAX)),
                (1, Value::bytes(vec![1u8; 32])),
            ])),
        },
        hlc(T0),
    )
    .unwrap();
    assert_eq!(largest.encode().len(), 4455);
    assert!(t.insert_from(largest, from).unwrap().is_stored());
}

/// Origination trims a record to what every node stores: 16 addresses,
/// 32 links and a 64-byte `sw`, at a character boundary.
#[test]
fn c_origination_trims_a_peer_record_to_its_counts() {
    let m = Mesh::new(35_022);
    let k = &m.nodes["n1"].key;
    let o = mint::peer_record(
        k,
        m.mesh,
        PeerRecord {
            seq: 1_000,
            addrs: (0..20)
                .map(|i| PeerAddr {
                    ip: vec![i as u8; 16],
                    port: 1,
                    kind: 2,
                })
                .collect(),
            links: vec![link(1, 4); 40],
            queue: None,
            time: None,
            disc_epoch: 1,
            sw: format!("{}é", "m".repeat(63)),
            elog: None,
        },
        hlc(T0),
    )
    .unwrap();
    let s = object::Statement::parse(o.clone(), Some(&m.mesh)).unwrap();
    let Body::PeerRecord(r) = s.body else {
        panic!()
    };
    assert_eq!(
        (r.addrs.len(), r.links.len(), r.sw.as_str()),
        (16, 32, "m".repeat(63).as_str())
    );
    let mut t = m.trust(&["n1"]);
    at_t0(&mut t);
    let r = t.insert_from(o, Source::Peer(k.kid()));
    assert!(r.as_ref().is_ok_and(Inserted::is_stored), "{r:?}");
}

/// A future-dated PeerRecord is kept (its `hlc` is not tested, §13.1): a
/// node a day ahead, as N3 in the acceptance run's step 7, is not cut off.
#[test]
fn c_a_future_dated_peer_record_is_kept() {
    let m = Mesh::new(35_021);
    let k = &m.nodes["n3"].key;
    let mut t = m.genesis_trust();
    at_t0(&mut t);
    let r = record(k, &m, 2, 2, 8, 8, T0 + DAY);
    assert!(t.insert_from(r, Source::Peer(k.kid())).unwrap().is_stored());
}

// ---------------------------------------------------------------------------
// (d) Revocations.
// ---------------------------------------------------------------------------

/// The Architect's gap 4, turned round: a node's Revocations of itself,
/// many, each with as much `evidence` as allowed: one decides (the
/// earliest day of `effective`), and the rest are refused or, displaced,
/// kept by nothing. More than 16 `evidence` oids is malformed.
#[test]
fn d_a_nodes_own_revocations_keep_the_earliest_day() {
    let m = Mesh::new(35_030);
    let mut t = m.genesis_trust();
    at_t0(&mut t);
    let k = &m.nodes["n2"].key;
    let from = Source::Peer(k.kid());
    let rev = |eff: u64, at: u64, ev: usize| {
        mint::revoke_self(
            k,
            m.mesh,
            Revocation {
                subject: k.kid(),
                subject_kind: revoke::NODE,
                reason: revoke::COMPROMISE,
                effective: eff,
                last_good: None,
                evidence: (0..ev).map(|i| Oid([i as u8; 32])).collect(),
            },
            hlc(at),
        )
    };
    assert!(
        matches!(rev(T0, T0, 17), Err(Error::Malformed(_))),
        "no tool signs one"
    );
    let mut stored = Vec::new();
    for i in 0..100u64 {
        let r = rev(T0 + i * DAY, T0 + i, 16).unwrap();
        if t.insert_from(r.clone(), from).is_ok_and(|x| x.is_stored()) {
            stored.push(r);
        }
    }
    assert_eq!(stored.len(), 1, "only the first is earliest");
    // A day before n2's first certificate counts as that day: an earlier
    // one displaces only by a lower oid that day.
    let first_nb = T0 - 28 * DAY;
    let a = rev(first_nb - 10 * DAY, T0 + 200, 16).unwrap();
    let b = rev(first_nb - 20 * DAY, T0 + 201, 16).unwrap();
    let (lo, hi) = if a.oid() < b.oid() { (a, b) } else { (b, a) };
    assert!(t.insert_from(lo.clone(), from).unwrap().is_stored());
    assert!(t.insert_from(hi, from).is_err(), "same day, higher oid");
    let kept: Vec<Oid> = stored
        .iter()
        .chain([&lo])
        .map(|o| o.oid())
        .filter(|o| t.kept_as_link(o, T0))
        .collect();
    assert_eq!(kept, vec![lo.oid()]);
    // Parsing refuses 17 oids from anyone, as junk.
    let header = Header {
        t: object::ObjectType::Revocation,
        mesh: m.mesh,
        signer: k.kid(),
        hlc: hlc(T0),
        chain: None,
    };
    let body = Body::Revocation(Revocation {
        subject: k.kid(),
        subject_kind: revoke::NODE,
        reason: revoke::COMPROMISE,
        effective: T0,
        last_good: None,
        evidence: (0..17).map(|i| Oid([i as u8; 32])).collect(),
    });
    let wide = object::sign(k, &header, &body).unwrap();
    let e = t.insert_from(wide, from).unwrap_err();
    assert!(matches!(e, Error::Malformed(_)) && e.counts_as_junk());
}

/// The Cryptographer's gap A, turned round: op4 (no OperatorCert) signs
/// 100 Revocations of itself and 100 of n4: at most one of itself and two
/// of n4 are kept, whatever came first, and kept 50 years on grows by no
/// more than they and their `last_good`s.
#[test]
fn d_an_operator_keys_revocations_are_bounded() {
    let mut m = Mesh::new(35_031);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    at_t0(&mut t);
    let from = peer(&m, "n4");
    let n4 = m.nodes["n4"].key.kid();
    let cert_oid = m.nodes["n4"].cert.oid();
    let far = T0 + 50 * 365 * DAY;
    let before = t.kept_links(far).len();
    let mesh = m.mesh;
    let op = m.ops.get_mut("op4").unwrap();
    let mut all = Vec::new();
    for i in 0..100u64 {
        let ev: Vec<Oid> = (0..16).map(|k| Oid([(i as u8) ^ k; 32])).collect();
        let own = mint::revoke_chained(
            &op.key,
            &mut op.chain,
            mesh,
            Revocation {
                subject: op.key.kid(),
                subject_kind: revoke::OPERATOR,
                reason: revoke::RETIRED,
                effective: T0,
                last_good: Some(cert_oid),
                evidence: ev.clone(),
            },
            hlc(T0 + 10 * i),
        )
        .unwrap();
        let node = mint::revoke_chained(
            &op.key,
            &mut op.chain,
            mesh,
            Revocation {
                subject: n4,
                subject_kind: revoke::NODE,
                reason: revoke::COMPROMISE,
                effective: T0,
                last_good: None,
                evidence: ev,
            },
            hlc(T0 + 10 * i + 5),
        )
        .unwrap();
        all.push(own);
        all.push(node);
    }
    for o in &all {
        let _ = t.insert_from(o.clone(), from);
    }
    let kept = kept_of(&t, &all, far);
    assert!(kept.len() <= 3, "{}", kept.len());
    // Beside the three Revocations, the own one's `last_good` (n4's
    // NodeCert, past its own life at `far`) lives, with its two
    // Endorsements: a bound that does not grow with what op4 signs.
    assert_eq!(t.kept_links(far).len(), before + 6);
    // In the other order the same ones decide.
    let mut u = m.trust(&["n1", "n2", "n3", "n4"]);
    at_t0(&mut u);
    for o in all.iter().rev() {
        let _ = u.insert_from(o.clone(), from);
    }
    let kept_u = kept_of(&u, &all, far);
    assert_eq!(
        kept.iter().map(|o| o.oid()).collect::<Vec<_>>(),
        kept_u.iter().map(|o| o.oid()).collect::<Vec<_>>()
    );
}

/// Review finding: an operator key's Revocations of itself whose
/// `last_good` names another key's statement place nothing; however they
/// arrive, at most one of them decides and is kept. A node's own
/// Revocations of itself, sent best last so each displaces the one
/// before, leave one stored: the displaced are deleted (row 35 (d)).
#[test]
fn d_revocations_that_place_nothing_or_are_displaced_do_not_pile_up() {
    let mut m = Mesh::new(35_035);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    at_t0(&mut t);
    let from = peer(&m, "n1");
    let far = T0 + 50 * 365 * DAY;
    let before = t.kept_links(far).len();
    let foreign = m.genesis.oid();
    let o4 = m.ops.get_mut("op4").unwrap();
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let mut chain = o4.chain.clone();
    let mut revs: Vec<SignedObject> = (0..50u64)
        .map(|i| op_self_revocation(&key, &mut chain, &m, foreign, hlc(T0 + DAY) + i))
        .collect();
    // Best last: highest oid first.
    revs.sort_by_key(|r| std::cmp::Reverse(r.oid()));
    for r in &revs {
        let _ = t.insert_from(r.clone(), from);
    }
    let kept = kept_of(&t, &revs, far).len();
    assert!(kept <= 1, "{kept}");
    assert!(t.kept_links(far).len() <= before + 1);
    // Row 40 (c): the rest are not stored as links either.
    assert!(revs.iter().filter(|r| t.contains(&r.oid())).count() <= 1);
    let _ = t.take_displaced();
    // A node's own, unchained: one stays stored.
    let k = SigningKey::from_seed(&m.nodes["n2"].key.to_seed());
    let mut own: Vec<SignedObject> = (0..50u64)
        .map(|i| self_revocation(&k, &m, T0, T0 + i))
        .collect();
    own.sort_by_key(|r| std::cmp::Reverse(r.oid()));
    let from3 = peer(&m, "n3");
    let mut stored = 0;
    for r in &own {
        if t.insert_from(r.clone(), from3).unwrap().is_stored() {
            stored += 1;
        }
    }
    assert_eq!(stored, own.len(), "each one is better than the last");
    assert_eq!(own.iter().filter(|r| t.contains(&r.oid())).count(), 1);
    assert!(t.contains(&own.last().unwrap().oid()));
    let gone = t.take_displaced();
    assert_eq!(gone.len(), own.len() - 1);
}

/// An operator key's Revocations of itself: the lowest `last_good` and the
/// highest on the chain decide, whatever the order; one between them is
/// refused, and the verdict on every statement is as with all of them.
#[test]
fn d_an_operator_keeps_its_lowest_and_highest_last_good() {
    let mut m = Mesh::new(35_032);
    // op1 signs three Endorsements; its own Revocations name each.
    let certs: Vec<SignedObject> = ["n2", "n3", "n4"]
        .iter()
        .map(|n| m.nodes[*n].cert.clone())
        .collect();
    let es: Vec<SignedObject> = certs
        .iter()
        .enumerate()
        .map(|(i, c)| m.endorse("op1", c, hlc(T0) + i as u64))
        .collect();
    let o1 = m.ops.get_mut("op1").unwrap();
    let key = SigningKey::from_seed(&o1.key.to_seed());
    // On three branches: of one branch only the lowest decides (row 40 (b)).
    let chain = o1.chain.clone();
    let revs: Vec<SignedObject> = es
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let mut c = chain.clone();
            op_self_revocation(&key, &mut c, &m, e.oid(), hlc(T0 + DAY) + i as u64)
        })
        .collect();
    let from = peer(&m, "n2");
    let base = |m: &Mesh| {
        let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
        for e in &es {
            let _ = t.insert(e.clone());
        }
        at_t0(&mut t);
        t
    };
    // Lowest and highest first: the middle one is refused.
    let mut t = base(&m);
    assert!(t.insert_from(revs[0].clone(), from).unwrap().is_stored());
    assert!(t.insert_from(revs[2].clone(), from).unwrap().is_stored());
    assert!(matches!(
        t.insert_from(revs[1].clone(), from),
        Err(Error::Invalid(_))
    ));
    // The middle one first: it is displaced, kept by nothing once the
    // others come.
    let mut u = base(&m);
    for r in [&revs[1], &revs[0], &revs[2]] {
        assert!(u.insert_from(r.clone(), from).unwrap().is_stored());
    }
    let tau = T0 + 2 * DAY;
    assert!(!u.kept_as_link(&revs[1].oid(), tau));
    assert!(u.kept_as_link(&revs[0].oid(), tau) && u.kept_as_link(&revs[2].oid(), tau));
    // Same verdicts with two as with three.
    let jt = t.judge(tau, SYNCED);
    let ju = u.judge(tau, SYNCED);
    for n in ["n1", "n2", "n3", "n4"] {
        let id = m.nodes[n].key.kid();
        assert_eq!(jt.node(&id).is_allied(), ju.node(&id).is_allied(), "{n}");
    }
}

/// A `last_good` that names the key's own Revocation of itself is refused;
/// a key's Revocation of itself whose `last_good` is not held waits, is
/// named to fetch, and is stored when the link comes.
#[test]
fn d_a_self_revocation_waits_for_its_last_good() {
    let mut m = Mesh::new(35_033);
    let mesh = m.mesh;
    let from = peer(&m, "n2");
    let n1 = m.nodes["n1"].key.kid();
    let o1 = m.ops.get_mut("op1").unwrap();
    let key = SigningKey::from_seed(&o1.key.to_seed());
    let mut chain = o1.chain.clone();
    let _ = mesh;
    let n4_cert = m.nodes["n4"].cert.clone();
    let e = mint::endorse(&key, &mut chain, m.mesh, &n4_cert, 3, hlc(T0)).unwrap();
    let r = op_self_revocation(&key, &mut chain, &m, e.oid(), hlc(T0 + DAY));
    let mut t = m.trust(&["n1", "n2", "n3"]);
    at_t0(&mut t);
    assert_eq!(t.insert_from(r.clone(), from).unwrap(), Inserted::Pending);
    assert!(t.missing_links(T0).contains(&e.oid()));
    match t.insert_from(e.clone(), Source::Asked(n1)).unwrap() {
        Inserted::Stored { also, .. } => assert_eq!(also, vec![r.oid()]),
        other => panic!("{other:?}"),
    }
    // A `last_good` naming that Revocation: refused.
    let r2 = op_self_revocation(&key, &mut chain, &m, r.oid(), hlc(T0 + 2 * DAY));
    assert!(matches!(t.insert_from(r2, from), Err(Error::Invalid(_))));
}

/// An honest operator's single node Revocation is never displaced by a
/// thief's later ones: the lowest in the chain and the earliest day stay.
#[test]
fn d_a_thief_cannot_displace_the_lowest_node_revocation() {
    let mut m = Mesh::new(35_034);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    at_t0(&mut t);
    let from = peer(&m, "n1");
    let n4 = m.nodes["n4"].key.kid();
    let mesh = m.mesh;
    let o4 = m.ops.get_mut("op4").unwrap();
    let mut rev = |eff: u64, at: u64| {
        mint::revoke_chained(
            &o4.key,
            &mut o4.chain,
            mesh,
            Revocation {
                subject: n4,
                subject_kind: revoke::NODE,
                reason: revoke::COMPROMISE,
                effective: eff,
                last_good: None,
                evidence: vec![],
            },
            hlc(at),
        )
        .unwrap()
    };
    let honest = rev(T0, T0);
    let later: Vec<SignedObject> = (1..20u64)
        .map(|i| rev(T0 + i * DAY, T0 + i * DAY + 1))
        .collect();
    assert!(t.insert_from(honest.clone(), from).unwrap().is_stored());
    for l in &later {
        let r = t.insert_from(l.clone(), from);
        assert!(matches!(r, Err(Error::Invalid(_))), "{r:?}");
    }
    assert!(t.kept_as_link(&honest.oid(), T0 + DAY));
}

// ---------------------------------------------------------------------------
// (e) Operator chains.
// ---------------------------------------------------------------------------

/// A statement above the highest `last_good` of its key's counting root
/// Revocations is refused from a peer; below it, stored.
#[test]
fn e_a_statement_above_the_roots_last_good_is_refused() {
    let mut m = Mesh::new(35_040);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    at_t0(&mut t);
    let from = peer(&m, "n1");
    let n4_cert = m.nodes["n4"].cert.clone();
    let lg = m.endorse("op3", &n4_cert, hlc(T0));
    let above = m.endorse("op3", &m.nodes["n2"].cert.clone(), hlc(T0) + 1);
    let op3 = m.ops["op3"].key.kid();
    assert!(t.insert_from(lg.clone(), from).unwrap().is_stored());
    let signer = m.root.signer(&[1, 3, 5]).unwrap();
    let at = hlc(T0 + DAY).max(m.root_chain.last_hlc);
    let root = mint::revoke_chained(
        &signer,
        &mut m.root_chain,
        m.mesh,
        Revocation {
            subject: op3,
            subject_kind: revoke::OPERATOR,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: Some(lg.oid()),
            evidence: vec![],
        },
        at,
    )
    .unwrap();
    assert!(t.insert(root).unwrap().is_stored());
    assert!(matches!(
        t.insert_from(above.clone(), from),
        Err(Error::Invalid(_))
    ));
    // From the node itself (its own log) it is not refused.
    assert!(t.insert(above).unwrap().is_stored());
}

/// A walk fetches at most `max_chain_run` statements of one key below a
/// `last_good`: past that, the next link is alerted on, not asked for.
#[test]
fn e_a_walk_past_max_chain_run_asks_for_no_more() {
    let run = 6u64;
    let mut m = Mesh::new_with(35_041, vec![(51, Value::Uint(run))]);
    let n4_cert = m.nodes["n4"].cert.clone();
    let mut es = Vec::new();
    for i in 0..10u64 {
        es.push(m.endorse("op3", &n4_cert, hlc(T0) + i));
    }
    let last = es.last().unwrap().oid();
    let key = SigningKey::from_seed(&m.ops["op3"].key.to_seed());
    let mut chain = m.ops["op3"].chain.clone();
    let r = op_self_revocation(&key, &mut chain, &m, last, hlc(T0 + DAY));
    let walk_with = |held: usize| {
        let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
        // es[10 - held ..] held, es[9 - held] missing.
        for e in &es[10 - held..] {
            t.insert(e.clone()).unwrap();
        }
        t.insert(r.clone()).unwrap();
        t
    };
    let short = walk_with(3);
    assert!(short.missing_links(T0 + DAY).contains(&es[6].oid()));
    let long = walk_with(run as usize);
    assert!(
        !long
            .missing_links(T0 + DAY)
            .contains(&es[9 - run as usize].oid())
    );
    assert!(
        long.chain_alerts(T0 + DAY)
            .iter()
            .any(|a| a.evidence.contains(&es[9 - run as usize].oid())),
        "{:?}",
        long.chain_alerts(T0 + DAY)
    );
}

// ---------------------------------------------------------------------------
// (f) Per peer: pending bounds and junk.
// ---------------------------------------------------------------------------

/// Pending objects (not revocations) from one peer: at most 256 and
/// 512 KiB, its own oldest dropped first; another peer's are untouched.
/// Junk NodeCerts its own overflow drops are charged to it; a NodeCert
/// whose Endorsement waits, or whose signer the node knows, is not.
#[test]
fn f_pending_is_bounded_per_peer_and_dropped_junk_counts() {
    let mut m = Mesh::new(35_050);
    let mut t = m.genesis_trust();
    at_t0(&mut t);
    let flooder = m.nodes["n3"].key.kid();
    let honest = m.nodes["n2"].key.kid();
    // The honest peer's NodeCert of n4 waits for its Endorsement.
    let n4_cert = m.nodes["n4"].cert.clone();
    assert_eq!(
        t.insert_from(n4_cert.clone(), Source::Peer(honest))
            .unwrap(),
        Inserted::Pending
    );
    let mut bytes = 0u64;
    let mut sizes = Vec::new();
    for i in 0..(MAX_PENDING_PER_PEER as u64 + 44) {
        let o = SigningKey::generate(&mut m.rng);
        let k = SigningKey::generate(&mut m.rng);
        let c = junk_cert(
            &mut m,
            &o,
            &mut Chain::new(),
            &k,
            (T0, T0 + 300 * DAY),
            T0 + i,
        );
        let n = c.encode().len() as u64;
        sizes.push(n);
        bytes += n;
        assert_eq!(
            t.insert_from(c, Source::Peer(flooder)).unwrap(),
            Inserted::Pending
        );
    }
    let junk = t.take_junk();
    let dropped: u64 = sizes[..44].iter().sum();
    assert_eq!(
        junk.iter()
            .map(|(p, _)| *p)
            .collect::<std::collections::BTreeSet<_>>(),
        [flooder].into()
    );
    assert_eq!(junk.iter().map(|(_, b)| b).sum::<u64>(), dropped);
    assert!(bytes - dropped <= MAX_PENDING_BYTES_PER_PEER as u64);
    // The honest peer's NodeCert still waits, and its Endorsement stores it.
    match t
        .insert_from(m.nodes["n4"].endorsements[0].clone(), Source::Peer(honest))
        .unwrap()
    {
        Inserted::Stored { also, .. } => assert!(also.contains(&n4_cert.oid())),
        other => panic!("{other:?}"),
    }
    assert!(t.take_junk().is_empty());
}

/// A NodeCert whose Endorsement waits too (its endorser's OperatorCert
/// not held yet) is not charged when the overflow drops it; one signed by
/// a key the node knows is not either.
#[test]
fn f_a_dropped_nodecert_with_a_waiting_endorsement_is_not_junk() {
    let mut m = Mesh::new(35_051);
    let mut t = TrustSet::new(m.genesis.clone()).unwrap();
    at_t0(&mut t);
    let p = m.nodes["n1"].key.kid();
    let n4_cert = m.nodes["n4"].cert.clone();
    let n4_endorsement = m.nodes["n4"].endorsements[0].clone();
    // No OperatorCerts held: n4's Endorsement waits for its signer's.
    assert_eq!(
        t.insert_from(n4_cert.clone(), Source::Peer(p)).unwrap(),
        Inserted::Pending
    );
    assert_eq!(
        t.insert_from(n4_endorsement, Source::Peer(p)).unwrap(),
        Inserted::Pending
    );
    let mut junk = Vec::new();
    let mut charged = None;
    for i in 0..MAX_PENDING_PER_PEER as u64 + 4 {
        let o = SigningKey::generate(&mut m.rng);
        let k = SigningKey::generate(&mut m.rng);
        let c = junk_cert(
            &mut m,
            &o,
            &mut Chain::new(),
            &k,
            (T0, T0 + 300 * DAY),
            T0 + i,
        );
        junk.push(c.clone());
        let _ = t.insert_from(c, Source::Peer(p));
        let j = t.take_junk();
        if !j.is_empty() {
            charged = Some((i, j));
            break;
        }
    }
    // n4's NodeCert went first, uncharged (its Endorsement waits); the
    // Endorsement went next (no NodeCert); the first junk NodeCert is the
    // first charge, at its own size.
    let (i, j) = charged.expect("the overflow charges a junk NodeCert");
    assert_eq!(i, MAX_PENDING_PER_PEER as u64);
    assert_eq!(j, vec![(p, junk[0].encode().len() as u64)]);
    assert!(!t.contains(&n4_cert.oid()));

    // A NodeCert nobody endorsed, but signed by an operator key the node
    // holds, is not charged either: an honest peer forwards such a link.
    let mut t = m.trust(&["n1", "n2"]);
    let k = SigningKey::generate(&mut m.rng);
    let req = mint::join_request(&k, &m.mesh, &m.ops["op1"].key.kid(), "fresh", &mut m.rng);
    let o1 = m.ops.get_mut("op1").unwrap();
    let mut chain = o1.chain.clone();
    let fresh = mint::node_cert(
        &o1.key,
        &mut chain,
        m.mesh,
        &req,
        "fresh",
        3,
        (T0, T0 + 300 * DAY),
        None,
        hlc(T0) + 50,
    )
    .unwrap();
    assert_eq!(
        t.insert_from(fresh.clone(), Source::Peer(p)).unwrap(),
        Inserted::Pending
    );
    for i in 0..MAX_PENDING_PER_PEER as u64 {
        let o = SigningKey::generate(&mut m.rng);
        let k = SigningKey::generate(&mut m.rng);
        let c = junk_cert(
            &mut m,
            &o,
            &mut Chain::new(),
            &k,
            (T0, T0 + 300 * DAY),
            T0 + i,
        );
        let _ = t.insert_from(c, Source::Peer(p));
    }
    assert!(
        t.take_junk().is_empty(),
        "the dropped NodeCert's signer is known"
    );
    assert!(!t.contains(&fresh.oid()));
}

/// Waiting revocations: at most 4096 and 1 MiB per sending peer; past
/// either, the peer's new ones are refused, none evicted.
#[test]
fn f_waiting_revocations_are_bounded_in_bytes_too() {
    let mut m = Mesh::new(35_052);
    let mut t = m.genesis_trust();
    let flooder = peer(&m, "n3");
    let mut total = 0usize;
    let mut refused = false;
    for i in 0..3000u64 {
        let k = SigningKey::generate(&mut m.rng);
        let r = mint::revoke_self(
            &k,
            m.mesh,
            Revocation {
                subject: k.kid(),
                subject_kind: revoke::NODE,
                reason: revoke::COMPROMISE,
                effective: T0,
                last_good: None,
                evidence: (0..16).map(|j| Oid([(i as u8) ^ j; 32])).collect(),
            },
            hlc(T0 + i),
        )
        .unwrap();
        let n = r.encode().len();
        match t.insert_from(r, flooder) {
            Ok(Inserted::Pending) => total += n,
            Err(_) => {
                refused = true;
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(refused);
    assert!(total <= MAX_PENDING_REVOCATION_BYTES_PER_PEER);
    assert!(total + 800 > MAX_PENDING_REVOCATION_BYTES_PER_PEER);
    // Another peer's still wait.
    let k = SigningKey::generate(&mut m.rng);
    assert_eq!(
        t.insert_from(self_revocation(&k, &m, T0, T0), peer(&m, "n2"))
            .unwrap(),
        Inserted::Pending
    );
}

/// Which refusals count against a peer: on content alone, never what
/// reads the clock or what is held.
#[test]
fn f_only_refusals_on_content_count_as_junk() {
    assert!(Error::BadSignature.counts_as_junk());
    assert!(Error::Malformed("x").counts_as_junk());
    assert!(Error::OverBound("x").counts_as_junk());
    assert!(!Error::Invalid("x").counts_as_junk());
    assert!(!Error::NotAuthorised("x").counts_as_junk());
    assert!(!Error::TooLarge { len: 1, limit: 0 }.counts_as_junk());
    assert!(!Error::Unsupported("x").counts_as_junk());
}

// ---------------------------------------------------------------------------
// The keep answer for every class.
// ---------------------------------------------------------------------------

/// `kept_objects` names the NodeKeys and PeerRecords to keep: a node's
/// PeerRecord while one of its NodeCerts is kept, its NodeKeys while live.
#[test]
fn kept_objects_cover_nodekeys_and_peer_records() {
    let m = Mesh::new(35_060);
    let t = m.trust(&["n1", "n2", "n3", "n4"]);
    let n4 = &m.nodes["n4"];
    let kept = t.kept_objects(T0);
    assert!(kept.contains(&n4.keys.oid()) && kept.contains(&n4.record.oid()));
    // n4's NodeKeys ends at T0 + 30 d (+ 7 d overlap); its NodeCert at
    // T0 + 300 d + 365 d.
    let later = t.kept_objects(T0 + 40 * DAY);
    assert!(!later.contains(&n4.keys.oid()) && later.contains(&n4.record.oid()));
    let gone = t.kept_objects(T0 + 700 * DAY);
    assert!(!gone.contains(&n4.record.oid()));
    let _ = NodeStatus::Revoked;
}

/// The Cryptographer's objection 1 to pull request #41, turned round: the
/// root revoked op3 with a `last_good`; an honest relay that stored a
/// thief's Endorsements above it, and their NodeCerts, before it heard of
/// that forwards each Endorsement and then its NodeCert. The receiver
/// refuses each Endorsement under (e), a rule that reads what it holds,
/// and the NodeCerts its pending bound drops are not charged to the relay:
/// it sent an Endorsement of each. A peer that sent no Endorsement of what
/// it dropped is still charged.
#[test]
fn f_nodecerts_whose_endorsements_the_receiver_refused_are_not_junk() {
    let mut m = Mesh::new(35_040);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    t.set_now(T0 + DAY, SYNCED);
    let from = peer(&m, "n1");
    let n4_cert = m.nodes["n4"].cert.clone();
    let lg = m.endorse("op3", &n4_cert, hlc(T0));
    let op3 = m.ops["op3"].key.kid();
    assert!(t.insert_from(lg.clone(), from).unwrap().is_stored());
    let mut pairs = Vec::new();
    for i in 0..500u64 {
        let o = SigningKey::generate(&mut m.rng);
        let k = SigningKey::generate(&mut m.rng);
        let c = junk_cert(
            &mut m,
            &o,
            &mut Chain::new(),
            &k,
            (T0, T0 + 300 * DAY),
            T0 + 10 + i,
        );
        let e = m.endorse("op3", &c, hlc(T0) + 10 + i);
        pairs.push((e, c));
    }
    let signer = m.root.signer(&[1, 3, 5]).unwrap();
    let at = hlc(T0 + DAY).max(m.root_chain.last_hlc);
    let root = mint::revoke_chained(
        &signer,
        &mut m.root_chain,
        m.mesh,
        Revocation {
            subject: op3,
            subject_kind: revoke::OPERATOR,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: Some(lg.oid()),
            evidence: vec![],
        },
        at,
    )
    .unwrap();
    assert!(t.insert(root).unwrap().is_stored());
    let mut refused = 0;
    for (e, c) in &pairs {
        if t.insert_from(e.clone(), from).is_err() {
            refused += 1;
        }
        assert_eq!(t.insert_from(c.clone(), from).unwrap(), Inserted::Pending);
    }
    assert_eq!(refused, pairs.len(), "each Endorsement refused under (e)");
    assert!(t.take_junk().is_empty());
    // Such NodeCerts from a peer that sent none of their Endorsements.
    let other = peer(&m, "n2");
    for i in 0..300u64 {
        let o = SigningKey::generate(&mut m.rng);
        let k = SigningKey::generate(&mut m.rng);
        let c = junk_cert(
            &mut m,
            &o,
            &mut Chain::new(),
            &k,
            (T0, T0 + 300 * DAY),
            T0 + 600 + i,
        );
        let _ = t.insert_from(c, other);
    }
    let junk: u64 = t.take_junk().iter().map(|j| j.1).sum();
    assert!(junk > 0, "{junk}");
}

/// The junk budget of the node (64 KiB an hour, `PEER_JUNK_BUDGET` in
/// mm-node).
const JUNK_BUDGET: u64 = 64 * 1024;

/// A junk NodeCert under a fresh operator key, and an Endorsement of it
/// signed by another fresh key that no OperatorCert certifies: anyone can
/// sign one, and nobody can verify it.
fn fake_pair(m: &mut Mesh, at: u64) -> (SignedObject, SignedObject) {
    let o = SigningKey::generate(&mut m.rng);
    let k = SigningKey::generate(&mut m.rng);
    let c = junk_cert(m, &o, &mut Chain::new(), &k, (T0, T0 + 300 * DAY), at);
    let f = SigningKey::generate(&mut m.rng);
    let e = mint::endorse(&f, &mut Chain::new(), m.mesh, &c, 3, hlc(at) + 1).unwrap();
    (e, c)
}

/// Sends `n` fake pairs from `from`, the Endorsement first or second, and
/// returns the size of each object, in the order sent.
fn send_fake_pairs(
    m: &mut Mesh,
    t: &mut TrustSet,
    from: Source,
    n: u64,
    at: u64,
    endorsement_first: bool,
) -> Vec<u64> {
    let mut sent = Vec::new();
    for i in 0..n {
        let (e, c) = fake_pair(m, at + i);
        let objs = if endorsement_first { [e, c] } else { [c, e] };
        for x in objs {
            sent.push(x.encode().len() as u64);
            let _ = t.insert_from(x, from);
        }
    }
    sent
}

/// A peer that sends junk NodeCerts, each with an Endorsement signed by a
/// made-up key, passes its junk budget in either order, as one that sends
/// them bare does (the Cryptographer's probe of pull request #41,
/// `observe_fake_endorsements_dodge_the_junk_count`: 0 B were charged).
/// Its overflow drops its oldest objects, and each drop is charged once
/// 256 newer drops push it out: every object but its last 512 is charged,
/// NodeCerts and Endorsements alike. Only that peer is charged.
#[test]
fn f_endorsements_under_made_up_keys_do_not_dodge_the_junk_budget() {
    for endorsement_first in [true, false] {
        let mut m = Mesh::new(35_060);
        let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
        t.set_now(T0 + DAY, SYNCED);
        let from = peer(&m, "n4");
        let sent = send_fake_pairs(&mut m, &mut t, from, 500, T0, endorsement_first);
        let junk = t.take_junk();
        let charged: Vec<u64> = junk.iter().map(|j| j.1).collect();
        let kept = MAX_PENDING_PER_PEER + MAX_UNVOUCHED_PER_PEER;
        assert_eq!(
            charged,
            sent[..sent.len() - kept],
            "endorsement first {endorsement_first}"
        );
        let total: u64 = charged.iter().sum();
        assert!(total > JUNK_BUDGET, "{total} B charged");
        assert!(junk.iter().all(|(p, _)| Source::Peer(*p) == from));
        // Nothing of it is stored.
        assert_eq!(t.len(), m.trust(&["n1", "n2", "n3", "n4"]).len());
    }
}

/// An honest peer whose Endorsements outrun their endorser's OperatorCert
/// (it comes later, from another peer) is charged nothing, though its
/// overflow drops some of them and their NodeCerts; the rest are stored
/// once the OperatorCert comes. The charges that waited on that endorser
/// are dropped, uncharged, once newer ones push them out.
#[test]
fn f_endorsements_that_outrun_their_endorser_cost_their_sender_nothing() {
    let mut m = Mesh::new(35_061);
    let mut t = TrustSet::new(m.genesis.clone()).unwrap();
    t.set_now(T0 + DAY, SYNCED);
    let p = peer(&m, "n1");
    let mut pairs = Vec::new();
    for i in 0..200u64 {
        let k = SigningKey::generate(&mut m.rng);
        let c = m.cert_for(&k, "late", "op1", (T0, T0 + 300 * DAY), hlc(T0) + 2 * i);
        let e = m.endorse("op1", &c, hlc(T0) + 2 * i + 1);
        pairs.push((e, c));
    }
    for (e, c) in &pairs {
        assert_eq!(t.insert_from(e.clone(), p).unwrap(), Inserted::Pending);
        let _ = t.insert_from(c.clone(), p);
    }
    let dropped = 2 * pairs.len() - MAX_PENDING_PER_PEER;
    assert!(dropped > 0 && dropped < MAX_UNVOUCHED_PER_PEER);
    assert!(t.take_junk().is_empty(), "nothing charged yet");
    // op1's OperatorCert, from another peer: what still waits is stored.
    let op1 = m.ops["op1"].cert.clone().unwrap();
    assert!(t.insert_from(op1, peer(&m, "n2")).unwrap().is_stored());
    let held = pairs.iter().filter(|(_, c)| t.contains(&c.oid())).count();
    assert_eq!(held, MAX_PENDING_PER_PEER / 2);
    assert!(t.take_junk().is_empty());
    // Junk under made-up keys from the same peer pushes the waiting
    // charges out: its first 256 objects fill pending, its next 256 drops
    // fill the waiting charges and push all of op1's out, forgiven. Only
    // what comes after pushes junk's own out, charged.
    let n = (MAX_PENDING_PER_PEER + MAX_UNVOUCHED_PER_PEER) as u64 / 2;
    send_fake_pairs(&mut m, &mut t, p, n, T0 + 1000, true);
    assert!(
        t.take_junk().is_empty(),
        "op1's waiting charges were forgiven"
    );
    send_fake_pairs(&mut m, &mut t, p, 2, T0 + 5000, true);
    assert!(!t.take_junk().is_empty(), "the junk's own are charged");
}

/// A NodeCert whose only waiting Endorsement came from another peer is
/// not charged to the peer that sent the NodeCert when its overflow drops
/// it, not yet: that Endorsement may yet be stored, so the charge waits on
/// its signer. The next junk NodeCert is charged at once.
#[test]
fn f_a_nodecert_another_peer_endorsed_is_not_junk() {
    let mut m = Mesh::new(35_063);
    let mut t = TrustSet::new(m.genesis.clone()).unwrap();
    at_t0(&mut t);
    let (p, q) = (peer(&m, "n1"), peer(&m, "n2"));
    let n4_cert = m.nodes["n4"].cert.clone();
    let n4_endorsement = m.nodes["n4"].endorsements[0].clone();
    // No OperatorCerts held: the Endorsement waits for its signer's.
    assert_eq!(t.insert_from(n4_endorsement, q).unwrap(), Inserted::Pending);
    assert_eq!(t.insert_from(n4_cert, p).unwrap(), Inserted::Pending);
    let mut first = 0;
    for i in 0..MAX_PENDING_PER_PEER as u64 + 1 {
        let o = SigningKey::generate(&mut m.rng);
        let k = SigningKey::generate(&mut m.rng);
        let c = junk_cert(
            &mut m,
            &o,
            &mut Chain::new(),
            &k,
            (T0, T0 + 300 * DAY),
            T0 + i,
        );
        if i == 0 {
            first = c.encode().len() as u64;
        }
        let _ = t.insert_from(c, p);
    }
    let Source::Peer(p) = p else { unreachable!() };
    assert_eq!(t.take_junk(), vec![(p, first)]);
}

/// Endorsements "signed" by a key that may not endorse, such as the
/// rogue's own node key, wait like those under made-up keys, and are
/// charged alike; so are bare junk NodeCerts the rogue signs with its own
/// node key (a node key is no key that signs NodeCerts).
#[test]
fn f_keys_that_may_not_endorse_or_certify_buy_no_free_junk() {
    // Endorsements by the rogue's node key, the NodeCert second.
    let mut m = Mesh::new(35_064);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    t.set_now(T0 + DAY, SYNCED);
    let from = peer(&m, "n4");
    let n4 = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
    let mut sent = Vec::new();
    for i in 0..500u64 {
        let o = SigningKey::generate(&mut m.rng);
        let k = SigningKey::generate(&mut m.rng);
        let c = junk_cert(
            &mut m,
            &o,
            &mut Chain::new(),
            &k,
            (T0, T0 + 300 * DAY),
            T0 + i,
        );
        let e = mint::endorse(&n4, &mut Chain::new(), m.mesh, &c, 3, hlc(T0 + i) + 1).unwrap();
        for x in [c, e] {
            sent.push(x.encode().len() as u64);
            assert!(t.insert_from(x, from).is_ok());
        }
    }
    let charged: Vec<u64> = t.take_junk().iter().map(|j| j.1).collect();
    let kept = MAX_PENDING_PER_PEER + MAX_UNVOUCHED_PER_PEER;
    assert_eq!(charged, sent[..sent.len() - kept]);
    // Bare NodeCerts signed by the rogue's node key: charged at once.
    let mut m = Mesh::new(35_065);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    t.set_now(T0 + DAY, SYNCED);
    let n4 = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
    let mut sizes = Vec::new();
    for i in 0..300u64 {
        let k = SigningKey::generate(&mut m.rng);
        let c = junk_cert(
            &mut m,
            &n4,
            &mut Chain::new(),
            &k,
            (T0, T0 + 300 * DAY),
            T0 + i,
        );
        sizes.push(c.encode().len() as u64);
        assert_eq!(t.insert_from(c, from).unwrap(), Inserted::Pending);
    }
    let charged: Vec<u64> = t.take_junk().iter().map(|j| j.1).collect();
    assert_eq!(charged, sizes[..sizes.len() - MAX_PENDING_PER_PEER]);
}

/// Colluding peers: two send 256 Endorsements each under made-up keys and
/// then nothing, so their own overflow never drops them; a third sends the
/// 512 NodeCerts they name, again and again, so its overflow drops each in
/// turn. It is charged all the same, once its waiting charges are pushed
/// out.
#[test]
fn f_another_peers_made_up_endorsements_shield_nothing() {
    let mut m = Mesh::new(35_066);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    t.set_now(T0 + DAY, SYNCED);
    let a = peer(&m, "n3");
    let mut certs = Vec::new();
    for (j, b) in [peer(&m, "n2"), peer(&m, "n4")].into_iter().enumerate() {
        for i in 0..MAX_PENDING_PER_PEER as u64 {
            let (e, c) = fake_pair(&mut m, T0 + 1000 * j as u64 + i);
            assert_eq!(t.insert_from(e, b).unwrap(), Inserted::Pending);
            certs.push(c);
        }
    }
    let mut charged = 0u64;
    for _ in 0..4 {
        for c in &certs {
            let _ = t.insert_from(c.clone(), a);
        }
        charged += t
            .take_junk()
            .iter()
            .inspect(|(p, _)| assert_eq!(Source::Peer(*p), a))
            .map(|j| j.1)
            .sum::<u64>();
    }
    assert!(charged > JUNK_BUDGET, "{charged} B charged");
}

/// An honest peer whose copy of an Endorsement was a duplicate of one
/// another peer sent first (and whose overflow then dropped it) is not
/// charged for the NodeCert it names: the charge waits on that
/// Endorsement's signer, and the signer turns out to be an operator.
#[test]
fn f_an_endorsement_another_peer_sent_first_still_shields_the_honest() {
    let mut m = Mesh::new(35_067);
    let mut t = TrustSet::new(m.genesis.clone()).unwrap();
    at_t0(&mut t);
    let (h, r) = (peer(&m, "n1"), peer(&m, "n2"));
    let n4_cert = m.nodes["n4"].cert.clone();
    let n4_endorsement = m.nodes["n4"].endorsements[0].clone();
    // The other peer's copy comes first; the honest peer's is a duplicate.
    assert_eq!(
        t.insert_from(n4_endorsement.clone(), r).unwrap(),
        Inserted::Pending
    );
    assert_eq!(t.insert_from(n4_endorsement, h).unwrap(), Inserted::Pending);
    // The other peer's overflow drops it.
    send_fake_pairs(&mut m, &mut t, r, MAX_PENDING_PER_PEER as u64 / 2, T0, true);
    t.take_junk();
    // The honest peer's NodeCert, then its overflow drops it.
    assert_eq!(t.insert_from(n4_cert, h).unwrap(), Inserted::Pending);
    for i in 0..MAX_PENDING_PER_PEER as u64 {
        let k = SigningKey::generate(&mut m.rng);
        let c = m.cert_for(&k, "late", "op1", (T0, T0 + 300 * DAY), hlc(T0) + 100 + i);
        let _ = t.insert_from(c, h);
    }
    let junk = t.take_junk();
    let Source::Peer(hp) = h else { unreachable!() };
    assert!(junk.iter().all(|(p, _)| *p != hp), "{junk:?}");
}

/// A rogue's Endorsement under a made-up key, sent ahead of a real one,
/// does not get an honest peer charged for the NodeCert both name: once
/// the real one is stored, the NodeCert's waiting charge is forgiven,
/// whichever signer it waited on.
#[test]
fn f_a_made_up_endorsement_ahead_of_a_real_one_costs_the_honest_nothing() {
    let mut m = Mesh::new(35_068);
    let mut t = TrustSet::new(m.genesis.clone()).unwrap();
    at_t0(&mut t);
    let (h, q, r) = (peer(&m, "n1"), peer(&m, "n2"), peer(&m, "n3"));
    let n4_cert = m.nodes["n4"].cert.clone();
    let f = SigningKey::generate(&mut m.rng);
    let fake = mint::endorse(&f, &mut Chain::new(), m.mesh, &n4_cert, 3, hlc(T0) + 1).unwrap();
    // The rogue's Endorsement first, then the real one: both wait.
    assert_eq!(t.insert_from(fake, r).unwrap(), Inserted::Pending);
    let real = m.nodes["n4"].endorsements[0].clone();
    assert_eq!(t.insert_from(real, q).unwrap(), Inserted::Pending);
    // The honest peer's NodeCert, then honest pairs that outran their
    // endorser: its overflow drops the NodeCert alone.
    assert_eq!(
        t.insert_from(n4_cert.clone(), h).unwrap(),
        Inserted::Pending
    );
    for i in 0..MAX_PENDING_PER_PEER as u64 / 2 {
        let k = SigningKey::generate(&mut m.rng);
        let c = m.cert_for(
            &k,
            "late",
            "op1",
            (T0, T0 + 300 * DAY),
            hlc(T0) + 100 + 2 * i,
        );
        let e = m.endorse("op1", &c, hlc(T0) + 101 + 2 * i);
        let _ = t.insert_from(e, h);
        let _ = t.insert_from(c, h);
    }
    assert!(!t.contains(&n4_cert.oid()));
    assert!(t.take_junk().is_empty());
    // The OperatorCerts come: the real Endorsement is stored.
    for o in m.op_certs() {
        assert!(t.insert_from(o, q).unwrap().is_stored());
    }
    // Junk from the honest peer's link pushes the NodeCert's waiting
    // charge out, and nothing else of its: it is forgiven.
    send_fake_pairs(
        &mut m,
        &mut t,
        h,
        MAX_UNVOUCHED_PER_PEER as u64,
        T0 + 1000,
        true,
    );
    assert!(t.take_junk().is_empty());
    send_fake_pairs(&mut m, &mut t, h, 1, T0 + 5000, true);
    assert!(!t.take_junk().is_empty(), "the junk's own are charged");
}

/// Pairs of a NodeCert under operator `op` and `op`'s Endorsement of it, as
/// an honest peer forwards them when they outrun `op`'s OperatorCert.
fn late_pairs(m: &mut Mesh, op: &str, n: u64, base: u64) -> Vec<SignedObject> {
    let mut v = Vec::new();
    for i in 0..n {
        let k = SigningKey::generate(&mut m.rng);
        let c = m.cert_for(&k, "late", op, (T0, T0 + 300 * DAY), hlc(T0) + base + 2 * i);
        v.push(m.endorse(op, &c, hlc(T0) + base + 2 * i + 1));
        v.push(c);
    }
    v
}

/// NodeKeys under made-up node keys: they wait for their signer and are
/// dropped uncharged, so they push a peer's other pending objects out
/// without a waiting charge of their own.
fn waiting_fillers(m: &mut Mesh, n: usize, base: u64) -> Vec<SignedObject> {
    (0..n as u64)
        .map(|j| {
            let k = SigningKey::generate(&mut m.rng);
            keys(&k, m, 1, T0, T0 + 10 * DAY, T0 + base + j)
        })
        .collect()
}

/// A NodeCert under an operator key this node never learns, which op1
/// endorsed: its charge, when a peer's overflow drops it, rests on op1.
fn cert_only_op1_vouches_for(m: &mut Mesh) -> (SignedObject, SignedObject) {
    let o = SigningKey::generate(&mut m.rng);
    let k = SigningKey::generate(&mut m.rng);
    let c = junk_cert(m, &o, &mut Chain::new(), &k, (T0, T0 + 300 * DAY), T0);
    let e = m.endorse("op1", &c, hlc(T0) + 1);
    (c, e)
}

/// A rogue forges op1's Endorsement of a junk NodeCert before op1's
/// OperatorCert comes, and its overflow, or another peer's, drops the
/// NodeCert. op1 may endorse by the time the charges come due, but the
/// signature fails under op1's key: the forgery and the NodeCert are both
/// charged, and the NodeCert is not cleared for whoever drops it next.
#[test]
fn f_a_forged_endorsement_in_a_real_endorsers_name_clears_nothing() {
    for same_peer in [true, false] {
        let mut m = Mesh::new(35_110);
        let mut t = TrustSet::new(m.genesis.clone()).unwrap();
        at_t0(&mut t);
        let new_peer = |m: &mut Mesh| Source::Peer(SigningKey::generate(&mut m.rng).kid());
        let (a, r, next) = (new_peer(&mut m), new_peer(&mut m), new_peer(&mut m));
        let b = if same_peer { a } else { new_peer(&mut m) };
        let o = SigningKey::generate(&mut m.rng);
        let k = SigningKey::generate(&mut m.rng);
        let x = junk_cert(&mut m, &o, &mut Chain::new(), &k, (T0, T0 + 300 * DAY), T0);
        // op1's Endorsement with one byte of its signature flipped.
        let real = m.endorse("op1", &x, hlc(T0) + 1);
        let mut sig = *real.sig();
        sig[5] ^= 1;
        let e = SignedObject::from_parts(real.object_type(), real.body().to_vec(), sig);
        let (e_len, x_len) = (e.encode().len() as u64, x.encode().len() as u64);
        assert_eq!(t.insert_from(e, a).unwrap(), Inserted::Pending);
        if !same_peer {
            for f in waiting_fillers(&mut m, MAX_PENDING_PER_PEER, 100) {
                let _ = t.insert_from(f, a);
            }
        }
        assert_eq!(t.insert_from(x.clone(), b).unwrap(), Inserted::Pending);
        for f in waiting_fillers(&mut m, MAX_PENDING_PER_PEER, 1_000) {
            let _ = t.insert_from(f, b);
        }
        assert!(t.take_junk().is_empty());
        let op1 = m.ops["op1"].cert.clone().unwrap();
        assert!(t.insert_from(op1, r).unwrap().is_stored());
        // b's NodeCert entry comes due (and a's forgery too, when a is b).
        let n = (MAX_PENDING_PER_PEER + MAX_UNVOUCHED_PER_PEER) as u64 / 2;
        for y in late_pairs(&mut m, "op2", n, 10_000) {
            let _ = t.insert_from(y, b);
        }
        let op2 = m.ops["op2"].cert.clone().unwrap();
        assert!(t.insert_from(op2, r).unwrap().is_stored());
        let junk = t.take_junk();
        let (Source::Peer(ap), Source::Peer(bp)) = (a, b) else {
            unreachable!()
        };
        assert!(
            junk.contains(&(ap, e_len)),
            "same peer {same_peer}: {junk:?}"
        );
        assert!(
            junk.contains(&(bp, x_len)),
            "same peer {same_peer}: {junk:?}"
        );
        // The next peer that drops the NodeCert is charged at once.
        assert_eq!(t.insert_from(x.clone(), next).unwrap(), Inserted::Pending);
        for f in waiting_fillers(&mut m, MAX_PENDING_PER_PEER, 2_000) {
            let _ = t.insert_from(f, next);
        }
        let Source::Peer(np) = next else {
            unreachable!()
        };
        assert_eq!(t.take_junk(), vec![(np, x_len)], "same peer {same_peer}");
    }
}

/// One peer's overflow drops op1's Endorsement of a NodeCert, another's
/// drops the NodeCert, before op1's OperatorCert comes. When the NodeCert's
/// charge comes due, the Endorsement still sits among the first peer's
/// waiting charges, and op1 may endorse by then: the charge is forgiven,
/// looked up there, as no copy of its endorsers is kept with it.
#[test]
fn f_a_real_endorsement_another_peer_dropped_still_clears_the_nodecert() {
    let mut m = Mesh::new(35_090);
    let mut t = TrustSet::new(m.genesis.clone()).unwrap();
    at_t0(&mut t);
    let (h, q, r) = (peer(&m, "n1"), peer(&m, "n2"), peer(&m, "n3"));
    let (c, e) = cert_only_op1_vouches_for(&mut m);
    assert_eq!(t.insert_from(e, q).unwrap(), Inserted::Pending);
    for f in waiting_fillers(&mut m, MAX_PENDING_PER_PEER, 100) {
        assert_eq!(t.insert_from(f, q).unwrap(), Inserted::Pending);
    }
    assert_eq!(t.insert_from(c.clone(), h).unwrap(), Inserted::Pending);
    for f in waiting_fillers(&mut m, MAX_PENDING_PER_PEER, 1_000) {
        let _ = t.insert_from(f, h);
    }
    assert!(t.take_junk().is_empty());
    let op1 = m.ops["op1"].cert.clone().unwrap();
    assert!(t.insert_from(op1, r).unwrap().is_stored());
    // op2 pairs that outran op2's OperatorCert push the NodeCert's charge
    // out; the Endorsement's own stays among q's.
    let n = (MAX_PENDING_PER_PEER + MAX_UNVOUCHED_PER_PEER) as u64 / 2;
    for x in late_pairs(&mut m, "op2", n, 10_000) {
        let _ = t.insert_from(x, h);
    }
    let op2 = m.ops["op2"].cert.clone().unwrap();
    assert!(t.insert_from(op2, r).unwrap().is_stored());
    assert!(!t.contains(&c.oid()), "the NodeCert was dropped");
    let junk = t.take_junk();
    assert!(junk.is_empty(), "{junk:?}");
}

/// An honest peer's overflow drops op1's Endorsement of a NodeCert and the
/// NodeCert, ahead of op1's OperatorCert, and both charges are forgiven
/// once op1 may endorse. Another peer then forwards the same NodeCert, and
/// its overflow drops it too, when no Endorsement of it is held any more:
/// op1's dropped one cleared it, so that peer is not charged either.
#[test]
fn f_a_nodecert_a_dropped_real_endorsement_cleared_is_not_junk_later() {
    let mut m = Mesh::new(35_100);
    let mut t = TrustSet::new(m.genesis.clone()).unwrap();
    at_t0(&mut t);
    let (h, q, r) = (peer(&m, "n1"), peer(&m, "n2"), peer(&m, "n3"));
    let (c, e) = cert_only_op1_vouches_for(&mut m);
    assert_eq!(t.insert_from(e, h).unwrap(), Inserted::Pending);
    assert_eq!(t.insert_from(c.clone(), h).unwrap(), Inserted::Pending);
    for f in waiting_fillers(&mut m, MAX_PENDING_PER_PEER, 100) {
        let _ = t.insert_from(f, h);
    }
    let op1 = m.ops["op1"].cert.clone().unwrap();
    assert!(t.insert_from(op1, r).unwrap().is_stored());
    let n = (MAX_PENDING_PER_PEER + MAX_UNVOUCHED_PER_PEER) as u64 / 2;
    for x in late_pairs(&mut m, "op2", n, 10_000) {
        let _ = t.insert_from(x, h);
    }
    assert!(t.take_junk().is_empty());
    assert_eq!(t.insert_from(c.clone(), q).unwrap(), Inserted::Pending);
    for f in waiting_fillers(&mut m, MAX_PENDING_PER_PEER, 1_000) {
        let _ = t.insert_from(f, q);
    }
    let op2 = m.ops["op2"].cert.clone().unwrap();
    assert!(t.insert_from(op2, r).unwrap().is_stored());
    assert!(!t.contains(&c.oid()), "the NodeCert was dropped");
    let junk = t.take_junk();
    assert!(junk.is_empty(), "{junk:?}");
}

/// An honest peer forwards n4's real Endorsement, then n4's NodeCert,
/// ahead of their endorser's OperatorCert, and its overflow drops both; a
/// rogue had sent an Endorsement of the same NodeCert under a made-up key
/// first, which still waits. The NodeCert's charge waits on every signer
/// that endorsed it, the real one too, so it is forgiven once that one may
/// endorse, though its Endorsement is gone and the NodeCert never stored
/// (the Architect's probe of pull request #56: 353 B were charged).
#[test]
fn f_a_made_up_endorsement_ahead_of_a_dropped_real_one_costs_the_honest_nothing() {
    for rogue in [false, true] {
        let mut m = Mesh::new(35_070);
        let mut t = TrustSet::new(m.genesis.clone()).unwrap();
        at_t0(&mut t);
        let (h, q, r) = (peer(&m, "n1"), peer(&m, "n2"), peer(&m, "n3"));
        let n4_cert = m.nodes["n4"].cert.clone();
        if rogue {
            let f = SigningKey::generate(&mut m.rng);
            let fake =
                mint::endorse(&f, &mut Chain::new(), m.mesh, &n4_cert, 3, hlc(T0) + 1).unwrap();
            assert_eq!(t.insert_from(fake, r).unwrap(), Inserted::Pending);
        }
        let real = m.nodes["n4"].endorsements[0].clone();
        assert_eq!(t.insert_from(real, h).unwrap(), Inserted::Pending);
        assert_eq!(
            t.insert_from(n4_cert.clone(), h).unwrap(),
            Inserted::Pending
        );
        // Real pairs that outran their endorser's OperatorCert: h's
        // overflow drops the real Endorsement and the NodeCert, no more.
        let pairs = |m: &mut Mesh, op: &str, n: u64, base: u64| -> Vec<SignedObject> {
            let mut v = Vec::new();
            for i in 0..n {
                let k = SigningKey::generate(&mut m.rng);
                let c = m.cert_for(&k, "late", op, (T0, T0 + 300 * DAY), hlc(T0) + base + 2 * i);
                v.push(m.endorse(op, &c, hlc(T0) + base + 2 * i + 1));
                v.push(c);
            }
            v
        };
        for x in pairs(&mut m, "op1", MAX_PENDING_PER_PEER as u64 / 2, 100) {
            let _ = t.insert_from(x, h);
        }
        assert!(!t.contains(&n4_cert.oid()));
        assert!(t.take_junk().is_empty());
        // op1's OperatorCert, from another peer, before the charges are
        // pushed out; then op2 pairs that outran op2's push them out.
        let op1 = m.ops["op1"].cert.clone().unwrap();
        assert!(t.insert_from(op1, q).unwrap().is_stored());
        let n = (MAX_PENDING_PER_PEER + MAX_UNVOUCHED_PER_PEER) as u64 / 2;
        for x in pairs(&mut m, "op2", n, 10_000) {
            let _ = t.insert_from(x, h);
        }
        let op2 = m.ops["op2"].cert.clone().unwrap();
        assert!(t.insert_from(op2, q).unwrap().is_stored());
        assert!(!t.contains(&n4_cert.oid()), "the NodeCert was dropped");
        let Source::Peer(hp) = h else { unreachable!() };
        let junk = t.take_junk();
        assert!(
            junk.iter().all(|(p, _)| *p != hp),
            "rogue {rogue}: {junk:?}"
        );
    }
}

/// Endorsements under made-up keys of a NodeCert that real ones anchor
/// are junk all the same: only a dropped NodeCert is forgiven by a stored
/// Endorsement of it.
#[test]
fn f_made_up_endorsements_of_an_anchored_nodecert_are_charged() {
    let mut m = Mesh::new(35_069);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    t.set_now(T0 + DAY, SYNCED);
    let from = peer(&m, "n4");
    let n1_cert = m.nodes["n1"].cert.clone();
    assert!(t.contains(&n1_cert.oid()));
    let mut sent = Vec::new();
    for i in 0..600u64 {
        let f = SigningKey::generate(&mut m.rng);
        let e = mint::endorse(&f, &mut Chain::new(), m.mesh, &n1_cert, 3, hlc(T0) + i).unwrap();
        sent.push(e.encode().len() as u64);
        assert_eq!(t.insert_from(e, from).unwrap(), Inserted::Pending);
    }
    let charged: Vec<u64> = t.take_junk().iter().map(|j| j.1).collect();
    let kept = MAX_PENDING_PER_PEER + MAX_UNVOUCHED_PER_PEER;
    assert_eq!(charged, sent[..sent.len() - kept]);
}

/// The node builds its set again from the store when it prunes; carried
/// over, the charges that wait on unknown signers are made all the same.
#[test]
fn f_waiting_charges_survive_a_rebuild() {
    for carry in [false, true] {
        let mut m = Mesh::new(35_062);
        let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
        t.set_now(T0 + DAY, SYNCED);
        let from = peer(&m, "n4");
        // Just under the bound of waiting charges: nothing charged yet.
        send_fake_pairs(&mut m, &mut t, from, 250, T0, true);
        assert!(t.take_junk().is_empty());
        let mut fresh = m.trust(&["n1", "n2", "n3", "n4"]);
        fresh.set_now(T0 + DAY, SYNCED);
        if carry {
            fresh.carry_peer_notes(&mut t);
        }
        send_fake_pairs(&mut m, &mut fresh, from, 150, T0 + 1000, true);
        let charged: u64 = fresh.take_junk().iter().map(|j| j.1).sum();
        assert_eq!(charged > 0, carry, "carried {carry}: {charged} B");
    }
}

/// Waiting Revocations that a joiner's bundle resolves come from the peer
/// that sent them, so the keep rule of (d) holds for them too: of 30
/// Revocations of n4 by itself, only the deciding one is stored.
#[test]
fn d_revocations_a_bundle_resolves_meet_the_keep_rule() {
    let m = Mesh::new(35_041);
    let mut t = m.trust(&["n1", "n2", "n3"]);
    at_t0(&mut t);
    let n4 = &m.nodes["n4"];
    let k = SigningKey::from_seed(&n4.key.to_seed());
    let own: Vec<SignedObject> = (0..30u64)
        .map(|i| self_revocation(&k, &m, T0 + (30 - i) * DAY, T0 + 40 * DAY + i))
        .collect();
    for r in &own {
        assert_eq!(
            t.insert_from(r.clone(), peer(&m, "n1")).unwrap(),
            Inserted::Pending
        );
    }
    let bundle: Vec<SignedObject> = std::iter::once(n4.cert.clone())
        .chain(n4.endorsements.iter().cloned())
        .collect();
    let resolved = t.overlay(&bundle).resolved_objects();
    assert!(resolved.len() > own.len(), "{}", resolved.len());
    t.absorb_resolved(resolved);
    let held = own.iter().filter(|r| t.contains(&r.oid())).count();
    assert_eq!(held, 1);
    assert!(t.contains(&own[29].oid()), "the earliest day decides");
}
