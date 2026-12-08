//! Design v1.4 row 40: how many Revocations one stolen key can make every
//! node keep. Row 35 (d) chose them by content, but a key's thief could
//! still sign ever "better" ones on its own chain, each kept as a link of
//! the one above it. Here: (b) a second one of a subject on one branch is
//! refused from a peer, (c) one that decides nothing is deleted unless a
//! kept Revocation names it as `last_good` or walks through it (a key's
//! own walk only so far as `max_chain_run`), and (d) of a key's own
//! Revocations of itself, one not above its `last_good` decides nothing,
//! and beside the lowest at most `MAX_OWN_REVOCATION_HEADS` heads whose
//! walks show where they join the lowest one's are kept, the rest of the
//! key undecided, and every head whose walk does not show it yet, open.
//! How many such Revocations a node sends on is the node's pace (mm-node).

use crate::common;

use common::*;
use mm_admission::cbor::Value;
use mm_admission::ids::Oid;
use mm_admission::mint::{self, Chain};
use mm_admission::object::{Revocation, SignedObject, revoke};
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{MAX_OWN_REVOCATION_HEADS, Source, TrustSet};

const FAR: u64 = T0 + 50 * 365 * DAY;

fn peer(m: &Mesh, n: &str) -> Source {
    Source::Peer(m.nodes[n].key.kid())
}

fn node_rev(
    key: &SigningKey,
    chain: &mut Chain,
    m: &Mesh,
    subject: &str,
    effective: u64,
    at: u64,
) -> SignedObject {
    mint::revoke_chained(
        key,
        chain,
        m.mesh,
        Revocation {
            subject: m.nodes[subject].key.kid(),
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

fn own_rev(key: &SigningKey, chain: &mut Chain, m: &Mesh, last_good: Oid, at: u64) -> SignedObject {
    mint::revoke_chained(
        key,
        chain,
        m.mesh,
        Revocation {
            subject: key.kid(),
            subject_kind: revoke::OPERATOR,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: Some(last_good),
            evidence: vec![],
        },
        hlc(at),
    )
    .unwrap()
}

/// A PendingAdmission of n1 by `key`: a chain statement any operator key
/// may sign (row 28).
fn pending(key: &SigningKey, chain: &mut Chain, m: &Mesh, at: u64) -> SignedObject {
    mint::pending_admission(
        key,
        chain,
        m.mesh,
        &m.nodes["n1"].cert,
        T0 + 7 * DAY,
        "sponsored",
        hlc(at),
    )
    .unwrap()
}

/// Signs PendingAdmissions on `chain`, none of them sent, until what it
/// signs next sits above the statement `of` signed last: a Revocation of
/// the key by itself at a `cseq` not above its `last_good`'s decides
/// nothing (row 40 (d)), and one on the branch of another lies above it
/// (row 40 (b)).
fn lift(key: &SigningKey, chain: &mut Chain, m: &Mesh, of: &Chain) {
    while chain.next < of.next {
        pending(key, chain, m, T0);
    }
}

fn start(m: &Mesh) -> TrustSet {
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    t.set_now(T0, SYNCED);
    t
}

/// How many of `objs` `t` holds.
fn held(t: &TrustSet, objs: &[SignedObject]) -> usize {
    objs.iter().filter(|o| t.contains(&o.oid())).count()
}

/// How many of `objs` the keep rule keeps at `tau`, from one keep plan.
fn kept(t: &TrustSet, objs: &[SignedObject], tau: u64) -> usize {
    let live: std::collections::HashSet<Oid> = t.kept_links(tau).into_iter().collect();
    objs.iter().filter(|o| live.contains(&o.oid())).count()
}

/// The thief of op4's key signs node Revocations of n4 on op4's chain,
/// one above the other, all of one day: sent best last (falling `oid`),
/// each displaces the one before. Row 35 (d) kept them all as links of
/// the chain, for ever (200 of 200 in the probe); now a node holds and
/// keeps at most two, in either order, and always the lowest in the chain
/// (in chain order, each later one lies above it and is refused, (b)).
#[test]
fn b_c_a_thiefs_ever_better_node_revocations_are_not_kept() {
    let m = Mesh::new(40_001);
    let o4 = &m.ops["op4"];
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let mut chain = o4.chain.clone();
    let mut revs: Vec<SignedObject> = (0..40u64)
        .map(|i| node_rev(&key, &mut chain, &m, "n4", T0, T0 + i))
        .collect();
    let in_chain_order = revs.clone();
    revs.sort_by_key(|r| std::cmp::Reverse(r.oid()));
    for order in [&revs, &in_chain_order] {
        let mut t = start(&m);
        for r in order.iter() {
            let _ = t.insert_from(r.clone(), peer(&m, "n1"));
        }
        assert!(held(&t, order) <= 2, "{}", held(&t, order));
        assert!(kept(&t, order, FAR) <= 2);
        assert!(t.contains(&in_chain_order[0].oid()), "the lowest stays");
    }
}

/// The thief of op4's key climbs: a node Revocation, then a Revocation of
/// op4 whose `last_good` is it, again and again on one branch (the probe:
/// 400 of 400 kept for ever under row 35). Each pair is stored and sent
/// on, but a Revocation of op4 that lies above the one before on its
/// branch is refused (b). The node remembers where the refused one sat, so
/// the next one's walk meets it: that one lies above another of the key's
/// and decides nothing (d), so none is ever open and nothing grows with
/// what the thief signs: the lowest pair, at most `MAX_OWN_REVOCATION_HEADS`
/// heads, each with its `last_good`, the node group's second, the newest
/// node Revocation while the one naming it waits, and one left over until
/// the next sweep. Once the links held back come, at most the cap decides.
#[test]
fn b_c_d_a_thiefs_climbing_revocations_stay_bounded() {
    let m = Mesh::new(40_002);
    let o4 = &m.ops["op4"];
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let op4 = key.kid();
    let mut chain = o4.chain.clone();
    let n1 = m.nodes["n1"].key.kid();
    let bound = 2 + 2 * MAX_OWN_REVOCATION_HEADS + 3;
    let mut t = start(&m);
    let mut all = Vec::new();
    for i in 0..30u64 {
        let x = node_rev(&key, &mut chain, &m, "n4", T0, T0 + 10 * i);
        let r = own_rev(&key, &mut chain, &m, x.oid(), T0 + 10 * i + 5);
        // The Revocation of op4 waits for its `last_good`, which the node
        // asks a peer for.
        let _ = t.insert_from(r.clone(), Source::Peer(n1));
        let _ = t.insert_from(x.clone(), Source::Asked(n1));
        all.push(x);
        all.push(r);
        let (_, open) = t.deciding_and_open(&op4, &op4);
        assert!(open.is_empty(), "{i}: {open:?}");
        assert!(held(&t, &all) <= bound, "{i}: {}", held(&t, &all));
    }
    assert!(t.contains(&all[0].oid()) && t.contains(&all[1].oid()));
    // The links held back come, as a node asks for them.
    for _ in 0..40 {
        let want = t.missing_links(FAR);
        let mut got = false;
        for o in want {
            if let Some(x) = all.iter().find(|x| x.oid() == o) {
                let _ = t.insert_from(x.clone(), Source::Asked(n1));
                got = true;
            }
        }
        if !got {
            break;
        }
    }
    let (each, open) = t.deciding_and_open(&op4, &op4);
    assert!(open.is_empty(), "{open:?}");
    assert!(each.len() <= 1 + MAX_OWN_REVOCATION_HEADS, "{each:?}");
}

/// An honest operator signs one node Revocation; the thief of its key
/// signs more of the same node on top of it, each dated a day earlier. The
/// first lies above the honest one on its branch, so it is refused (b);
/// each later one rests on a refused one, so its walk breaks
/// and it takes part, as the earliest day. Whatever the thief signs, a node
/// holds the honest one and at most one of the thief's.
#[test]
fn b_a_thief_building_on_the_honest_revocation_keeps_one_at_most() {
    let m = Mesh::new(40_003);
    let o4 = &m.ops["op4"];
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let mut chain = o4.chain.clone();
    let honest = node_rev(&key, &mut chain, &m, "n4", T0 + 10 * DAY, T0 + 10 * DAY);
    let mut t = start(&m);
    t.set_now(T0 + 10 * DAY, SYNCED);
    assert!(
        t.insert_from(honest.clone(), peer(&m, "n2"))
            .unwrap()
            .is_stored()
    );
    let thief: Vec<SignedObject> = (1..10u64)
        .map(|i| {
            node_rev(
                &key,
                &mut chain,
                &m,
                "n4",
                T0 + (10 - i) * DAY,
                T0 + 10 * DAY + i,
            )
        })
        .collect();
    assert!(
        t.insert_from(thief[0].clone(), peer(&m, "n3")).is_err(),
        "above the honest one"
    );
    for r in &thief[1..] {
        let _ = t.insert_from(r.clone(), peer(&m, "n3"));
        assert!(held(&t, &thief) <= 1);
    }
    assert!(t.contains(&honest.oid()));
    assert!(t.kept_as_link(&honest.oid(), T0 + 11 * DAY));
}

/// A walk that breaks shows nothing: an honest node Revocation whose
/// links below are not held yet still takes part, and decides (earliest
/// day) beside a thief's lower one on another branch of the same key.
#[test]
fn b_one_whose_walk_breaks_takes_part() {
    let mut m = Mesh::new(40_004);
    let n2_cert = m.nodes["n2"].cert.clone();
    let n3_cert = m.nodes["n3"].cert.clone();
    let o4 = &m.ops["op4"];
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let base = o4.chain.clone();
    // The thief's, at the fork, a day late.
    let mut tc = base.clone();
    let thief = node_rev(&key, &mut tc, &m, "n4", T0 + 5 * DAY, T0 + 5 * DAY);
    // The honest branch: two Endorsements, then the Revocation.
    let mut hc = base.clone();
    let e1 = mint::endorse(&key, &mut hc, m.mesh, &n2_cert, 3, hlc(T0 + DAY)).unwrap();
    let e2 = mint::endorse(&key, &mut hc, m.mesh, &n3_cert, 3, hlc(T0 + DAY) + 1).unwrap();
    let honest = node_rev(&key, &mut hc, &m, "n4", T0, T0 + 2 * DAY);
    let _ = (&mut m, &e1, &e2);
    let mut t = start(&m);
    t.set_now(T0 + 5 * DAY, SYNCED);
    assert!(
        t.insert_from(thief.clone(), peer(&m, "n1"))
            .unwrap()
            .is_stored()
    );
    assert!(!t.contains(&e1.oid()) && !t.contains(&e2.oid()));
    assert!(
        t.insert_from(honest.clone(), peer(&m, "n2"))
            .unwrap()
            .is_stored(),
        "not taken as above the thief's"
    );
    assert!(t.contains(&honest.oid()) && t.contains(&thief.oid()));
}

/// A jump in `cseq` breaks the walk before it meets anything: a node
/// Revocation whose `cprev` is another of the same node, but which skips
/// three positions, takes part, and decides as the earliest day.
#[test]
fn b_a_jump_in_cseq_breaks_the_walk() {
    let m = Mesh::new(40_015);
    let o4 = &m.ops["op4"];
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let mut chain = o4.chain.clone();
    let first = node_rev(&key, &mut chain, &m, "n4", T0 + 5 * DAY, T0 + 5 * DAY);
    chain.next += 3;
    let jumped = node_rev(&key, &mut chain, &m, "n4", T0, T0 + 5 * DAY + 1);
    let mut t = start(&m);
    t.set_now(T0 + 6 * DAY, SYNCED);
    assert!(
        t.insert_from(first.clone(), peer(&m, "n1"))
            .unwrap()
            .is_stored()
    );
    assert!(
        t.insert_from(jumped.clone(), peer(&m, "n1"))
            .unwrap()
            .is_stored(),
        "not taken as above the first"
    );
    assert!(t.contains(&first.oid()) && t.contains(&jumped.oid()));
}

/// A review of row 40 found that a walk followed a `cprev` to a statement
/// at another `cseq`. The thief of op4 signs a statement at `cseq` 2 whose
/// `cprev` is op4's honest Revocation of itself, high in the chain, and
/// revokes op4 naming it: that one is the lowest. Its walk climbed through
/// the honest one and on down, so the honest one lay below it, decided
/// nothing and was deleted, and the thief's statement counted. `cprev`
/// names the statement at `cseq` - 1 (section 3.2), so the walk ends at the
/// jump: the honest one decides too, and the thief's statement is in
/// dispute.
#[test]
fn b_a_walk_ends_at_a_jump_back_up_the_chain() {
    let m = Mesh::new(40_023);
    let o4 = &m.ops["op4"];
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let op4 = key.kid();
    // The honest chain: four statements, then the Revocation of op4 that
    // names the fourth, well above `cseq` 2.
    let mut hon = o4.chain.clone();
    let below: Vec<SignedObject> = (0..4u64)
        .map(|i| pending(&key, &mut hon, &m, T0 + i))
        .collect();
    let h = below[3].clone();
    let honest = own_rev(&key, &mut hon, &m, h.oid(), T0 + 10);
    assert!(hon.next > 5);
    let mut th = hon.clone();
    th.next = 2;
    let x = pending(&key, &mut th, &m, T0 + DAY);
    let thief = own_rev(&key, &mut th, &m, x.oid(), T0 + DAY + 1);
    let tau = T0 + 2 * DAY;
    let mut t = start(&m);
    t.set_now(tau, SYNCED);
    for o in below.iter().chain([&x]) {
        assert!(t.insert(o.clone()).unwrap().is_stored());
    }
    for r in [&honest, &thief] {
        assert!(
            t.insert_from(r.clone(), peer(&m, "n2"))
                .unwrap()
                .is_stored()
        );
    }
    assert!(t.contains(&honest.oid()), "the honest one decides");
    assert_eq!(kept(&t, &[honest, thief], tau), 2);
    let alerts = t.chain_alerts(tau);
    assert!(
        alerts
            .iter()
            .any(|a| a.key == op4 && a.undecided.contains(&x.oid())),
        "{alerts:?}"
    );
}

/// The same jump forward: the thief's statement at `cseq` 2 names as
/// `cprev` a node Revocation of op4 high in the chain that decides nothing
/// (it lies above another, a day later), and op4's Revocation of itself names that
/// statement. The walk ends at the jump, so nothing keeps the node
/// Revocation as its link: the sweep deletes it, the keep plan keeps it
/// at no position, and no node asks for it again.
#[test]
fn c_a_jump_is_no_link_to_keep_or_fetch() {
    let m = Mesh::new(40_024);
    let o4 = &m.ops["op4"];
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let mut a = o4.chain.clone();
    let s1 = node_rev(&key, &mut a, &m, "n4", T0, T0);
    let s2 = node_rev(&key, &mut a, &m, "n4", T0 + DAY, T0 + DAY);
    let mut th = a.clone();
    th.next = 2;
    let x = pending(&key, &mut th, &m, T0 + DAY);
    let thief = own_rev(&key, &mut th, &m, x.oid(), T0 + DAY + 1);
    let tau = T0 + 2 * DAY;
    let mut t = start(&m);
    t.set_now(tau, SYNCED);
    for o in [&s1, &s2, &x] {
        assert!(t.insert(o.clone()).unwrap().is_stored());
    }
    assert!(
        t.insert_from(thief.clone(), peer(&m, "n2"))
            .unwrap()
            .is_stored()
    );
    assert!(t.contains(&thief.oid()) && t.contains(&s1.oid()));
    assert!(!t.contains(&s2.oid()), "no walk keeps it");
    assert_eq!(kept(&t, std::slice::from_ref(&s2), tau), 0);
    assert!(!t.missing_links(tau).contains(&s2.oid()));
}

/// The thief of op1's key forks its chain five ways, each branch an
/// Endorsement and a Revocation of op1 naming it. A node keeps the lowest
/// and `MAX_OWN_REVOCATION_HEADS` heads; with the heads full, the key is in
/// dispute throughout: the Endorsement no kept walk passes through is
/// undecided, not excluded, and in the alert.
#[test]
fn d_own_heads_are_capped_and_what_they_leave_out_is_undecided() {
    let m = Mesh::new(40_005);
    let certs: Vec<SignedObject> = ["n1", "n2", "n3", "n4", "n2"]
        .iter()
        .map(|n| m.nodes[*n].cert.clone())
        .collect();
    let o1 = &m.ops["op1"];
    let key = SigningKey::from_seed(&o1.key.to_seed());
    let op1 = key.kid();
    let base = o1.chain.clone();
    let mut t = start(&m);
    let mut es = Vec::new();
    let mut revs = Vec::new();
    for (i, c) in certs.iter().enumerate() {
        let mut ch = base.clone();
        let e = mint::endorse(&key, &mut ch, m.mesh, c, 3, hlc(T0) + i as u64).unwrap();
        let r = own_rev(&key, &mut ch, &m, e.oid(), T0 + DAY + i as u64);
        t.insert(e.clone()).unwrap();
        es.push(e);
        revs.push(r);
    }
    for r in &revs {
        let _ = t.insert_from(r.clone(), peer(&m, "n2"));
    }
    assert_eq!(held(&t, &revs), 1 + MAX_OWN_REVOCATION_HEADS);
    let gone: Vec<usize> = (0..revs.len())
        .filter(|i| !t.contains(&revs[*i].oid()))
        .collect();
    assert_eq!(gone.len(), 1);
    let left_out = es[gone[0]].oid();
    let tau = T0 + 2 * DAY;
    let alerts = t.chain_alerts(tau);
    let dispute = alerts
        .iter()
        .find(|a| a.key == op1 && a.evidence.len() > 2)
        .expect("a dispute");
    assert!(dispute.undecided.contains(&left_out), "{dispute:?}");
}

/// Row 40 (c): a Revocation that decides nothing stays while a held
/// Revocation that decides names it as `last_good`. On one branch op4
/// revokes n4 three times (the second and third are neither lowest nor
/// earliest, so they decide nothing); on a branch from the second, a
/// Revocation of op4 sits on it and names it as its `last_good`. A later
/// Revocation of op4 from a peer deletes the third, which nothing names,
/// and keeps the second.
#[test]
fn c_a_named_last_good_is_not_deleted() {
    let m = Mesh::new(40_006);
    let o4 = &m.ops["op4"];
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let n1 = m.nodes["n1"].key.kid();
    let base = o4.chain.clone();
    let mut a = base.clone();
    let x0 = node_rev(&key, &mut a, &m, "n4", T0, T0);
    let x1 = node_rev(&key, &mut a, &m, "n4", T0 + DAY, T0 + DAY + 1);
    let mut b = a.clone();
    let x2 = node_rev(&key, &mut a, &m, "n4", T0 + DAY, T0 + DAY + 2);
    let r = own_rev(&key, &mut b, &m, x1.oid(), T0 + 2 * DAY);
    let mut c = base.clone();
    let low = own_rev(&key, &mut c, &m, m.nodes["n4"].cert.oid(), T0 + 2 * DAY + 1);
    let mut t = start(&m);
    assert!(
        t.insert_from(x0.clone(), Source::Peer(n1))
            .unwrap()
            .is_stored()
    );
    // `r` waits for its `last_good`, which comes as the link asked for.
    assert!(
        !t.insert_from(r.clone(), Source::Peer(n1))
            .unwrap()
            .is_stored()
    );
    assert!(
        t.insert_from(x1.clone(), Source::Asked(n1))
            .unwrap()
            .is_stored()
    );
    assert!(t.contains(&r.oid()));
    // Without intake: a node's own tools.
    t.insert(x2.clone()).unwrap();
    assert!(
        t.insert_from(low.clone(), Source::Peer(n1))
            .unwrap()
            .is_stored()
    );
    assert!(t.contains(&x1.oid()), "r names it");
    assert!(t.contains(&r.oid()) && t.contains(&x0.oid()));
    assert!(!t.contains(&x2.oid()), "nothing names it");
    assert!(t.take_displaced().contains(&x2.oid()));
}

/// Row 40 (c): what comes without intake (the node's own tools, a kit) is
/// judged by the keep rule alone. A thief's node Revocations on top of the
/// honest one, each a day later, are neither lowest nor earliest, so they
/// decide nothing, and nothing kept rests on them: the honest one keeps the
/// run above it, but no run keeps them.
#[test]
fn c_free_ones_are_kept_at_no_position() {
    let m = Mesh::new(40_007);
    let o4 = &m.ops["op4"];
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let mut chain = o4.chain.clone();
    let honest = node_rev(&key, &mut chain, &m, "n4", T0, T0);
    let thief: Vec<SignedObject> = (1..6u64)
        .map(|i| node_rev(&key, &mut chain, &m, "n4", T0 + i * DAY, T0 + i * DAY))
        .collect();
    let mut t = start(&m);
    t.insert(honest.clone()).unwrap();
    for x in &thief {
        t.insert(x.clone()).unwrap();
    }
    assert_eq!(held(&t, &thief), thief.len(), "no intake, no deletion");
    let tau = T0 + DAY;
    assert_eq!(kept(&t, std::slice::from_ref(&honest), tau), 1);
    assert_eq!(kept(&t, &thief, tau), 0);
}

/// Row 40 (c): a free one is no fork evidence (row 27 (f)). op4 signs a
/// NodeCert of a new node, revokes n4, then revokes the new node; the thief
/// forks the chain there with a second Revocation of n4, a day later,
/// which lies above the first (neither lowest nor earliest, it decides
/// nothing) and which nothing rests on. Without intake it is held; the
/// honest Revocation at the fork point keeps the fork's evidence, but not
/// the free one.
#[test]
fn c_a_free_one_is_no_fork_evidence() {
    let mut m = Mesh::new(40_008);
    let y = SigningKey::generate(&mut m.rng);
    let o4 = &m.ops["op4"];
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let mut chain = o4.chain.clone();
    let req = mint::join_request(&y, &m.mesh, &key.kid(), "y", &mut m.rng);
    let cert = mint::node_cert(
        &key,
        &mut chain,
        m.mesh,
        &req,
        "op4",
        3,
        (T0, T0 + 30 * DAY),
        None,
        hlc(T0),
    )
    .unwrap();
    let honest = node_rev(&key, &mut chain, &m, "n4", T0, T0 + 1);
    let mut fork = chain.clone();
    let rev_y = mint::revoke_chained(
        &key,
        &mut chain,
        m.mesh,
        Revocation {
            subject: y.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: None,
            evidence: vec![],
        },
        hlc(T0 + 2),
    )
    .unwrap();
    let thief = node_rev(&key, &mut fork, &m, "n4", T0 + DAY, T0 + DAY);
    let mut t = start(&m);
    for o in [&cert, &honest, &rev_y, &thief] {
        t.insert(o.clone()).unwrap();
    }
    assert!(t.contains(&thief.oid()));
    let tau = T0 + DAY;
    assert_eq!(kept(&t, &[honest, rev_y], tau), 2);
    assert_eq!(kept(&t, std::slice::from_ref(&thief), tau), 0);
}

/// The stack a reviewer of row 40 found: the thief of op4's key signs node
/// Revocations of n4 one on another, and a PendingAdmission on top of
/// them. The node takes the top Revocation from a peer, the
/// PendingAdmission from its own tools, then the rest from the top down.
/// Each newcomer's walk breaks below it, so it is taken, the lowest; of
/// the rest only the earliest (of one day, the lowest `oid`) still
/// decides. A statement that names a Revocation as `cprev`
/// keeps none, so a node holds at most two of them, whatever the thief
/// signs.
#[test]
fn c_a_stack_sent_from_the_top_is_not_kept() {
    let m = Mesh::new(40_009);
    let o4 = &m.ops["op4"];
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let mut chain = o4.chain.clone();
    let stack: Vec<SignedObject> = (0..20u64)
        .map(|i| node_rev(&key, &mut chain, &m, "n4", T0, T0 + i))
        .collect();
    let top = pending(&key, &mut chain, &m, T0 + 30);
    let mut t = start(&m);
    let (last, rest) = stack.split_last().unwrap();
    assert!(
        t.insert_from(last.clone(), peer(&m, "n1"))
            .unwrap()
            .is_stored()
    );
    assert!(t.insert(top.clone()).unwrap().is_stored());
    for r in rest.iter().rev() {
        let _ = t.insert_from(r.clone(), peer(&m, "n1"));
        assert!(held(&t, &stack) <= 2, "{}", held(&t, &stack));
    }
    assert!(t.contains(&top.oid()));
    assert!(t.contains(&stack[0].oid()), "the lowest");
}

/// What a walk keeps (row 40 (c)): the thief of op4's key signs a stack of
/// node Revocations on one branch and, on another, a Revocation of op4
/// whose `last_good` is the top of the stack. The node fetches the walk
/// down from there, `max_chain_run` (here 8) statements of it, and keeps
/// them as links; of the rest of the stack, sent from the top down, it
/// keeps none past the walk's reach, and asks for none.
#[test]
fn c_a_walk_keeps_a_stack_only_as_far_as_max_chain_run() {
    let run = 8u64;
    let m = Mesh::new_with(40_010, vec![(51, Value::Uint(run))]);
    let o4 = &m.ops["op4"];
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let n1 = m.nodes["n1"].key.kid();
    let base = o4.chain.clone();
    let mut a = base.clone();
    let stack: Vec<SignedObject> = (0..20u64)
        .map(|i| node_rev(&key, &mut a, &m, "n4", T0, T0 + i))
        .collect();
    let mut b = base.clone();
    lift(&key, &mut b, &m, &a);
    let head = own_rev(&key, &mut b, &m, stack[19].oid(), T0 + DAY);
    let tau = T0 + 2 * DAY;
    let mut t = start(&m);
    t.set_now(tau, SYNCED);
    // The head waits for its `last_good`; then the node follows the walk.
    let _ = t.insert_from(head.clone(), Source::Peer(n1));
    for _ in 0..40 {
        let want = t.missing_links(tau);
        if want.is_empty() {
            break;
        }
        for o in want {
            if let Some(x) = stack.iter().find(|x| x.oid() == o) {
                let _ = t.insert_from(x.clone(), Source::Asked(n1));
            }
        }
    }
    assert!(t.contains(&head.oid()));
    assert_eq!(held(&t, &stack), run as usize, "the walk's reach");
    // The rest, sent from the top down.
    for r in stack[..12].iter().rev() {
        let _ = t.insert_from(r.clone(), peer(&m, "n2"));
        assert!(held(&t, &stack) <= run as usize + 2, "{}", held(&t, &stack));
    }
    assert!(
        t.missing_links(tau)
            .iter()
            .all(|o| !stack.iter().any(|x| x.oid() == *o))
    );
}

/// One limit for fetching and keeping a walk (rows 35 (e) and 40 (c)): a
/// node fetches a key's own walk as far as the Charter in force at τ
/// says, and keeps it as far as the largest `max_chain_run` of any held
/// Charter. Here a newer Charter, not in force yet, halves it: the node
/// still keeps the 8 links it fetched, and asks for none of them again.
#[test]
fn c_a_newer_charter_does_not_cut_a_walk_the_node_fetches() {
    let run = 8u64;
    let mut m = Mesh::new_with(40_017, vec![(51, Value::Uint(run))]);
    let mut params: Vec<(u64, Value)> = m.charter.params.clone();
    params.retain(|(k, _)| *k != 51);
    params.push((51, Value::Uint(run / 2)));
    params.sort_by_key(|(k, _)| *k);
    let signer = m.root.signer(&[1, 3, 5]).unwrap();
    let c2 = mint::next_charter(
        &signer,
        &mut m.root_chain,
        m.mesh,
        &m.genesis,
        None,
        Some(params),
        hlc(T0 + 100 * DAY),
    )
    .unwrap();
    let o4 = &m.ops["op4"];
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let n1 = m.nodes["n1"].key.kid();
    let base = o4.chain.clone();
    let mut a = base.clone();
    let stack: Vec<SignedObject> = (0..12u64)
        .map(|i| node_rev(&key, &mut a, &m, "n4", T0, T0 + i))
        .collect();
    let mut b = base.clone();
    lift(&key, &mut b, &m, &a);
    let head = own_rev(&key, &mut b, &m, stack[11].oid(), T0 + DAY);
    let tau = T0 + 2 * DAY;
    let mut t = start(&m);
    t.set_now(tau, SYNCED);
    assert!(t.insert(c2).unwrap().is_stored());
    let _ = t.insert_from(head.clone(), Source::Peer(n1));
    let mut rounds = 0;
    while !t.missing_links(tau).is_empty() && rounds < 40 {
        for o in t.missing_links(tau) {
            if let Some(x) = stack.iter().find(|x| x.oid() == o) {
                let _ = t.insert_from(x.clone(), Source::Asked(n1));
            }
        }
        rounds += 1;
    }
    assert!(t.missing_links(tau).is_empty(), "settled");
    assert!(t.contains(&head.oid()));
    assert_eq!(held(&t, &stack), run as usize);
    assert_eq!(kept(&t, &stack, tau), run as usize);
}

/// The keep plan reads the same limit as the sweep: with 4 in force and a
/// newer Charter's 8, the node's own tools bring the whole stack, a
/// Revocation from a peer makes the sweep keep 8 links of the head's walk,
/// and the keep plan keeps all that the sweep left.
#[test]
fn c_the_keep_plan_keeps_what_the_sweep_leaves() {
    let run = 4u64;
    let mut m = Mesh::new_with(40_018, vec![(51, Value::Uint(run))]);
    let mut params: Vec<(u64, Value)> = m.charter.params.clone();
    params.retain(|(k, _)| *k != 51);
    params.push((51, Value::Uint(2 * run)));
    params.sort_by_key(|(k, _)| *k);
    let signer = m.root.signer(&[1, 3, 5]).unwrap();
    let c2 = mint::next_charter(
        &signer,
        &mut m.root_chain,
        m.mesh,
        &m.genesis,
        None,
        Some(params),
        hlc(T0 + 100 * DAY),
    )
    .unwrap();
    let o4 = &m.ops["op4"];
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let base = o4.chain.clone();
    let mut a = base.clone();
    let stack: Vec<SignedObject> = (0..12u64)
        .map(|i| node_rev(&key, &mut a, &m, "n4", T0, T0 + i))
        .collect();
    let mut b = base.clone();
    lift(&key, &mut b, &m, &a);
    let head = own_rev(&key, &mut b, &m, stack[11].oid(), T0 + DAY);
    let tau = T0 + 2 * DAY;
    let mut t = start(&m);
    t.set_now(tau, SYNCED);
    assert!(t.insert(c2).unwrap().is_stored());
    for x in &stack {
        assert!(t.insert(x.clone()).unwrap().is_stored());
    }
    assert!(
        t.insert_from(head.clone(), peer(&m, "n1"))
            .unwrap()
            .is_stored()
    );
    let n = held(&t, &stack);
    assert!(n >= 2 * run as usize, "{n}");
    assert_eq!(kept(&t, &stack, tau), n);
}

/// A Revocation that row 40 (c) deleted comes back when the root names it.
/// op4 revokes n4 (honest); a thief of its key forks lower with an earlier
/// one, which decides, so the honest one goes. The root then revokes op4
/// with the honest one as `last_good`: the node asks for it, and stores
/// and keeps what comes back as a link.
#[test]
fn c_a_deleted_one_comes_back_when_the_root_names_it() {
    let mut m = Mesh::new(40_011);
    let n1 = m.nodes["n1"].key.kid();
    let o4 = &m.ops["op4"];
    let op4 = o4.key.kid();
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let base = o4.chain.clone();
    let mut hc = base.clone();
    let e = pending(&key, &mut hc, &m, T0);
    let honest = node_rev(&key, &mut hc, &m, "n4", T0 + 10 * DAY, T0 + 10 * DAY);
    let mut tc = base.clone();
    let thief = node_rev(&key, &mut tc, &m, "n4", T0, T0 + 11 * DAY);
    let tau = T0 + 12 * DAY;
    let mut t = start(&m);
    t.set_now(tau, SYNCED);
    assert!(t.insert(e.clone()).unwrap().is_stored());
    assert!(
        t.insert_from(honest.clone(), Source::Peer(n1))
            .unwrap()
            .is_stored()
    );
    assert!(
        t.insert_from(thief.clone(), Source::Peer(n1))
            .unwrap()
            .is_stored()
    );
    assert!(
        !t.contains(&honest.oid()),
        "lower and earlier: the thief's decides"
    );
    let signer = m.root.signer(&[1, 3, 5]).unwrap();
    let root = mint::revoke_chained(
        &signer,
        &mut m.root_chain,
        m.mesh,
        Revocation {
            subject: op4,
            subject_kind: revoke::OPERATOR,
            reason: revoke::COMPROMISE,
            effective: T0 + 11 * DAY,
            last_good: Some(honest.oid()),
            evidence: vec![],
        },
        hlc(T0 + 11 * DAY) + 1,
    )
    .unwrap();
    assert!(
        t.insert_from(root.clone(), Source::Peer(n1))
            .unwrap()
            .is_stored()
    );
    assert!(t.missing_links(tau).contains(&honest.oid()));
    assert!(
        t.insert_from(honest.clone(), Source::Asked(n1))
            .unwrap()
            .is_stored(),
        "wanted as the root's `last_good`"
    );
    // A later Revocation of op4's from a peer leaves it: the root names it.
    let mut tc2 = tc.clone();
    let later = node_rev(&key, &mut tc2, &m, "n3", T0, T0 + 11 * DAY + 1);
    let _ = t.insert_from(later, Source::Peer(n1));
    assert!(t.contains(&honest.oid()));
    assert!(
        t.missing_links(tau).is_empty(),
        "{:?}",
        t.missing_links(tau)
    );
}

/// Row 40 (d) counts heads beside the lowest: with the lowest and two
/// heads, a node has let none go. The three Endorsements their walks pass
/// through are in dispute, and undecided; the one no kept walk passes
/// through is not undecided (a full set of heads would make it so), so no
/// alert lists it.
#[test]
fn d_with_two_heads_what_no_walk_passes_is_not_undecided() {
    let m = Mesh::new(40_012);
    let certs: Vec<SignedObject> = ["n1", "n2", "n3", "n4"]
        .iter()
        .map(|n| m.nodes[*n].cert.clone())
        .collect();
    let o1 = &m.ops["op1"];
    let key = SigningKey::from_seed(&o1.key.to_seed());
    let base = o1.chain.clone();
    let mut t = start(&m);
    let mut es = Vec::new();
    let mut revs = Vec::new();
    for (i, c) in certs.iter().enumerate() {
        let mut ch = base.clone();
        let e = mint::endorse(&key, &mut ch, m.mesh, c, 3, hlc(T0) + i as u64).unwrap();
        t.insert(e.clone()).unwrap();
        es.push(e.clone());
        // Three branches end in a Revocation of op1; the fourth does not.
        if i < 3 {
            revs.push(own_rev(&key, &mut ch, &m, e.oid(), T0 + DAY + i as u64));
        }
    }
    for r in &revs {
        let _ = t.insert_from(r.clone(), peer(&m, "n2"));
    }
    assert_eq!(held(&t, &revs), 3);
    let alerts = t.chain_alerts(T0 + 2 * DAY);
    for e in &es[..3] {
        assert!(
            alerts.iter().any(|a| a.undecided.contains(&e.oid())),
            "{alerts:?}"
        );
    }
    assert!(
        alerts.iter().all(|a| !a.undecided.contains(&es[3].oid())),
        "{alerts:?}"
    );
}

/// Row 40 (d) ranks heads by where their walks join the lowest one's: the
/// lowest names the top of a trunk of five; four heads branch off it at
/// the trunk's first to fourth statement, and a fifth's walk breaks at a
/// link not held, so where it joins is not known yet. A node keeps that
/// one, open, outside the cap (a link that comes later could show that it
/// joins lowest), and of the four the three that join lowest, and lets the
/// last go.
#[test]
fn d_heads_are_those_whose_walks_join_lowest() {
    let m = Mesh::new(40_016);
    let o1 = &m.ops["op1"];
    let key = SigningKey::from_seed(&o1.key.to_seed());
    let mut trunk = o1.chain.clone();
    let mut stmts = Vec::new();
    let mut forks = Vec::new();
    for i in 0..5u64 {
        stmts.push(pending(&key, &mut trunk, &m, T0 + i));
        forks.push(trunk.clone());
    }
    let mut lc = trunk.clone();
    let low = own_rev(&key, &mut lc, &m, stmts[4].oid(), T0 + DAY);
    // Head k branches off after the trunk's statement k, up to one above
    // the trunk's top.
    let mut heads = Vec::new();
    for (k, fork) in forks.iter().take(4).enumerate() {
        let mut c = fork.clone();
        let mut top = None;
        for j in k..5 {
            let q = pending(&key, &mut c, &m, T0 + 10 * (k as u64 + 1) + j as u64);
            stmts.push(q.clone());
            top = Some(q);
        }
        heads.push(own_rev(
            &key,
            &mut c,
            &m,
            top.unwrap().oid(),
            T0 + DAY + 1 + k as u64,
        ));
    }
    // The fifth: off the trunk's fourth too, its first link never sent.
    let mut c = forks[3].clone();
    let _unsent = pending(&key, &mut c, &m, T0 + 60);
    let r2 = pending(&key, &mut c, &m, T0 + 61);
    stmts.push(r2.clone());
    let blind = own_rev(&key, &mut c, &m, r2.oid(), T0 + DAY + 9);
    let mut t = start(&m);
    for x in &stmts {
        assert!(t.insert(x.clone()).unwrap().is_stored());
    }
    assert!(
        t.insert_from(low.clone(), peer(&m, "n2"))
            .unwrap()
            .is_stored()
    );
    for h in heads.iter().rev() {
        let _ = t.insert_from(h.clone(), peer(&m, "n2"));
    }
    let _ = t.insert_from(blind.clone(), peer(&m, "n2"));
    assert!(t.contains(&low.oid()));
    assert!(t.contains(&blind.oid()), "shows nothing: kept, uncut");
    let (_, open) = t.deciding_and_open(&key.kid(), &key.kid());
    assert_eq!(open, vec![blind.oid()]);
    for h in &heads[..3] {
        assert!(t.contains(&h.oid()));
    }
    assert!(!t.contains(&heads[3].oid()));
}

/// Row 40 (b): op1 retires its key at its second statement; a thief of the
/// key signs a Revocation of it on top of the retirement, naming the first.
/// From a peer it lies above the retirement on its branch, so it is
/// refused: the second statement still counts, and there is no dispute to
/// alert on. Without intake (a node's own tools) it is held and judged by
/// content, as once held: it names a lower `last_good`, so the second
/// statement is in dispute.
#[test]
fn b_one_above_the_retirement_plays_no_part() {
    let m = Mesh::new(40_013);
    let o1 = &m.ops["op1"];
    let key = SigningKey::from_seed(&o1.key.to_seed());
    let op1 = key.kid();
    let mut c = o1.chain.clone();
    let p1 = pending(&key, &mut c, &m, T0);
    let p2 = pending(&key, &mut c, &m, T0 + 1);
    let end = own_rev(&key, &mut c, &m, p2.oid(), T0 + DAY);
    let thief = own_rev(&key, &mut c, &m, p1.oid(), T0 + 2 * DAY);
    let mut t = start(&m);
    for o in [&p1, &p2, &end] {
        assert!(t.insert(o.clone()).unwrap().is_stored());
    }
    assert!(
        t.insert_from(thief.clone(), peer(&m, "n2")).is_err(),
        "above the retirement on its branch"
    );
    let alerts = t.chain_alerts(T0 + 3 * DAY);
    assert!(alerts.iter().all(|a| a.key != op1), "{alerts:?}");
    assert!(t.kept_as_link(&p2.oid(), T0 + 3 * DAY));
    // Held without intake, it lies above the retirement all the same, and
    // decides nothing (d).
    assert!(t.insert(thief.clone()).unwrap().is_stored());
    assert!(!t.deciding_revocations(&op1, &op1).contains(&thief.oid()));
    let alerts = t.chain_alerts(T0 + 3 * DAY);
    assert!(alerts.iter().all(|a| a.key != op1), "{alerts:?}");
}

/// Row 40 (c): only a kept Revocation keeps what it names, and a key's
/// Revocation of itself kept as a link keeps its `last_good`. The thief of
/// op4's key revokes n4 three times on one branch (the second and third,
/// above the first and later, decide nothing), revokes op4 on another (the
/// lowest), then above that once more naming the second node Revocation,
/// signs a PendingAdmission on top, and on a third branch revokes op4
/// naming that: a head, whose walk keeps the one below as a link. That
/// link keeps the second node Revocation as its `last_good` (held, it is a
/// head too; the next test shows one that decides nothing). Beside the
/// link, at the same height, a fourth Revocation of op4 names the third
/// node Revocation, which is no lower (it decides nothing, (d)); no kept
/// walk passes through it, so a node deletes it, and the third with it,
/// and again when a peer sends them again.
#[test]
fn c_only_a_kept_revocation_keeps_what_it_names() {
    let m = Mesh::new(40_014);
    let o4 = &m.ops["op4"];
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let n1 = m.nodes["n1"].key.kid();
    let base = o4.chain.clone();
    let mut a = base.clone();
    let y1 = node_rev(&key, &mut a, &m, "n4", T0, T0);
    let y2 = node_rev(&key, &mut a, &m, "n4", T0 + DAY, T0 + DAY);
    let y3 = node_rev(&key, &mut a, &m, "n4", T0 + DAY, T0 + DAY + 1);
    let mut b = base.clone();
    let pb = pending(&key, &mut b, &m, T0 + 3);
    let s1 = own_rev(&key, &mut b, &m, pb.oid(), T0 + DAY);
    let mut beside = b.clone();
    let n = own_rev(&key, &mut b, &m, y2.oid(), T0 + DAY + 1);
    let n2 = own_rev(&key, &mut beside, &m, y3.oid(), T0 + DAY + 1);
    let top = pending(&key, &mut b, &m, T0 + DAY + 2);
    let mut c = base.clone();
    lift(&key, &mut c, &m, &b);
    let head = own_rev(&key, &mut c, &m, top.oid(), T0 + DAY + 3);
    let tau = T0 + 2 * DAY;
    let mut t = start(&m);
    t.set_now(tau, SYNCED);
    let all = [&y1, &y2, &y3, &pb, &s1, &n, &n2, &top];
    for o in all {
        assert!(t.insert(o.clone()).unwrap().is_stored());
    }
    assert!(
        t.insert_from(head.clone(), peer(&m, "n2"))
            .unwrap()
            .is_stored()
    );
    assert!(t.contains(&n.oid()), "a link of the head's walk");
    assert!(t.contains(&y1.oid()) && t.contains(&s1.oid()));
    assert!(t.contains(&y2.oid()), "the link's `last_good`");
    assert!(!t.contains(&n2.oid()), "on no kept walk");
    assert!(!t.contains(&y3.oid()), "named only by one that went");
    // Settled: nothing is asked for. What a peer sends again waits for its
    // `last_good`, which is asked for once; when it comes, the one that
    // waited is refused (not above its `last_good`, (d)), and the link goes
    // too.
    assert!(
        t.missing_links(tau).is_empty(),
        "{:?}",
        t.missing_links(tau)
    );
    let before: Vec<bool> = all.iter().map(|o| t.contains(&o.oid())).collect();
    let _ = t.insert_from(n2.clone(), peer(&m, "n2"));
    assert_eq!(t.missing_links(tau), vec![y3.oid()]);
    let _ = t.insert_from(y3.clone(), Source::Asked(n1));
    let after: Vec<bool> = all.iter().map(|o| t.contains(&o.oid())).collect();
    assert_eq!(before, after);
    assert!(
        t.missing_links(tau).is_empty(),
        "{:?}",
        t.missing_links(tau)
    );
}

/// The loop a review of row 40 found: a key's Revocation of itself held
/// only as a link of the lowest one's walk. Its `last_good` is a node
/// Revocation that decides nothing. Were that deleted, the link would
/// decide again, its place unknown, and the node would fetch it and delete
/// it again without end; the link keeps it. Nor is the link a head: on the
/// lowest one's walk, it lies no higher than its `last_good`, so it decides
/// nothing and places nothing (d), whether its own walk is held or not;
/// were it a head, its walk's free links would go, and it would be kept
/// again, have them fetched, and be cut again.
#[test]
fn c_a_link_that_would_decide_again_keeps_its_last_good() {
    let m = Mesh::new(40_019);
    let o4 = &m.ops["op4"];
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let base = o4.chain.clone();
    // Three node Revocations of n4 on one branch: the second and third lie
    // above the first, later, and decide nothing.
    let mut a = base.clone();
    let x1 = node_rev(&key, &mut a, &m, "n4", T0, T0);
    let x2 = node_rev(&key, &mut a, &m, "n4", T0 + DAY, T0 + DAY);
    let x3 = node_rev(&key, &mut a, &m, "n4", T0 + DAY, T0 + DAY + 1);
    // The link, naming the third, and a PendingAdmission above it.
    let mut b = base.clone();
    let link = own_rev(&key, &mut b, &m, x3.oid(), T0 + DAY);
    let p = pending(&key, &mut b, &m, T0 + DAY + 1);
    // The lowest, beside the link, naming the PendingAdmission: its walk
    // passes through the link.
    let mut c = base.clone();
    lift(&key, &mut c, &m, &b);
    let low = own_rev(&key, &mut c, &m, p.oid(), T0 + DAY + 2);
    // Three heads whose walks break (their first link never sent), whose
    // `last_good`s tie with the link's: were the link a head, it would rank
    // among them once its walk broke. Their tops lie one above the
    // PendingAdmission, so the lowest is the one that names it.
    let mut tops = Vec::new();
    let mut heads = Vec::new();
    for i in 0..3u64 {
        let mut h = base.clone();
        let _unsent = pending(&key, &mut h, &m, T0 + 10 + 3 * i);
        tops.push(pending(&key, &mut h, &m, T0 + 11 + 3 * i));
        let top = pending(&key, &mut h, &m, T0 + 12 + 3 * i);
        heads.push(own_rev(&key, &mut h, &m, top.oid(), T0 + DAY + 3 + i));
        tops.push(top);
    }
    // Were the link a head, its `last_good` would rank ahead of one of
    // theirs, so it would be among the three.
    assert!(tops.iter().skip(1).step_by(2).any(|t| x3.oid() < t.oid()));
    let tau = T0 + 2 * DAY;
    let mut t = start(&m);
    t.set_now(tau, SYNCED);
    for o in [&x1, &x2, &x3, &link, &p].into_iter().chain(&tops) {
        assert!(t.insert(o.clone()).unwrap().is_stored());
    }
    assert!(
        t.insert_from(low.clone(), peer(&m, "n2"))
            .unwrap()
            .is_stored()
    );
    for h in &heads {
        assert!(
            t.insert_from(h.clone(), peer(&m, "n2"))
                .unwrap()
                .is_stored()
        );
    }
    assert!(t.contains(&link.oid()), "a link of the lowest one's walk");
    assert!(t.contains(&x3.oid()), "the link's `last_good`");
    assert!(!t.contains(&x2.oid()), "named by nothing kept");
    // The node asks only for the heads' links never sent.
    let asked = |t: &TrustSet| {
        let want = t.missing_links(tau);
        assert_eq!(want.len(), 3, "{want:?}");
        assert!(!want.contains(&x3.oid()) && !want.contains(&x2.oid()));
    };
    asked(&t);
    // It stays so: a later Revocation from a peer, of n4 a day earlier on
    // a branch of its own, sweeps again and changes nothing.
    let later = node_rev(&key, &mut base.clone(), &m, "n4", T0 - DAY, T0 + 3 * DAY);
    assert!(t.insert_from(later, peer(&m, "n2")).unwrap().is_stored());
    assert!(t.contains(&link.oid()) && t.contains(&x3.oid()));
    asked(&t);
    // The keep rule keeps both, so the pruner does not undo it.
    assert_eq!(kept(&t, &[link, x3], tau), 2);
}

/// The same loop across two stolen keys, which the keep rule closes by
/// keeping, until nothing more is kept, the `last_good` of each key's
/// Revocation of itself that it keeps. op4's Revocation of itself names
/// one of op1's as its `last_good`, which names another of op4's, which
/// names a node Revocation of op1's that decides nothing. Of each key's
/// Revocations of itself whose `last_good` is no statement of its own
/// chain, one decides (lowest `oid`): here the top of the chain, and
/// another of op1's beside it, so the middle two are kept only as what
/// the one above names, and the node Revocation only two steps down. Intake refuses such a chain (a `last_good`
/// that is a key's Revocation of itself); a node's own tools can still
/// bring it.
#[test]
fn c_a_chain_across_two_keys_settles() {
    let m = Mesh::new(40_020);
    let k4 = SigningKey::from_seed(&m.ops["op4"].key.to_seed());
    let k1 = SigningKey::from_seed(&m.ops["op1"].key.to_seed());
    let n1 = m.nodes["n1"].key.kid();
    let mut c1 = m.ops["op1"].chain.clone();
    let c4 = m.ops["op4"].chain.clone();
    // op1 revokes n1 twice, one above the other: held without intake, the
    // second is judged by content.
    let w0 = node_rev(&k1, &mut c1, &m, "n1", T0, T0);
    let w = node_rev(&k1, &mut c1, &m, "n1", T0, T0 + 1);
    let y2 = own_rev(&k4, &mut c4.clone(), &m, w.oid(), T0 + DAY);
    let z1 = own_rev(&k1, &mut c1.clone(), &m, y2.oid(), T0 + DAY + 1);
    // The top, and another of op1's beside z1, each with the lowest `oid`
    // of its key's: the ones that decide.
    let y1 = (0..64u64)
        .map(|i| own_rev(&k4, &mut c4.clone(), &m, z1.oid(), T0 + DAY + 2 + i))
        .find(|y| y.oid() < y2.oid())
        .unwrap();
    let q4 = pending(&k4, &mut c4.clone(), &m, T0 + DAY + 99);
    let z0 = (0..64u64)
        .map(|i| own_rev(&k1, &mut c1.clone(), &m, q4.oid(), T0 + DAY + 100 + i))
        .find(|z| z.oid() < z1.oid())
        .unwrap();
    let tau = T0 + 2 * DAY;
    let mut t = start(&m);
    t.set_now(tau, SYNCED);
    // Intake refuses a `last_good` that is a key's Revocation of itself.
    assert!(t.insert(w.clone()).unwrap().is_stored());
    assert!(t.insert(y2.clone()).unwrap().is_stored());
    assert!(t.insert_from(z1.clone(), Source::Peer(n1)).is_err());
    for o in [&w0, &q4, &z1, &z0, &y1] {
        assert!(t.insert(o.clone()).unwrap().is_stored());
    }
    let chain = [&y1, &z1, &y2, &w];
    // A Revocation of each key from a peer sweeps it: of n4 by op4, and of
    // op1 by itself on a branch of its own.
    let later4 = node_rev(&k4, &mut c4.clone(), &m, "n4", T0, T0 + 3 * DAY);
    let mut c1b = m.ops["op1"].chain.clone();
    let p1 = pending(&k1, &mut c1b, &m, T0 + 3 * DAY);
    let later1 = own_rev(&k1, &mut c1b, &m, p1.oid(), T0 + 3 * DAY + 1);
    assert!(t.insert(p1).unwrap().is_stored());
    for r in [later4, later1] {
        assert!(t.insert_from(r, peer(&m, "n2")).unwrap().is_stored());
    }
    for o in chain {
        assert!(t.contains(&o.oid()));
    }
    assert!(
        t.missing_links(tau).is_empty(),
        "{:?}",
        t.missing_links(tau)
    );
    assert_eq!(kept(&t, &[y1, z1, y2, w], tau), 4);
}

/// A free Revocation of one key keeps nothing of another's (row 40 (c)): a
/// node deletes every free one when it sweeps, so none stays held with
/// its `last_good` gone, to decide again and have it fetched without end.
/// As in the test above, but op4 and op1 each have another Revocation of
/// itself, with a lower `oid`, whose `last_good` is the other key's: those
/// decide, and the whole chain is free; a sweep deletes it.
#[test]
fn c_a_free_one_of_another_key_keeps_nothing() {
    let m = Mesh::new(40_021);
    let k4 = SigningKey::from_seed(&m.ops["op4"].key.to_seed());
    let k1 = SigningKey::from_seed(&m.ops["op1"].key.to_seed());
    let c1 = m.ops["op1"].chain.clone();
    let c4 = m.ops["op4"].chain.clone();
    let w0 = node_rev(&k1, &mut c1.clone(), &m, "n1", T0, T0);
    let mut c1w = c1.clone();
    let _ = node_rev(&k1, &mut c1w, &m, "n1", T0, T0);
    let w = node_rev(&k1, &mut c1w, &m, "n1", T0 + DAY, T0 + DAY);
    let y2 = own_rev(&k4, &mut c4.clone(), &m, w.oid(), T0 + DAY);
    let z1 = own_rev(&k1, &mut c1.clone(), &m, y2.oid(), T0 + DAY + 1);
    let y1 = own_rev(&k4, &mut c4.clone(), &m, z1.oid(), T0 + DAY + 2);
    let y0 = (0..64u64)
        .map(|i| own_rev(&k4, &mut c4.clone(), &m, w0.oid(), T0 + DAY + 10 + i))
        .find(|y| y.oid() < y1.oid() && y.oid() < y2.oid())
        .unwrap();
    let q4 = pending(&k4, &mut c4.clone(), &m, T0 + DAY + 99);
    let z0 = (0..64u64)
        .map(|i| own_rev(&k1, &mut c1.clone(), &m, q4.oid(), T0 + DAY + 100 + i))
        .find(|z| z.oid() < z1.oid())
        .unwrap();
    let tau = T0 + 2 * DAY;
    let mut t = start(&m);
    t.set_now(tau, SYNCED);
    for o in [&w0, &w, &y2, &z1, &y1, &y0, &q4, &z0] {
        assert!(t.insert(o.clone()).unwrap().is_stored());
    }
    // op1 revokes itself on a branch of its own, from a peer: a sweep.
    let mut c1b = c1.clone();
    let p1 = pending(&k1, &mut c1b, &m, T0 + 3 * DAY);
    let later1 = own_rev(&k1, &mut c1b, &m, p1.oid(), T0 + 3 * DAY + 1);
    assert!(t.insert(p1).unwrap().is_stored());
    assert!(t.insert_from(later1, peer(&m, "n2")).unwrap().is_stored());
    assert!(t.contains(&y0.oid()) && t.contains(&w0.oid()) && t.contains(&z0.oid()));
    for o in [&y1, &z1, &y2, &w] {
        assert!(!t.contains(&o.oid()), "free, or kept only by a free one");
    }
    let want = t.missing_links(tau);
    assert!(
        [&y1, &z1, &y2, &w].iter().all(|o| !want.contains(&o.oid())),
        "{want:?}"
    );
}

/// A link may name another key's Revocation of itself as its `last_good`:
/// the refusal of row 40 (c) is for what a peer sends of its own accord.
/// op4 revokes itself naming op1's Revocation of itself, and signs a
/// PendingAdmission on top; on another branch it revokes itself naming
/// that. A node asks for the first as a link of the second one's walk,
/// and stores it; the same sent of a peer's own accord it refuses.
#[test]
fn c_a_link_may_name_another_keys_revocation_of_itself() {
    let m = Mesh::new(40_022);
    let k4 = SigningKey::from_seed(&m.ops["op4"].key.to_seed());
    let k1 = SigningKey::from_seed(&m.ops["op1"].key.to_seed());
    let n1 = m.nodes["n1"].key.kid();
    let mut c1 = m.ops["op1"].chain.clone();
    let p1 = pending(&k1, &mut c1, &m, T0);
    let z = own_rev(&k1, &mut c1, &m, p1.oid(), T0 + 1);
    let base = m.ops["op4"].chain.clone();
    let mut a = base.clone();
    let y = own_rev(&k4, &mut a, &m, z.oid(), T0 + DAY);
    let top = pending(&k4, &mut a, &m, T0 + DAY + 1);
    let mut hc = base.clone();
    lift(&k4, &mut hc, &m, &a);
    let head = own_rev(&k4, &mut hc, &m, top.oid(), T0 + DAY + 2);
    let tau = T0 + 2 * DAY;
    let mut t = start(&m);
    t.set_now(tau, SYNCED);
    for o in [&p1, &z, &top] {
        assert!(t.insert(o.clone()).unwrap().is_stored());
    }
    assert!(t.insert_from(y.clone(), peer(&m, "n2")).is_err(), "sent");
    assert!(
        t.insert_from(head.clone(), peer(&m, "n2"))
            .unwrap()
            .is_stored()
    );
    assert!(t.missing_links(tau).contains(&y.oid()));
    assert!(
        t.insert_from(y.clone(), Source::Asked(n1))
            .unwrap()
            .is_stored(),
        "a link of the head's walk"
    );
}

/// The honest side of the tests below: op1's tool signs four statements,
/// P1 to P4, and a Revocation of op1 that sits on P4 and names it, which a
/// node takes from a peer. Returns the node, the four, the chain state
/// before each of them and after the last, and the Revocation.
fn honest_op1(
    m: &Mesh,
    key: &SigningKey,
) -> (TrustSet, Vec<SignedObject>, Vec<Chain>, SignedObject) {
    let mut t = start(m);
    let mut hon = m.ops["op1"].chain.clone();
    let mut ps = Vec::new();
    let mut states = vec![hon.clone()];
    for i in 0..4 {
        let p = pending(key, &mut hon, m, T0 + 1 + i);
        assert!(t.insert(p.clone()).unwrap().is_stored());
        ps.push(p);
        states.push(hon.clone());
    }
    let r_h = own_rev(key, &mut hon, m, ps[3].oid(), T0 + 10);
    assert!(
        t.insert_from(r_h.clone(), peer(m, "n2"))
            .unwrap()
            .is_stored()
    );
    (t, ps, states, r_h)
}

/// A PendingAdmission on a copy of `base` that `ok` takes, and the chain
/// after it: a thief tries `hlc`s until the `oid` suits it.
fn grind_pending(
    key: &SigningKey,
    base: &Chain,
    m: &Mesh,
    at: &mut u64,
    ok: impl Fn(&SignedObject) -> bool,
) -> (SignedObject, Chain) {
    loop {
        *at += 1;
        let mut c = base.clone();
        let p = pending(key, &mut c, m, *at);
        if ok(&p) {
            return (p, c);
        }
    }
}

/// As [`grind_pending`], a Revocation of the key by itself naming `lg`.
fn grind_rev(
    key: &SigningKey,
    base: &Chain,
    m: &Mesh,
    lg: Oid,
    at: &mut u64,
    ok: impl Fn(&SignedObject) -> bool,
) -> (SignedObject, Chain) {
    loop {
        *at += 1;
        let mut c = base.clone();
        let r = own_rev(key, &mut c, m, lg, *at);
        if ok(&r) {
            return (r, c);
        }
    }
}

/// Whether statement `s`, held, counts in its key's chain at `tau`.
fn counts(t: &TrustSet, s: &SignedObject, tau: u64) -> bool {
    t.judge(tau, SYNCED).counts_in_chain(&s.oid()) == Some(true)
}

/// The second look at row 40 found this: the thief of op1's key signs T'
/// on P4 beside the honest Revocation, a Revocation R0 on T' naming it, and
/// R_t on R0 naming P4, as the honest one does, with a lower `oid`. It
/// sends R_t alone: R_t's walk broke at R0, so R_t took part, took the
/// honest one's place (one `last_good`, the lowest `oid`), and the honest
/// one was deleted and refused when it came again; once R0 came, R_t lay
/// above it and decided nothing, and T' counted. R_t's branch stops at
/// R0, so it is open and cuts nothing (d); and of those that name one
/// `last_good`, the one that sits on it, as an honest tool's does, is kept
/// first. The honest one stays, and T' never counts.
#[test]
fn b_d_a_link_held_back_never_deletes_the_honest_revocation() {
    let m = Mesh::new(40_025);
    let key = SigningKey::from_seed(&m.ops["op1"].key.to_seed());
    let (mut t, ps, states, r_h) = honest_op1(&m, &key);
    let mut at = T0 + 100;
    let (t_prime, after_t) = grind_pending(&key, &states[4], &m, &mut at, |_| true);
    let (r0, after_r0) = grind_rev(&key, &after_t, &m, t_prime.oid(), &mut at, |_| true);
    let rh = r_h.oid();
    let (r_t, _) = grind_rev(&key, &after_r0, &m, ps[3].oid(), &mut at, |r| r.oid() < rh);
    let tau = T0 + DAY;
    t.set_now(tau, SYNCED);
    assert!(
        t.insert_from(r_t.clone(), peer(&m, "n3"))
            .unwrap()
            .is_stored()
    );
    let (_, open) = t.deciding_and_open(&key.kid(), &key.kid());
    assert!(open.contains(&r_t.oid()), "R_t's branch stops at R0");
    assert!(t.contains(&r_h.oid()), "the honest one stays");
    for o in [&t_prime, &r0] {
        let _ = t.insert_from(o.clone(), peer(&m, "n3"));
        assert!(t.contains(&r_h.oid()), "the honest one stays");
        assert!(!counts(&t, &t_prime, tau), "T' does not count");
    }
    assert!(t.contains(&r0.oid()));
    assert!(counts(&t, &ps[3], tau), "P4 counts");
}

/// A link that comes later never takes out a Revocation that an honest
/// one was deleted for. The thief of op1's key signs X2 on P1 and L on X2
/// naming it, the lowest; Q5 on P4, R0 on Q5 naming X3 (another statement
/// on X2), and R_t on R0 naming Q5. It sends L, Q5 and R_t, holding R0
/// back. Under (b) as first built, R_t's walk broke, so R_t took part, the
/// honest one, whose `last_good` lies on R_t's walk, went; once X3 and R0
/// came, R_t lay above R0 and decided nothing, and X2, on the walks of L
/// and R0, counted. R_t's branch is not whole, so it is open and cuts
/// nothing (d): the honest one stays. Once R0 comes, R_t is seen above it
/// for good and decides nothing, X2 stays in dispute, and nothing has R0
/// or R_t fetched again, the loop the second look found.
#[test]
fn b_a_link_that_comes_later_takes_no_revocation_out() {
    let m = Mesh::new(40_026);
    let key = SigningKey::from_seed(&m.ops["op1"].key.to_seed());
    let op1 = key.kid();
    let (mut t, _ps, states, r_h) = honest_op1(&m, &key);
    let mut at = T0 + 100;
    let (x2, after_x2) = grind_pending(&key, &states[1], &m, &mut at, |_| true);
    let (l, _) = grind_rev(&key, &after_x2, &m, x2.oid(), &mut at, |_| true);
    let (x3, _) = grind_pending(&key, &after_x2, &m, &mut at, |_| true);
    let (q5, after_q5) = grind_pending(&key, &states[4], &m, &mut at, |_| true);
    let (r0, after_r0) = grind_rev(&key, &after_q5, &m, x3.oid(), &mut at, |_| true);
    let (r_t, _) = grind_rev(&key, &after_r0, &m, q5.oid(), &mut at, |_| true);
    let tau = T0 + DAY;
    t.set_now(tau, SYNCED);
    for o in [&x2, &l, &q5, &r_t] {
        assert!(
            t.insert_from(o.clone(), peer(&m, "n3"))
                .unwrap()
                .is_stored()
        );
    }
    assert!(t.contains(&r_h.oid()), "the honest one stays");
    let (_, open) = t.deciding_and_open(&op1, &op1);
    assert!(open.contains(&r_t.oid()), "R_t's branch is not whole");
    assert!(!counts(&t, &x2, tau));
    for o in [&x3, &r0] {
        assert!(
            t.insert_from(o.clone(), peer(&m, "n3"))
                .unwrap()
                .is_stored()
        );
        assert!(t.contains(&r_h.oid()), "the honest one stays");
        assert!(!counts(&t, &x2, tau), "X2 does not count");
    }
    assert!(
        !t.deciding_revocations(&op1, &op1).contains(&r_t.oid()),
        "R_t lies above R0"
    );
    assert!(t.deciding_revocations(&op1, &op1).contains(&r_h.oid()));
    for _ in 0..3 {
        let want = t.missing_links(tau);
        assert!(
            [&r0, &r_t, &x3].iter().all(|o| !want.contains(&o.oid())),
            "{want:?}"
        );
        assert!(
            t.insert_from(r_t.clone(), peer(&m, "n3")).is_err(),
            "R_t lies above R0 (b)"
        );
    }
    assert!(!counts(&t, &x2, tau), "X2 does not count");
}

/// The first build of row 40 dropped from the heads a Revocation that lay
/// on the lowest one's walk. The thief of op1's key signs X at `cseq` 3 on
/// P2, naming Y5, a statement of its own on P4; then T4 on X, and L' on P4
/// naming T4, with a lower `oid` than P4. L' became the lowest, X lay on
/// its walk and was dropped, the honest one, whose `last_good` lay on X's
/// walk, was gone, and T4 counted. A Revocation of a key by itself at a
/// `cseq` not above its `last_good`'s decides nothing (d): an honest tool's
/// sits on its `last_good`. So X is refused, the honest one stays, and T4
/// stays in dispute.
#[test]
fn d_one_not_above_its_last_good_decides_nothing() {
    let m = Mesh::new(40_027);
    let key = SigningKey::from_seed(&m.ops["op1"].key.to_seed());
    let (mut t, ps, states, r_h) = honest_op1(&m, &key);
    let mut at = T0 + 100;
    let (y5, _) = grind_pending(&key, &states[4], &m, &mut at, |_| true);
    let (x, after_x) = grind_rev(&key, &states[2], &m, y5.oid(), &mut at, |_| true);
    let p4 = ps[3].oid();
    let (t4, _) = grind_pending(&key, &after_x, &m, &mut at, |p| p.oid() < p4);
    let (l2, _) = grind_rev(&key, &states[4], &m, t4.oid(), &mut at, |_| true);
    let tau = T0 + DAY;
    t.set_now(tau, SYNCED);
    assert!(
        t.insert_from(y5.clone(), peer(&m, "n3"))
            .unwrap()
            .is_stored()
    );
    assert!(
        t.insert_from(x.clone(), peer(&m, "n3")).is_err(),
        "not above its last_good"
    );
    // Held without intake, it places nothing either.
    assert!(t.insert(x.clone()).unwrap().is_stored());
    for o in [&t4, &l2] {
        let _ = t.insert_from(o.clone(), peer(&m, "n3"));
    }
    assert!(t.contains(&l2.oid()));
    assert!(t.contains(&r_h.oid()), "the honest one stays");
    assert!(!counts(&t, &t4, tau), "T4 does not count");
    assert!(counts(&t, &ps[1], tau), "P2 counts");
}

/// Row 40 (d) cuts only heads whose walks show where they join the lowest
/// one's. The thief of op1's key signs A2 on P1, A3 on A2, which it holds
/// back, and A4 on A3, and the lowest, L, naming A4; then three heads,
/// each on a statement B4 on A3 naming it. L's walk stops at A3, so where
/// the three join it is not known, and under the first build they ranked
/// first, so the cap cut the honest one, and once A3 came, A2 and A3
/// counted. Now they are kept, open, outside the cap: the honest one stays
/// through it all, and A2 and A3 never count.
#[test]
fn d_a_head_whose_join_is_not_known_cuts_no_other() {
    let m = Mesh::new(40_028);
    let key = SigningKey::from_seed(&m.ops["op1"].key.to_seed());
    let op1 = key.kid();
    let (mut t, ps, states, r_h) = honest_op1(&m, &key);
    let mut at = T0 + 100;
    let p4 = ps[3].oid();
    let (a2, s_a2) = grind_pending(&key, &states[1], &m, &mut at, |_| true);
    let (a3, s_a3) = grind_pending(&key, &s_a2, &m, &mut at, |_| true);
    let (a4, s_a4) = grind_pending(&key, &s_a3, &m, &mut at, |p| p.oid() < p4);
    let a4o = a4.oid();
    let (l, _) = grind_rev(&key, &s_a4, &m, a4.oid(), &mut at, |_| true);
    let tau = T0 + DAY;
    t.set_now(tau, SYNCED);
    for o in [&a2, &a4, &l] {
        assert!(
            t.insert_from(o.clone(), peer(&m, "n3"))
                .unwrap()
                .is_stored()
        );
    }
    let mut heads = Vec::new();
    for _ in 0..3 {
        let (b4, s_b4) = grind_pending(&key, &s_a3, &m, &mut at, |p| p.oid() > a4o && p.oid() < p4);
        let (h, _) = grind_rev(&key, &s_b4, &m, b4.oid(), &mut at, |_| true);
        for o in [&b4, &h] {
            assert!(
                t.insert_from(o.clone(), peer(&m, "n3"))
                    .unwrap()
                    .is_stored()
            );
        }
        heads.push(h);
    }
    assert!(t.contains(&r_h.oid()), "the honest one stays");
    // L's branch, and each head's, stops at A3, so they are open; of
    // those whose branch is whole, the honest one is the lowest.
    let (each, open) = t.deciding_and_open(&op1, &op1);
    assert_eq!(open.len(), 4, "{open:?}");
    assert!(open.contains(&l.oid()));
    assert!(each.contains(&r_h.oid()));
    assert!(
        t.insert_from(a3.clone(), peer(&m, "n3"))
            .unwrap()
            .is_stored()
    );
    assert!(t.contains(&r_h.oid()), "the honest one stays");
    let (_, open) = t.deciding_and_open(&op1, &op1);
    assert!(open.is_empty(), "every join is known now: {open:?}");
    for s in [&a2, &a3] {
        assert!(!counts(&t, s, tau), "does not count");
    }
    assert!(counts(&t, &ps[0], tau), "P1 counts");
}

/// A head whose branch is whole can still have a walk that does not show
/// yet where it joins the lowest one's: the join rule of (d), not the
/// branch rule, keeps it from cutting another. The thief of op1's key
/// signs A2 on P1, A3 on A2, which it holds back, A4 on A3, and J, a jump
/// to `cseq` 9 on P1; on J, the lowest, L, naming A4, and three heads, each
/// naming a statement B4 on A3. Every branch is whole (each ends at the
/// jump), but L's walk stops at A3, so where the three heads, and the
/// honest one, join it is not known: all four are kept, open, and once A3
/// comes, the honest one, which joins lowest, stays and A2 and A3 never
/// count.
#[test]
fn d_a_whole_head_whose_join_is_not_known_cuts_no_other() {
    let m = Mesh::new(40_031);
    let key = SigningKey::from_seed(&m.ops["op1"].key.to_seed());
    let op1 = key.kid();
    let (mut t, ps, states, r_h) = honest_op1(&m, &key);
    let mut at = T0 + 100;
    let p4 = ps[3].oid();
    let (a2, s_a2) = grind_pending(&key, &states[1], &m, &mut at, |_| true);
    let (a3, s_a3) = grind_pending(&key, &s_a2, &m, &mut at, |_| true);
    let (a4, _) = grind_pending(&key, &s_a3, &m, &mut at, |p| p.oid() < p4);
    let a4o = a4.oid();
    let jump = Chain {
        next: 9,
        ..states[1].clone()
    };
    let (j, s_j) = grind_pending(&key, &jump, &m, &mut at, |_| true);
    let (l, _) = grind_rev(&key, &s_j, &m, a4o, &mut at, |_| true);
    let tau = T0 + DAY;
    t.set_now(tau, SYNCED);
    for o in [&a2, &a4, &j, &l] {
        assert!(
            t.insert_from(o.clone(), peer(&m, "n3"))
                .unwrap()
                .is_stored()
        );
    }
    let mut heads = Vec::new();
    for _ in 0..3 {
        let (b4, _) = grind_pending(&key, &s_a3, &m, &mut at, |p| p.oid() > a4o && p.oid() < p4);
        let (h, _) = grind_rev(&key, &s_j, &m, b4.oid(), &mut at, |_| true);
        for o in [&b4, &h] {
            assert!(
                t.insert_from(o.clone(), peer(&m, "n3"))
                    .unwrap()
                    .is_stored()
            );
        }
        heads.push(h);
    }
    assert!(t.contains(&r_h.oid()), "the honest one stays");
    let (each, open) = t.deciding_and_open(&op1, &op1);
    assert!(each.contains(&l.oid()), "L is placed: its branch is whole");
    assert_eq!(open.len(), 4, "{open:?}");
    assert!(open.contains(&r_h.oid()));
    for h in &heads {
        assert!(open.contains(&h.oid()));
    }
    assert!(
        t.insert_from(a3.clone(), peer(&m, "n3"))
            .unwrap()
            .is_stored()
    );
    assert!(t.contains(&r_h.oid()), "the honest one stays");
    let (each, open) = t.deciding_and_open(&op1, &op1);
    assert!(open.is_empty(), "every join is known now: {open:?}");
    assert!(each.contains(&r_h.oid()), "it joins lowest");
    for s in [&a2, &a3] {
        assert!(!counts(&t, s, tau), "does not count");
    }
    assert!(counts(&t, &ps[0], tau), "P1 counts");
}

/// What one server refuses for lying above another (b) turns on what it
/// holds, so no server may delete an honest Revocation on the strength of
/// one another server refuses. The thief of op1's key signs X2 on P1 and
/// L on X2 naming it; X3 on X2; Q5 on P4, R0 on Q5 naming X3, and R_t on
/// R0 naming Q5. Server A has the honest one and takes X2, L, Q5 and R_t,
/// R0 held back from it; server B takes X2, L, Q5, X3 and R0. Under the
/// first build of the mend, A deleted the honest one, whose `last_good`
/// lies on R_t's walk; B refused R_t when A sent it, as it lies above R0;
/// so B never had either, and X2, on the walks of L and R0, counted there.
/// A's branch of R_t is not whole, so R_t cuts nothing: A keeps the honest
/// one and sends it on, B keeps it, and X2 counts at neither.
#[test]
fn b_d_a_server_behind_one_that_took_a_thiefs_first_keeps_the_honest_one() {
    let m = Mesh::new(40_029);
    let key = SigningKey::from_seed(&m.ops["op1"].key.to_seed());
    let op1 = key.kid();
    let (mut a, ps, states, r_h) = honest_op1(&m, &key);
    let mut b = start(&m);
    for p in &ps {
        assert!(b.insert(p.clone()).unwrap().is_stored());
    }
    let mut at = T0 + 100;
    let (x2, after_x2) = grind_pending(&key, &states[1], &m, &mut at, |_| true);
    let (l, _) = grind_rev(&key, &after_x2, &m, x2.oid(), &mut at, |_| true);
    let (x3, _) = grind_pending(&key, &after_x2, &m, &mut at, |_| true);
    let (q5, after_q5) = grind_pending(&key, &states[4], &m, &mut at, |_| true);
    let (r0, after_r0) = grind_rev(&key, &after_q5, &m, x3.oid(), &mut at, |_| true);
    let (r_t, _) = grind_rev(&key, &after_r0, &m, q5.oid(), &mut at, |_| true);
    let tau = T0 + DAY;
    a.set_now(tau, SYNCED);
    b.set_now(tau, SYNCED);
    for o in [&x2, &l, &q5, &r_t] {
        assert!(
            a.insert_from(o.clone(), peer(&m, "n3"))
                .unwrap()
                .is_stored()
        );
    }
    for o in [&x2, &l, &q5, &x3, &r0] {
        assert!(
            b.insert_from(o.clone(), peer(&m, "n3"))
                .unwrap()
                .is_stored()
        );
    }
    assert!(a.contains(&r_h.oid()), "A keeps the honest one");
    // A sends B what decides at A, B refusing what it refuses.
    let sent = a.deciding_revocations(&op1, &op1);
    assert!(sent.contains(&r_h.oid()), "A sends the honest one on");
    for o in &sent {
        let obj = a.get(o).unwrap().obj.clone();
        let _ = b.insert_from(obj, peer(&m, "n2"));
    }
    assert!(
        b.insert_from(r_t.clone(), peer(&m, "n2")).is_err(),
        "R_t lies above R0 at B"
    );
    assert!(b.contains(&r_h.oid()), "B keeps the honest one");
    assert!(b.deciding_revocations(&op1, &op1).contains(&r_h.oid()));
    assert!(!counts(&b, &x2, tau), "X2 does not count at B");
    // R0 and X3 reach A later: nothing changes there either.
    for o in [&x3, &r0] {
        let _ = a.insert_from(o.clone(), peer(&m, "n3"));
    }
    assert!(a.deciding_revocations(&op1, &op1).contains(&r_h.oid()));
    for t in [&a, &b] {
        assert!(!counts(t, &x2, tau), "X2 does not count");
        assert!(counts(t, &ps[0], tau), "P1 counts");
    }
}

/// Of Revocations whose branch is whole and that name one `last_good`, all
/// place the key alike, and one is kept: one that sits on it, as an honest
/// tool's does, before any other (d). The thief of op1's key signs Q5 on
/// P4 and, on Q5, a Revocation naming P4 with a lower `oid` than the
/// honest one's: whole, it takes no honest one's place, and decides
/// nothing.
#[test]
fn d_of_one_last_good_the_one_that_sits_on_it_is_kept() {
    let m = Mesh::new(40_030);
    let key = SigningKey::from_seed(&m.ops["op1"].key.to_seed());
    let op1 = key.kid();
    let (mut t, ps, states, r_h) = honest_op1(&m, &key);
    let mut at = T0 + 100;
    let (q5, after_q5) = grind_pending(&key, &states[4], &m, &mut at, |_| true);
    let rh = r_h.oid();
    let (x, _) = grind_rev(&key, &after_q5, &m, ps[3].oid(), &mut at, |r| r.oid() < rh);
    let tau = T0 + DAY;
    t.set_now(tau, SYNCED);
    assert!(
        t.insert_from(q5.clone(), peer(&m, "n3"))
            .unwrap()
            .is_stored()
    );
    assert!(
        t.insert_from(x.clone(), peer(&m, "n3")).is_err(),
        "it decides nothing the honest one does not"
    );
    assert!(t.insert(x.clone()).unwrap().is_stored());
    let (each, open) = t.deciding_and_open(&op1, &op1);
    assert!(open.is_empty(), "{open:?}");
    assert_eq!(each, vec![r_h.oid()]);
    assert!(counts(&t, &ps[3], tau), "P4 counts");
    assert!(!counts(&t, &q5, tau), "Q5 does not");
}

/// Row 40 (e): an honest operator's Revocation of its own key that a sweep
/// deleted can decide again ([`common::own_again`]). The thief's lowest
/// and three heads that join lower cut it, and it goes (c); while they
/// decide it would not, so nothing stores it again. Once the thief's lower
/// one comes, it would decide again, with its `last_good` held or kept
/// aside by the tool; stored again by the node's own tools it decides, and
/// the next sweep keeps it. One whose `last_good` the node no longer holds
/// and that is not given would wait for it, so it would not decide yet.
#[test]
fn e_an_own_revocation_deleted_by_a_sweep_decides_again() {
    let m = Mesh::new(40_050);
    let s = own_again(&m);
    let op1 = s.key.kid();
    let mut t = start(&m);
    for x in &s.stmts {
        assert!(t.insert(x.clone()).unwrap().is_stored());
    }
    assert!(t.insert(s.honest.clone()).unwrap().is_stored());
    assert!(t.is_own_revocation_kind(&s.honest));
    assert!(!t.is_own_revocation_kind(&s.stmts[0]));
    assert!(
        t.insert_from(s.low.clone(), peer(&m, "n2"))
            .unwrap()
            .is_stored()
    );
    assert!(t.contains(&s.honest.oid()), "a head beside the lowest");
    for h in &s.heads {
        assert!(
            t.insert_from(h.clone(), peer(&m, "n2"))
                .unwrap()
                .is_stored()
        );
    }
    assert!(!t.contains(&s.honest.oid()), "cut by the cap, and deleted");
    let lg = Some(&s.trunk[5]);
    assert!(!t.would_decide_again(&s.honest, lg));
    // From a peer it is refused now.
    assert!(t.insert_from(s.honest.clone(), peer(&m, "n3")).is_err());
    assert!(
        t.insert_from(s.lower.clone(), peer(&m, "n2"))
            .unwrap()
            .is_stored()
    );
    assert!(t.would_decide_again(&s.honest, lg));
    assert!(
        t.would_decide_again(&s.honest, None),
        "its last_good is held"
    );
    // Not a Revocation of a key by itself, or one held: nothing to do.
    assert!(!t.would_decide_again(&s.lower, None));
    assert!(t.insert(s.honest.clone()).unwrap().is_stored());
    assert!(t.deciding_revocations(&op1, &op1).contains(&s.honest.oid()));
    // The next sweep (after a peer's Revocation) keeps it.
    let mut c = m.ops["op1"].chain.clone();
    let late = node_rev(&s.key, &mut c, &m, "n1", T0, T0 + 100);
    assert!(t.insert_from(late, peer(&m, "n2")).unwrap().is_stored());
    assert!(t.contains(&s.honest.oid()));
}

/// Row 40 (e): what the tool keeps aside stands in for a `last_good` the
/// node no longer holds, but only the statement the Revocation names, by
/// its own key: another key's statement, or one it does not name, is not
/// taken, and then it waits for it.
#[test]
fn e_a_last_good_kept_aside_counts_only_if_named_and_own() {
    let mut m = Mesh::new(40_051);
    let s = own_again(&m);
    // A Revocation of op1 by itself naming op2's statement, which the node
    // does not hold: given as kept aside, it is not taken.
    let n1 = m.nodes["n1"].cert.clone();
    let theirs = m.endorse("op2", &n1, hlc(T0) + 50);
    let mut c = m.ops["op1"].chain.clone();
    let foreign = own_rev(&s.key, &mut c, &m, theirs.oid(), T0 + DAY + 30);
    // A node that never held the trunk's top.
    let mut t = start(&m);
    for x in s.stmts.iter().filter(|x| x.oid() != s.trunk[5].oid()) {
        assert!(t.insert(x.clone()).unwrap().is_stored());
    }
    for r in std::iter::once(&s.low).chain(&s.heads).chain([&s.lower]) {
        assert!(
            t.insert_from(r.clone(), peer(&m, "n2"))
                .unwrap()
                .is_stored()
        );
    }
    assert!(
        !t.would_decide_again(&s.honest, None),
        "waits for its last_good"
    );
    assert!(
        !t.would_decide_again(&s.honest, Some(&s.trunk[4])),
        "not the one named"
    );
    assert!(
        !t.would_decide_again(&foreign, Some(&theirs)),
        "not its own"
    );
    assert!(t.would_decide_again(&s.honest, Some(&s.trunk[5])));
}

/// Row 40 (e): one that would be kept only as open does not decide again.
/// A node that lacks a link of the honest one's own walk (as when a prune
/// dropped it) would keep it open, its branch not known: that is no later
/// Revocation, and the link, once fetched, cuts it again, so nothing
/// stores it again for it.
#[test]
fn e_one_that_would_only_be_open_does_not_decide_again() {
    let m = Mesh::new(40_052);
    let s = own_again(&m);
    let mut t = start(&m);
    for x in s.stmts.iter().filter(|x| x.oid() != s.trunk[4].oid()) {
        assert!(t.insert(x.clone()).unwrap().is_stored());
    }
    for r in std::iter::once(&s.low).chain(&s.heads).chain([&s.lower]) {
        assert!(
            t.insert_from(r.clone(), peer(&m, "n2"))
                .unwrap()
                .is_stored()
        );
    }
    assert!(!t.would_decide_again(&s.honest, Some(&s.trunk[5])));
    assert!(t.insert(s.trunk[4].clone()).unwrap().is_stored());
    assert!(t.would_decide_again(&s.honest, Some(&s.trunk[5])));
}
