//! Design v1.4 row 40 (a) in the node's trust store: Revocations by keys
//! other than root keys go to each peer at `peer_record_pace` per (signer,
//! subject), four at once, then one per interval; what the pace holds back
//! goes later as what decides of the group then, as does the group each
//! time the pace lets one of it go. An honest key signs one Revocation of
//! each subject, so it goes at once, or with its group's next turn when a
//! thief of the key spent the turns.

#[path = "../../mm-admission/tests/common/mod.rs"]
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::{DAY, Mesh, T0, hlc};
use mm_admission::ids::Oid;
use mm_admission::mint::{self, Chain};
use mm_admission::object::{Revocation, SignedObject, revoke, rights};
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{ClockState, Source};
use mm_node::trust::{
    MAX_OWN_REVOCATIONS, NodeTrust, PEER_RECORD_BURST, PEER_RECORD_SLOW_INTERVAL_MS, class,
};

/// A clock the test moves.
fn clock(nt: &NodeTrust, at: u64) -> Arc<AtomicU64> {
    let now = Arc::new(AtomicU64::new(at));
    let c = now.clone();
    nt.set_clock(Arc::new(move || {
        (c.load(Ordering::SeqCst), ClockState::Synced)
    }));
    now
}

fn open(m: &Mesh) -> (tempfile::TempDir, NodeTrust) {
    let dir = tempfile::tempdir().unwrap();
    let nt = NodeTrust::open(dir.path(), m.trust(&["n1", "n2", "n3", "n4"])).unwrap();
    (dir, nt)
}

fn self_revocation(k: &SigningKey, m: &Mesh, at: u64) -> SignedObject {
    mint::revoke_self(
        k,
        m.mesh,
        Revocation {
            subject: k.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: None,
            evidence: vec![],
        },
        hlc(at),
    )
    .unwrap()
}

/// Four at once per (peer, signer, subject), then one per
/// `peer_record_min_interval` (60 s) on L and W links and one per 5 min on
/// C and S links; each peer, signer and subject has its own.
#[test]
fn revocations_go_to_each_peer_at_the_pace() {
    let m = Mesh::new(40_901);
    let (_d, nt) = open(&m);
    let now = clock(&nt, T0);
    let to = m.nodes["n2"].key.kid();
    let other = m.nodes["n3"].key.kid();
    let op4 = m.ops["op4"].key.kid();
    let n4 = m.nodes["n4"].key.kid();
    let group = (op4, n4);
    for _ in 0..PEER_RECORD_BURST {
        assert!(nt.pace_revocation(to, group, false));
    }
    assert!(!nt.pace_revocation(to, group, false));
    assert!(nt.pace_revocation(other, group, false), "another peer");
    assert!(nt.pace_revocation(to, (op4, op4), false), "another subject");
    assert!(nt.pace_revocation(to, (n4, n4), false), "another signer");
    now.store(T0 + 59_999, Ordering::SeqCst);
    assert!(!nt.pace_revocation(to, group, false));
    now.store(T0 + 60_000, Ordering::SeqCst);
    assert!(nt.pace_revocation(to, group, false));
    assert!(!nt.pace_revocation(to, group, false));
    // On a C or S link.
    let slow = m.nodes["n4"].key.kid();
    for _ in 0..PEER_RECORD_BURST {
        assert!(nt.pace_revocation(slow, group, true));
    }
    now.store(T0 + 2 * 60_000, Ordering::SeqCst);
    assert!(!nt.pace_revocation(slow, group, true));
    now.store(T0 + 60_000 + PEER_RECORD_SLOW_INTERVAL_MS, Ordering::SeqCst);
    assert!(nt.pace_revocation(slow, group, true));
}

/// A node key's thief sends ten Revocations of it, best last, so each is
/// stored and displaces the one before (row 35 (d)): the node sends a peer
/// the first four at once and owes it the group; what decides of it then,
/// the one held, goes once the pace allows. A root key's Revocation is not
/// paced.
#[test]
fn a_thiefs_revocations_go_on_at_the_pace_and_the_kept_one_later() {
    let mut m = Mesh::new(40_902);
    let (_d, nt) = open(&m);
    let now = clock(&nt, T0);
    let to = m.nodes["n1"].key.kid();
    let from = m.nodes["n3"].key.kid();
    let k2 = SigningKey::from_seed(&m.nodes["n2"].key.to_seed());
    let n2 = k2.kid();
    let mut revs: Vec<SignedObject> = (0..10u64)
        .map(|i| self_revocation(&k2, &m, T0 + i))
        .collect();
    revs.sort_by_key(|r| std::cmp::Reverse(r.oid()));
    let mut sent = Vec::new();
    let mut owed = Vec::new();
    for r in &revs {
        let stored = nt.insert_from(r.clone(), Source::Peer(from)).unwrap();
        assert_eq!(stored, vec![r.oid()], "each is better than the last");
        let (paced, rest) = nt.paced_revocations(&stored);
        assert!(rest.is_empty());
        assert_eq!(paced, vec![(r.oid(), (n2, n2))]);
        let (send, o) = nt.revocations_to_send(to, false, &paced);
        for (first, group, deciding) in send {
            assert_eq!((first, group), (r.oid(), (n2, n2)));
            sent.extend(deciding);
        }
        owed.extend(o);
    }
    assert_eq!(sent, revs[..4].iter().map(|r| r.oid()).collect::<Vec<_>>());
    assert_eq!(owed, vec![(n2, n2); 6]);
    let last = revs.last().unwrap().oid();
    assert!(nt.contains(&last));
    assert_eq!(nt.deciding_revocations((n2, n2)), vec![last]);
    assert!(!nt.pace_revocation(to, (n2, n2), false));
    now.store(T0 + 60_000, Ordering::SeqCst);
    // The next turn, whatever takes it, sends what decides of the group.
    let (send, o) = nt.revocations_to_send(to, false, &[(revs[0].oid(), (n2, n2))]);
    assert!(o.is_empty());
    assert_eq!(send, vec![(revs[0].oid(), (n2, n2), vec![last])]);
    assert!(!nt.pace_revocation(to, (n2, n2), false));
    // A pace that still holds back is not forgotten.
    nt.prune_revocation_paces(|_| true);
    assert!(!nt.pace_revocation(to, (n2, n2), false));
    // One whose turns are all back is, and behaves as if none were taken.
    now.store(T0 + 60_000 * (2 + PEER_RECORD_BURST), Ordering::SeqCst);
    nt.prune_revocation_paces(|_| true);
    for _ in 0..PEER_RECORD_BURST {
        assert!(nt.pace_revocation(to, (n2, n2), false));
    }
    assert!(!nt.pace_revocation(to, (n2, n2), false));
    // The root's Revocation of an operator key goes unpaced.
    let op3 = m.ops["op3"].key.kid();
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
            last_good: Some(m.nodes["n3"].cert.oid()),
            evidence: vec![],
        },
        at,
    )
    .unwrap();
    let stored = nt.insert(root.clone()).unwrap();
    assert!(stored.contains(&root.oid()));
    let (paced, rest) = nt.paced_revocations(&[root.oid()]);
    assert!(paced.is_empty());
    assert_eq!(rest, vec![root.oid()]);
}

/// An honest operator's Revocation after a thief of its key spent the
/// group's turns: the thief of op4's key sends four Revocations of n4, each
/// on its own branch and each dated earlier than the last, so each decides
/// and takes a turn toward the peer. op4's own, dated earlier still, then
/// decides too, but the pace holds it back. At the group's next turn it
/// goes, with what else decides of the group.
#[test]
fn an_honest_revocation_goes_at_the_groups_next_turn() {
    let m = Mesh::new(40_903);
    let (_d, nt) = open(&m);
    let now = clock(&nt, T0 + 20 * DAY);
    let to = m.nodes["n1"].key.kid();
    let from = m.nodes["n3"].key.kid();
    let o4 = &m.ops["op4"];
    let op4 = o4.key.kid();
    let n4 = m.nodes["n4"].key.kid();
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let node_rev = |chain: &mut mint::Chain, effective: u64, at: u64| {
        mint::revoke_chained(
            &key,
            chain,
            m.mesh,
            Revocation {
                subject: n4,
                subject_kind: revoke::NODE,
                reason: revoke::COMPROMISE,
                effective,
                last_good: None,
                evidence: vec![],
            },
            hlc(at),
        )
        .unwrap()
    };
    let group = (op4, n4);
    for i in 0..PEER_RECORD_BURST {
        let mut fork = o4.chain.clone();
        let r = node_rev(&mut fork, T0 + (10 - i) * DAY, T0 + 11 * DAY + i);
        let stored = nt.insert_from(r.clone(), Source::Peer(from)).unwrap();
        assert!(stored.contains(&r.oid()), "{i}");
        let (paced, _) = nt.paced_revocations(&stored);
        let (send, owed) = nt.revocations_to_send(to, false, &paced);
        assert_eq!(send.len(), 1, "{i}");
        assert!(owed.is_empty());
    }
    let mut honest_chain = o4.chain.clone();
    let honest = node_rev(&mut honest_chain, T0 + DAY, T0 + 12 * DAY);
    let stored = nt.insert_from(honest.clone(), Source::Peer(from)).unwrap();
    assert!(stored.contains(&honest.oid()));
    let (paced, _) = nt.paced_revocations(&stored);
    let (send, owed) = nt.revocations_to_send(to, false, &paced);
    assert!(send.is_empty());
    assert_eq!(owed, vec![group]);
    now.store(T0 + 20 * DAY + 60_000, Ordering::SeqCst);
    // The next turn, whatever takes it, sends it.
    let (send, owed) = nt.revocations_to_send(to, false, &[(honest.oid(), group)]);
    assert!(owed.is_empty(), "the next turn");
    assert_eq!(send.len(), 1);
    assert!(send[0].2.contains(&honest.oid()), "{send:?}");
}

/// Row 40 (a, d): an operator key's Revocations of itself whose walks do
/// not show yet where they join the lowest one's are open: not bounded in
/// number, each goes to a peer once, with the group's first turn after it
/// comes, and the rest of the group at every turn. The thief of op4's key
/// signs the lowest, then heads whose first links it never sends.
#[test]
fn open_revocations_go_to_each_peer_once() {
    let m = Mesh::new(40_904);
    let (_d, nt) = open(&m);
    let _now = clock(&nt, T0 + DAY);
    let to = m.nodes["n1"].key.kid();
    let other = m.nodes["n2"].key.kid();
    let from = m.nodes["n3"].key.kid();
    let o4 = &m.ops["op4"];
    let op4 = o4.key.kid();
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let pending = |chain: &mut mint::Chain, at: u64| {
        mint::pending_admission(
            &key,
            chain,
            m.mesh,
            &m.nodes["n1"].cert,
            T0 + 7 * DAY,
            "p",
            hlc(at),
        )
        .unwrap()
    };
    let own_rev = |chain: &mut mint::Chain, lg, at: u64| {
        mint::revoke_chained(
            &key,
            chain,
            m.mesh,
            Revocation {
                subject: op4,
                subject_kind: revoke::OPERATOR,
                reason: revoke::COMPROMISE,
                effective: T0,
                last_good: Some(lg),
                evidence: vec![],
            },
            hlc(at),
        )
        .unwrap()
    };
    let group = (op4, op4);
    let mut lc = o4.chain.clone();
    let p = pending(&mut lc, T0 + 1);
    let low = own_rev(&mut lc, p.oid(), T0 + 2);
    nt.insert(p).unwrap();
    assert!(
        nt.insert_from(low.clone(), Source::Peer(from))
            .unwrap()
            .contains(&low.oid())
    );
    let head = |i: u64| {
        let mut c = o4.chain.clone();
        let _unsent = pending(&mut c, T0 + 10 + 3 * i);
        let top = pending(&mut c, T0 + 11 + 3 * i);
        let h = own_rev(&mut c, top.oid(), T0 + 12 + 3 * i);
        nt.insert(top).unwrap();
        assert!(
            nt.insert_from(h.clone(), Source::Peer(from))
                .unwrap()
                .contains(&h.oid())
        );
        h
    };
    let heads: Vec<SignedObject> = (0..3).map(head).collect();
    let (each, open) = nt.deciding_and_open(group);
    assert_eq!(each, vec![low.oid()]);
    assert_eq!(open.len(), 3);
    let turn = |peer| {
        let (send, owed) = nt.revocations_to_send(peer, false, &[(low.oid(), group)]);
        assert!(owed.is_empty());
        let mut sent = send[0].2.clone();
        sent.sort();
        sent
    };
    let all = |extra: &[&SignedObject]| {
        let mut v: Vec<_> = [&low]
            .into_iter()
            .chain(&heads)
            .chain(extra.iter().copied())
            .map(|o| o.oid())
            .collect();
        v.sort();
        v
    };
    assert_eq!(turn(to), all(&[]), "the first turn: all");
    assert_eq!(turn(to), vec![low.oid()], "then only the lowest");
    let late = head(3);
    let mut want = vec![low.oid(), late.oid()];
    want.sort();
    assert_eq!(turn(to), want, "and what came since");
    assert_eq!(turn(other), all(&[&late]), "another peer: all");
    // A peer whose session went gets them all again.
    nt.prune_revocation_paces(|p| *p != to);
    assert_eq!(turn(to), all(&[&late]));
}

/// Row 40 (e): the operator's own node keeps its tool's Revocation of the
/// operator's key aside, and sends it again once it decides again
/// ([`common::own_again`]). The thief's lowest and three heads that join
/// lower make the node delete it from its trust set, as every node does;
/// it stays aside, across a restart, and a peer's copy is refused. Once
/// the thief's lower one comes, it decides again: the node stores it again
/// and hands it on ([`NodeTrust::sweep`]) to go to every Ready peer, the
/// one the lower one came from included, at its group's next turn.
#[test]
fn an_own_revocation_is_kept_aside_and_sent_again_once_it_decides_again() {
    let m = Mesh::new(40_905);
    let s = common::own_again(&m);
    let op1 = s.key.kid();
    let from = m.nodes["n3"].key.kid();
    let to = m.nodes["n2"].key.kid();
    let dir = tempfile::tempdir().unwrap();
    let nt = NodeTrust::open(dir.path(), m.trust(&["n1", "n2", "n3", "n4"])).unwrap();
    let _now = clock(&nt, T0);
    for x in &s.stmts {
        nt.insert(x.clone()).unwrap();
    }
    assert_eq!(
        nt.insert_own(s.honest.clone()).unwrap(),
        vec![s.honest.oid()]
    );
    assert_eq!(nt.own_revocations(), vec![s.honest.oid()]);
    for r in std::iter::once(&s.low).chain(&s.heads) {
        assert!(
            nt.insert_from(r.clone(), Source::Peer(from))
                .unwrap()
                .contains(&r.oid())
        );
    }
    assert!(!nt.contains(&s.honest.oid()), "deleted from the trust set");
    assert_eq!(nt.own_revocations(), vec![s.honest.oid()], "but kept aside");
    // A peer's copy is refused, as on every node.
    assert!(nt.insert_from(s.honest.clone(), Source::Peer(to)).is_err());
    let _ = nt.sweep().unwrap();
    // A restart keeps it aside.
    drop(nt);
    let nt = NodeTrust::open(dir.path(), m.trust(&["n1", "n2", "n3", "n4"])).unwrap();
    let _now = clock(&nt, T0);
    assert!(!nt.contains(&s.honest.oid()));
    assert_eq!(nt.own_revocations(), vec![s.honest.oid()]);
    let _ = nt.sweep().unwrap();
    let stored = nt.insert_from(s.lower.clone(), Source::Peer(from)).unwrap();
    assert!(stored.contains(&s.lower.oid()));
    assert!(nt.contains(&s.honest.oid()), "stored again");
    assert!(
        nt.deciding_revocations((op1, op1))
            .contains(&s.honest.oid())
    );
    let again = nt.sweep().unwrap();
    assert!(
        again.contains(&s.honest.oid()),
        "handed on to go: {again:?}"
    );
    let (paced, _) = nt.paced_revocations(&again);
    assert_eq!(paced, vec![(s.honest.oid(), (op1, op1))]);
    for peer in [from, to] {
        let (send, owed) = nt.revocations_to_send(peer, false, &paced);
        assert!(owed.is_empty());
        assert!(send[0].2.contains(&s.honest.oid()), "{send:?}");
    }
}

/// Row 40 (e): the thief's lower Revocation may reach the node's trust set
/// behind the store's back, as when the authenticator absorbs a joiner's
/// bundle (§6.7 step 5). The sweep that writes it to disk, or a prune
/// that writes it first, then looks at what was kept aside too, and the
/// honest one goes again as when a peer sends the lower one.
#[test]
fn an_own_revocation_decides_again_after_the_authenticator_stores() {
    for via_prune in [false, true] {
        let m = Mesh::new(40_908);
        let s = common::own_again(&m);
        let from = m.nodes["n3"].key.kid();
        let (_d, nt) = open(&m);
        let _now = clock(&nt, T0);
        for x in &s.stmts {
            nt.insert(x.clone()).unwrap();
        }
        nt.insert_own(s.honest.clone()).unwrap();
        for r in std::iter::once(&s.low).chain(&s.heads) {
            nt.insert_from(r.clone(), Source::Peer(from)).unwrap();
        }
        assert!(!nt.contains(&s.honest.oid()), "deleted from the trust set");
        let _ = nt.sweep().unwrap();
        let absorbed = nt.set().write().unwrap().absorb(vec![s.lower.clone()]);
        assert!(absorbed.contains(&s.lower.oid()), "{absorbed:?}");
        assert!(!nt.contains(&s.honest.oid()));
        if via_prune {
            let _ = nt.prune(T0).unwrap();
            assert!(nt.contains(&s.honest.oid()), "stored again by the prune");
        }
        let again = nt.sweep().unwrap();
        assert!(nt.contains(&s.honest.oid()), "stored again");
        assert!(
            again.contains(&s.lower.oid()) && again.contains(&s.honest.oid()),
            "handed on to go: {again:?}"
        );
    }
}

/// Row 40 (e): the operator's tool revokes its key while a link of its
/// chain is missing, so its Revocation is held but open, and decides
/// nothing. The authenticator then stores the link behind the store's
/// back, and a prune that deletes nothing writes it: the prune looks at
/// what was kept aside too, and the Revocation, now deciding, is handed on
/// by the next sweep, which has nothing new to write itself.
#[test]
fn an_own_revocation_decides_after_a_prune_that_deletes_nothing() {
    let m = Mesh::new(40_908);
    let s = common::own_again(&m);
    let op1 = s.key.kid();
    let (_d, nt) = open(&m);
    let _now = clock(&nt, T0);
    let gap = &s.trunk[2];
    for x in s.stmts.iter().filter(|x| x.oid() != gap.oid()) {
        nt.insert(x.clone()).unwrap();
    }
    nt.insert_own(s.honest.clone()).unwrap();
    assert_eq!(nt.deciding_and_open((op1, op1)).1, vec![s.honest.oid()]);
    let _ = nt.sweep().unwrap();
    let absorbed = nt.set().write().unwrap().absorb(vec![gap.clone()]);
    assert!(absorbed.contains(&gap.oid()), "{absorbed:?}");
    assert_eq!(nt.prune(T0).unwrap(), 0);
    let again = nt.sweep().unwrap();
    assert!(
        again.contains(&s.honest.oid()),
        "handed on to go: {again:?}"
    );
}

/// Row 40 (e): only the operator's own tool, through
/// [`NodeTrust::insert_own`], keeps a Revocation aside, and only an
/// operator key's Revocation of itself: what a peer sends, what the node
/// stores as its own otherwise (a reload of its log), another kind of
/// Revocation, and a second of the same key are not.
#[test]
fn only_the_tools_own_revocation_of_its_key_is_kept_aside() {
    let m = Mesh::new(40_906);
    let s = common::own_again(&m);
    let from = m.nodes["n3"].key.kid();
    let (_d, nt) = open(&m);
    let _now = clock(&nt, T0);
    for x in &s.stmts {
        nt.insert(x.clone()).unwrap();
    }
    nt.insert_from(s.low.clone(), Source::Peer(from)).unwrap();
    nt.insert(s.heads[0].clone()).unwrap();
    assert!(nt.own_revocations().is_empty());
    let k2 = SigningKey::from_seed(&m.nodes["n2"].key.to_seed());
    nt.insert_own(self_revocation(&k2, &m, T0)).unwrap();
    assert!(nt.own_revocations().is_empty(), "a node key's");
    nt.insert_own(s.heads[1].clone()).unwrap();
    assert_eq!(nt.own_revocations(), vec![s.heads[1].oid()]);
    nt.insert_own(s.honest.clone()).unwrap();
    assert_eq!(nt.own_revocations(), vec![s.heads[1].oid()], "one per key");
}

/// Row 40 (e): the operator's tool revokes its key only after the thief's
/// lowest and heads are held, so the node stores its Revocation (its own
/// tools' objects are stored without a sweep) but it decides nothing, and
/// no turn of the group carries it. Once the thief's lower one comes it
/// decides, though the node never deleted it: the node hands it on to go
/// to every Ready peer, the one the lower one came from included. In a
/// turn it goes after the thief's Revocations, so a peer takes the lower
/// one first and then the honest one, which decides there too.
#[test]
fn an_own_revocation_held_that_starts_to_decide_goes_again_after_the_rest() {
    // A mesh in which the honest one sorts before the lower one by `oid`,
    // so a turn in `oid` order would carry it first.
    let (m, s) = (40_907..)
        .map(|seed| {
            let m = Mesh::new(seed);
            let s = common::own_again(&m);
            (m, s)
        })
        .find(|(_, s)| s.honest.oid() < s.lower.oid())
        .unwrap();
    let op1 = s.key.kid();
    let from = m.nodes["n3"].key.kid();
    let (_d, nt) = open(&m);
    let _now = clock(&nt, T0);
    for x in &s.stmts {
        nt.insert(x.clone()).unwrap();
    }
    for r in std::iter::once(&s.low).chain(&s.heads) {
        nt.insert_from(r.clone(), Source::Peer(from)).unwrap();
    }
    nt.insert_own(s.honest.clone()).unwrap();
    assert!(nt.contains(&s.honest.oid()));
    let (each, open) = nt.deciding_and_open((op1, op1));
    assert!(!each.contains(&s.honest.oid()) && !open.contains(&s.honest.oid()));
    let _ = nt.sweep().unwrap();
    let stored = nt.insert_from(s.lower.clone(), Source::Peer(from)).unwrap();
    assert!(stored.contains(&s.lower.oid()));
    assert!(nt.contains(&s.honest.oid()), "never deleted");
    let again = nt.sweep().unwrap();
    assert_eq!(again, vec![s.honest.oid()], "handed on to go to every peer");
    let (paced, _) = nt.paced_revocations(&again);
    let (send, _) = nt.revocations_to_send(from, false, &paced);
    let turn = &send[0].2;
    assert!(turn.contains(&s.lower.oid()));
    assert_eq!(
        turn.last(),
        Some(&s.honest.oid()),
        "last in the turn: {turn:?}"
    );
    // Open ones, which cut nothing and of which a thief may sign many, go
    // after it.
    let heads: Vec<Oid> = s.heads.iter().map(SignedObject::oid).collect();
    let n2 = m.nodes["n2"].key.kid();
    let t = nt.group_turn(n2, (op1, op1), vec![s.honest.oid(), s.lower.oid()], heads);
    assert_eq!(t[..2], [s.lower.oid(), s.honest.oid()], "{t:?}");
    // A peer that held the thief's lowest and heads takes the turn in
    // that order, and holds the honest one after it.
    let dir2 = tempfile::tempdir().unwrap();
    let peer = NodeTrust::open(dir2.path(), m.trust(&["n1", "n2", "n3", "n4"])).unwrap();
    let _now2 = clock(&peer, T0);
    for x in &s.stmts {
        peer.insert(x.clone()).unwrap();
    }
    for r in std::iter::once(&s.low).chain(&s.heads) {
        peer.insert_from(r.clone(), Source::Peer(from)).unwrap();
    }
    let me = m.nodes["n1"].key.kid();
    for b in nt.encoded(turn) {
        let _ = peer.insert_bytes(&b, Source::Peer(me));
    }
    assert!(peer.contains(&s.honest.oid()));
    assert!(
        peer.deciding_revocations((op1, op1))
            .contains(&s.honest.oid())
    );
}

/// Row 40 (e): a node under a first sync's hold (kit key 9) whose
/// authenticator absorbed the thief's lower Revocation writes it to disk
/// when the hold ends ([`NodeTrust::end_hold_after_sync`]). That write
/// looks at what was kept aside too, so the honest one is stored again and
/// handed on by the next sweep, which finds nothing new to write itself.
#[test]
fn an_own_revocation_decides_again_when_the_holds_end_writes_the_lower_one() {
    let m = Mesh::new(40_908);
    let s = common::own_again(&m);
    let from = m.nodes["n3"].key.kid();
    let dir = tempfile::tempdir().unwrap();
    let mut start = m.trust(&["n1", "n2", "n3", "n4"]);
    start.hold_withheld(&[m.nodes["n4"].key.kid()]);
    let nt = NodeTrust::open(dir.path(), start).unwrap();
    let _now = clock(&nt, T0);
    for x in &s.stmts {
        nt.insert(x.clone()).unwrap();
    }
    nt.insert_own(s.honest.clone()).unwrap();
    for r in std::iter::once(&s.low).chain(&s.heads) {
        nt.insert_from(r.clone(), Source::Peer(from)).unwrap();
    }
    assert!(!nt.contains(&s.honest.oid()), "deleted from the trust set");
    let _ = nt.sweep().unwrap();
    let absorbed = nt.set().write().unwrap().absorb(vec![s.lower.clone()]);
    assert!(absorbed.contains(&s.lower.oid()), "{absorbed:?}");
    assert!(!nt.withheld().is_empty(), "a hold is on");
    nt.end_hold_after_sync(&[]).unwrap();
    assert!(nt.contains(&s.honest.oid()), "stored again");
    let again = nt.sweep().unwrap();
    assert!(
        again.contains(&s.lower.oid()) && again.contains(&s.honest.oid()),
        "handed on to go: {again:?}"
    );
}

/// Row 40 (e): an own Revocation held all along that starts to decide is
/// written to the log again, after the thief's lower one: a peer that was
/// not Ready for the push, and had pulled it before (its bookmark past the
/// old row), pulls it with StateDelta when it next syncs, after a restart
/// too. Handed on once, it is not handed on again at each later store.
#[test]
fn an_own_revocation_that_starts_to_decide_gets_a_new_log_row_and_goes_once() {
    let m = Mesh::new(40_907);
    let s = common::own_again(&m);
    let from = m.nodes["n3"].key.kid();
    let dir = tempfile::tempdir().unwrap();
    let nt = NodeTrust::open(dir.path(), m.trust(&["n1", "n2", "n3", "n4"])).unwrap();
    let _now = clock(&nt, T0);
    for x in &s.stmts {
        nt.insert(x.clone()).unwrap();
    }
    for r in std::iter::once(&s.low).chain(&s.heads) {
        nt.insert_from(r.clone(), Source::Peer(from)).unwrap();
    }
    nt.insert_own(s.honest.clone()).unwrap();
    let _ = nt.sweep().unwrap();
    // A peer pulled everything, the honest one's first row included.
    let pulled = nt.delta(None, class::ALL, usize::MAX);
    assert!(pulled.objects.contains(&s.honest.encode()));
    nt.insert_from(s.lower.clone(), Source::Peer(from)).unwrap();
    assert_eq!(nt.sweep().unwrap(), vec![s.honest.oid()]);
    let since = |nt: &NodeTrust| nt.delta(Some(pulled.upto), class::ALL, usize::MAX).objects;
    assert_eq!(
        since(&nt),
        vec![s.lower.encode(), s.honest.encode()],
        "the lower one, then the honest one again"
    );
    // Not handed on again when another Revocation is stored.
    let k2 = SigningKey::from_seed(&m.nodes["n2"].key.to_seed());
    nt.insert_from(self_revocation(&k2, &m, T0), Source::Peer(from))
        .unwrap();
    let later = nt.sweep().unwrap();
    assert!(!later.contains(&s.honest.oid()), "{later:?}");
    // A restart keeps the rows in that order.
    drop(nt);
    let nt = NodeTrust::open(dir.path(), m.trust(&["n1", "n2", "n3", "n4"])).unwrap();
    let rows = since(&nt);
    let at = |o: &SignedObject| rows.iter().position(|b| *b == o.encode());
    let (lower, honest) = (at(&s.lower), at(&s.honest));
    assert!(lower.is_some() && lower < honest, "{lower:?} {honest:?}");
    assert!(nt.contains(&s.honest.oid()));
}

/// Row 40 (e): at most [`MAX_OWN_REVOCATIONS`] are kept aside, one per
/// operator key; past that a tool's Revocation of its key is stored as
/// any other.
#[test]
fn own_revocations_kept_aside_are_bounded() {
    let mut m = Mesh::new(40_909);
    let (_d, nt) = open(&m);
    let _now = clock(&nt, T0);
    let mut revs = Vec::new();
    for i in 0..=MAX_OWN_REVOCATIONS {
        let key = SigningKey::generate(&mut m.rng);
        let root = m.root.signer(&[2, 3, 4]).unwrap();
        let cert = mint::operator_cert(
            &root,
            &mut m.root_chain,
            m.mesh,
            &key,
            &format!("extra{i}"),
            rights::SPONSOR,
            (T0 - 30 * DAY, T0 + 700 * DAY),
            hlc(T0 - 20 * DAY),
        )
        .unwrap();
        nt.insert(cert).unwrap();
        let mut chain = Chain::new();
        let good = mint::pending_admission(
            &key,
            &mut chain,
            m.mesh,
            &m.nodes["n1"].cert,
            T0 + 7 * DAY,
            "sponsored",
            hlc(T0 - DAY),
        )
        .unwrap();
        nt.insert(good.clone()).unwrap();
        let rev = mint::revoke_chained(
            &key,
            &mut chain,
            m.mesh,
            Revocation {
                subject: key.kid(),
                subject_kind: revoke::OPERATOR,
                reason: revoke::COMPROMISE,
                effective: T0,
                last_good: Some(good.oid()),
                evidence: vec![],
            },
            hlc(T0),
        )
        .unwrap();
        revs.push(rev.oid());
        assert_eq!(nt.insert_own(rev).unwrap(), vec![revs[i]]);
    }
    let kept = nt.own_revocations();
    assert_eq!(kept.len(), MAX_OWN_REVOCATIONS);
    assert!(!kept.contains(&revs[MAX_OWN_REVOCATIONS]), "the last one");
    assert!(
        nt.contains(&revs[MAX_OWN_REVOCATIONS]),
        "stored all the same"
    );
}

/// Row 40 (e): a row kept aside that a damaged or edited `trust.db` gives
/// another signer is left out on start, and a `last_good` that is not the
/// statement the Revocation names is dropped (and the right one noted
/// again once held).
#[test]
fn a_kept_aside_row_that_does_not_match_its_revocation_is_not_trusted() {
    let m = Mesh::new(40_910);
    let s = common::own_again(&m);
    let dir = tempfile::tempdir().unwrap();
    let reopen = || NodeTrust::open(dir.path(), m.trust(&["n1", "n2", "n3", "n4"])).unwrap();
    let nt = reopen();
    let _now = clock(&nt, T0);
    for x in &s.stmts {
        nt.insert(x.clone()).unwrap();
    }
    nt.insert_own(s.honest.clone()).unwrap();
    let good = s.trunk[5].oid();
    assert_eq!(nt.own_last_good(&s.honest.oid()), Some(good));
    drop(nt);
    let db = || rusqlite::Connection::open(dir.path().join("trust.db")).unwrap();
    // Another statement of the key as its `last_good`.
    db().execute(
        "UPDATE own_revocations SET last_good = ?1",
        [s.trunk[4].encode()],
    )
    .unwrap();
    let nt = reopen();
    assert_eq!(nt.own_revocations(), vec![s.honest.oid()]);
    assert_eq!(nt.own_last_good(&s.honest.oid()), Some(good), "noted again");
    drop(nt);
    // Another key as its signer.
    db().execute(
        "UPDATE own_revocations SET signer = ?1",
        [m.ops["op2"].key.kid().0.to_vec()],
    )
    .unwrap();
    let nt = reopen();
    assert!(nt.own_revocations().is_empty());
    // The row is gone, so the tool's Revocation is kept aside again.
    nt.insert_own(s.honest.clone()).unwrap();
    assert_eq!(nt.own_revocations(), vec![s.honest.oid()]);
    drop(nt);
    // A Revocation of another kind: a node key's of itself.
    let k2 = SigningKey::from_seed(&m.nodes["n2"].key.to_seed());
    let other = self_revocation(&k2, &m, T0);
    db().execute(
        "UPDATE own_revocations SET oid = ?1, signer = ?2, bytes = ?3, last_good = NULL",
        rusqlite::params![other.oid().0.to_vec(), k2.kid().0.to_vec(), other.encode()],
    )
    .unwrap();
    let nt = reopen();
    assert!(nt.own_revocations().is_empty());
}

/// §9.4, row 40 (d): an open Revocation a push did not get through to a
/// peer is no longer counted as sent to it ([`NodeTrust::unsend_open`]),
/// so the group's next turn carries it again; to that peer alone. The
/// thief of op4's key signs the lowest, then a head whose first link it
/// never sends.
#[test]
fn an_open_revocation_a_push_did_not_get_through_goes_again() {
    let m = Mesh::new(40_905);
    let (_d, nt) = open(&m);
    let _now = clock(&nt, T0 + DAY);
    let to = m.nodes["n1"].key.kid();
    let other = m.nodes["n2"].key.kid();
    let from = m.nodes["n3"].key.kid();
    let o4 = &m.ops["op4"];
    let op4 = o4.key.kid();
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let pending = |chain: &mut mint::Chain, at: u64| {
        mint::pending_admission(
            &key,
            chain,
            m.mesh,
            &m.nodes["n1"].cert,
            T0 + 7 * DAY,
            "p",
            hlc(at),
        )
        .unwrap()
    };
    let own_rev = |chain: &mut mint::Chain, lg, at: u64| {
        mint::revoke_chained(
            &key,
            chain,
            m.mesh,
            Revocation {
                subject: op4,
                subject_kind: revoke::OPERATOR,
                reason: revoke::COMPROMISE,
                effective: T0,
                last_good: Some(lg),
                evidence: vec![],
            },
            hlc(at),
        )
        .unwrap()
    };
    let group = (op4, op4);
    let mut lc = o4.chain.clone();
    let p = pending(&mut lc, T0 + 1);
    let low = own_rev(&mut lc, p.oid(), T0 + 2);
    nt.insert(p).unwrap();
    nt.insert_from(low.clone(), Source::Peer(from)).unwrap();
    let mut c = o4.chain.clone();
    let _unsent = pending(&mut c, T0 + 10);
    let top = pending(&mut c, T0 + 11);
    let head = own_rev(&mut c, top.oid(), T0 + 12);
    nt.insert(top).unwrap();
    nt.insert_from(head.clone(), Source::Peer(from)).unwrap();
    assert_eq!(
        nt.deciding_and_open(group),
        (vec![low.oid()], vec![head.oid()])
    );
    let turn = |peer| {
        let (send, owed) = nt.revocations_to_send(peer, false, &[(low.oid(), group)]);
        assert!(owed.is_empty());
        send[0].2.clone()
    };
    let both = vec![low.oid(), head.oid()];
    assert_eq!(turn(to), both);
    assert_eq!(turn(other), both);
    assert_eq!(turn(to), vec![low.oid()], "the head counts as sent");
    // The push to `to` that carried them got no answer.
    nt.unsend_open(to, &[(group, low.oid()), (group, head.oid())]);
    assert_eq!(turn(to), both, "the head goes again");
    assert_eq!(turn(other), vec![low.oid()], "not to another peer");
}
