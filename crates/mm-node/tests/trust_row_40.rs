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
use mm_admission::mint;
use mm_admission::object::{Revocation, SignedObject, revoke};
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{ClockState, Source};
use mm_node::trust::{NodeTrust, PEER_RECORD_BURST, PEER_RECORD_SLOW_INTERVAL_MS};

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
