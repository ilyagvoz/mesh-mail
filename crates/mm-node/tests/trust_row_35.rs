//! Design v1.4 row 35 in the node's trust store: the junk budget per peer
//! (§9.4, (f)), the pace of PeerRecords on every link (§7.1, (c)), the
//! pruner over every class (§9.1), Endorsement subjects fetched and stored
//! as asked for ((a)), and the waiting rows bounded per sender as the set
//! bounds them. With a node a day ahead (§19.3 step 7) nothing honest
//! counts as junk.

use crate::{common, trust_common};

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::{DAY, Mesh, T0, hlc};
use mm_admission::cbor::Value;
use mm_admission::ids::{Kid, Oid};
use mm_admission::mint::{self, Chain};
use mm_admission::object::{PeerAddr, PeerRecord, Revocation, SignedObject, revoke};
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{
    ClockState, LinkKind, MAX_PENDING_PER_PEER, MAX_PENDING_REVOCATIONS_PER_PEER, MissingLink,
    Sender, Source,
};
use mm_node::trust::{
    CUT_OFF_MS, MAX_ALERT_KEYS_PER_GROUP, MAX_ALERT_LINKS_PER_KEY, MAX_ALERT_WARNINGS, MAX_GET_IDS,
    NodeTrust, PEER_JUNK_BUDGET, PEER_RECORD_BURST, PEER_RECORD_SLOW_INTERVAL_MS, TrustAlerts,
};

/// A clock the test moves.
fn clock(nt: &NodeTrust, at: u64, state: ClockState) -> Arc<AtomicU64> {
    let now = Arc::new(AtomicU64::new(at));
    let c = now.clone();
    nt.set_clock(Arc::new(move || (c.load(Ordering::SeqCst), state)));
    now
}

fn open(m: &Mesh) -> (tempfile::TempDir, NodeTrust) {
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), m.trust(&["n1", "n2", "n3", "n4"])).unwrap();
    (dir, nt)
}

fn link(fill: u8) -> Value {
    Value::map([
        (0, Value::bytes(vec![fill; 32])),
        (1, Value::Bool(true)),
        (2, Value::Uint(80)),
        (3, Value::Uint(5)),
        (4, Value::Uint(9600)),
        (5, Value::Uint(990)),
        (6, Value::Uint(30)),
        (7, Value::Uint(T0)),
        (8, Value::bytes(vec![0; 50])),
    ])
}

/// A PeerRecord of `k`'s node at the largest counts (about 4.4 KB), or a
/// small one.
fn record(k: &SigningKey, m: &Mesh, seq: u64, large: bool, at: u64) -> SignedObject {
    let (addrs, links, sw) = if large { (16, 32, 64) } else { (1, 1, 4) };
    mint::peer_record(
        k,
        m.mesh,
        PeerRecord {
            seq,
            addrs: (0..addrs)
                .map(|i| PeerAddr {
                    ip: vec![0x20 + i as u8; 16],
                    port: 47700,
                    kind: 2,
                })
                .collect(),
            links: (0..links).map(|i| link(i as u8)).collect(),
            queue: None,
            time: None,
            disc_epoch: 1,
            sw: "m".repeat(sw),
            elog: None,
        },
        hlc(at),
    )
    .unwrap()
}

/// Bytes that are no object at all.
fn garbage(i: u32) -> Vec<u8> {
    let mut b = vec![0xff; 1000];
    b[..4].copy_from_slice(&i.to_be_bytes());
    b
}

/// A valid object whose signature no longer verifies.
fn bad_signature(m: &Mesh, seq: u64) -> SignedObject {
    let o = record(&m.nodes["n1"].key, m, 10_000 + seq, false, T0);
    let mut sig = [0u8; 64];
    sig[0] = seq as u8;
    SignedObject::from_parts(o.object_type(), o.body().to_vec(), sig)
}

// ---------------------------------------------------------------------------
// The junk budget (§9.4, row 35 (f)).
// ---------------------------------------------------------------------------

/// Objects refused on their content alone count against the peer that
/// sent them; past 64 KiB within the hour it is cut off for 10 min and
/// reported, and the other peers are not.
#[test]
fn junk_past_the_budget_cuts_the_peer_off_for_ten_minutes() {
    let m = Mesh::new(35_901);
    let (_d, nt) = open(&m);
    let now = clock(&nt, T0, ClockState::Synced);
    let p = m.nodes["n1"].key.kid();
    let q = m.nodes["n2"].key.kid();
    let n = (PEER_JUNK_BUDGET / 1000) as u32;
    for i in 0..n {
        assert!(nt.insert_bytes(&garbage(i), Source::Peer(p)).is_err());
    }
    assert!(!nt.cut_off(&p), "{n} KB is within the budget");
    // A bad signature counts too, and passes it.
    for s in 0..20 {
        assert!(
            nt.insert_from(bad_signature(&m, s), Source::Peer(p))
                .is_err()
        );
    }
    assert!(nt.cut_off(&p));
    assert_eq!(nt.alerts().cut_off, vec![p]);
    assert!(!nt.cut_off(&q));
    // An answer it gave when asked counts alike.
    for i in 0..n + 2 {
        let _ = nt.insert_bytes(&garbage(i), Source::Asked(q));
    }
    assert!(nt.cut_off(&q));
    // Ten minutes on it is no longer refused.
    now.store(T0 + CUT_OFF_MS, Ordering::SeqCst);
    assert!(!nt.cut_off(&p));
    assert!(nt.alerts().cut_off.is_empty());
}

/// Sends `n` junk NodeCerts under fresh operator keys from `from`, each
/// after an Endorsement of it signed by a made-up key.
fn fake_endorsed_junk(m: &mut Mesh, nt: &NodeTrust, from: Kid, n: u64, at: u64) {
    for i in 0..n {
        let o = SigningKey::generate(&mut m.rng);
        let k = SigningKey::generate(&mut m.rng);
        let req = mint::join_request(&k, &m.mesh, &o.kid(), "junk", &mut m.rng);
        let c = mint::node_cert(
            &o,
            &mut Chain::new(),
            m.mesh,
            &req,
            "junk",
            3,
            (T0, T0 + 300 * DAY),
            None,
            hlc(at + i),
        )
        .unwrap();
        let f = SigningKey::generate(&mut m.rng);
        let e = mint::endorse(&f, &mut Chain::new(), m.mesh, &c, 3, hlc(at + i) + 1).unwrap();
        let _ = nt.insert_from(e, Source::Peer(from));
        let _ = nt.insert_from(c, Source::Peer(from));
    }
}

/// A peer that sends junk NodeCerts, each with an Endorsement signed by a
/// made-up key, is cut off once its overflow's charges pass the budget,
/// though the pruner rebuilt the set in between; the other peers are not
/// (row 35 (f)). Without the charges' carry over, the 200 pairs after the
/// rebuild charge about 40 KB, within the budget.
#[test]
fn junk_with_endorsements_under_made_up_keys_cuts_the_peer_off() {
    let mut m = Mesh::new(35_910);
    let (_d, nt) = open(&m);
    let _now = clock(&nt, T0 + DAY, ClockState::Synced);
    let p = m.nodes["n4"].key.kid();
    let q = m.nodes["n1"].key.kid();
    // Something for the pruner to delete, so it rebuilds the set.
    let keys = mint::node_keys(
        &m.nodes["n1"].key,
        m.mesh,
        5,
        [5; 32],
        (T0 + 10 * DAY, T0 + 40 * DAY),
        hlc(T0),
    )
    .unwrap();
    nt.insert(keys).unwrap();
    fake_endorsed_junk(&mut m, &nt, p, 250, T0);
    assert!(!nt.cut_off(&p), "its charges still wait");
    assert!(nt.prune(T0 + 100 * DAY).unwrap() > 0);
    fake_endorsed_junk(&mut m, &nt, p, 200, T0 + 1000);
    assert!(nt.cut_off(&p));
    assert_eq!(nt.alerts().cut_off, vec![p]);
    assert!(!nt.cut_off(&q));
}

/// The budget counts over an hour: the same junk spread over more than an
/// hour never cuts a peer off.
#[test]
fn junk_counts_over_an_hour() {
    let m = Mesh::new(35_902);
    let (_d, nt) = open(&m);
    let now = clock(&nt, T0, ClockState::Synced);
    let p = m.nodes["n1"].key.kid();
    for i in 0..200u32 {
        now.store(T0 + u64::from(i) * 60_000, Ordering::SeqCst);
        let _ = nt.insert_bytes(&garbage(i), Source::Peer(p));
    }
    assert!(!nt.cut_off(&p));
}

/// A refusal that reads τ or what the receiver holds never counts: NodeKeys
/// dead at τ, NodeKeys out of spacing, stale PeerRecords, duplicates.
#[test]
fn refusals_that_read_the_clock_or_the_store_never_count() {
    let m = Mesh::new(35_903);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let p = m.nodes["n1"].key.kid();
    let k = &m.nodes["n1"].key;
    // Dead NodeKeys, 400 of them (about 110 KB).
    for e in 0..400u64 {
        let dead = mint::node_keys(
            k,
            m.mesh,
            1000 + e,
            [e as u8; 32],
            (T0 - 90 * DAY, T0 - 60 * DAY),
            hlc(T0),
        )
        .unwrap();
        assert!(nt.insert_from(dead, Source::Peer(p)).is_err());
    }
    // A stale PeerRecord, again and again, and a duplicate.
    let newer = record(k, &m, 50, true, T0);
    nt.insert_from(newer.clone(), Source::Peer(p)).unwrap();
    for _ in 0..40 {
        assert!(
            nt.insert_from(record(k, &m, 10, true, T0), Source::Peer(p))
                .unwrap()
                .is_empty()
        );
        assert!(
            nt.insert_from(newer.clone(), Source::Peer(p))
                .unwrap()
                .is_empty()
        );
    }
    assert!(!nt.cut_off(&p));
}

/// §19.3 step 7: N3's clock a day ahead. N3 takes in what the others
/// send, and they take in N3's own records dated a day ahead, with nothing
/// counted as junk either way.
#[test]
fn a_node_a_day_ahead_counts_no_honest_peer_as_junk() {
    let m = Mesh::new(35_904);
    let n1 = m.nodes["n1"].key.kid();
    let n3 = m.nodes["n3"].key.kid();
    // N3, a day ahead and loose: the others' NodeKeys and records.
    let dir = trust_common::tempdir();
    let ahead = NodeTrust::open(dir.path(), m.genesis_trust()).unwrap();
    clock(
        &ahead,
        T0 + DAY,
        ClockState::Loose {
            half_width_ms: 3_600_000,
        },
    );
    for o in m.trust(&["n1", "n2", "n4"]).stored_objects() {
        let _ = ahead.insert_from(o.clone(), Source::Peer(n1));
    }
    let r1 = record(&m.nodes["n1"].key, &m, 1_000, true, T0);
    assert!(!ahead.insert_from(r1, Source::Peer(n1)).unwrap().is_empty());
    assert!(!ahead.cut_off(&n1));
    // N1 at T0: N3's record and NodeKeys dated a day ahead.
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let k3 = &m.nodes["n3"].key;
    for seq in 1..=4 {
        let r = record(k3, &m, 1_000 + seq, true, T0 + DAY);
        assert!(!nt.insert_from(r, Source::Peer(n3)).unwrap().is_empty());
    }
    let keys = mint::node_keys(
        k3,
        m.mesh,
        77,
        [7; 32],
        (T0 + DAY, T0 + 31 * DAY),
        hlc(T0 + DAY),
    )
    .unwrap();
    assert!(!nt.insert_from(keys, Source::Peer(n3)).unwrap().is_empty());
    assert!(!nt.cut_off(&n3));
    assert!(nt.alerts().cut_off.is_empty());
}

/// A peer's own PeerRecords beyond `peer_record_pace` count against it:
/// four at once, then one a minute are free; past that each counts, and
/// at the largest size about 15 put it past the budget. The same records
/// forwarded by another peer never count.
#[test]
fn own_peer_records_beyond_the_pace_count_against_their_sender() {
    let m = Mesh::new(35_905);
    let k = &m.nodes["n1"].key;
    let p = k.kid();
    let q = m.nodes["n2"].key.kid();
    let records: Vec<SignedObject> = (1..=40)
        .map(|s| record(k, &m, 1_000 + s, true, T0))
        .collect();
    let len = records[0].encode().len() as u64;
    assert!((4_000..=4_608).contains(&len), "{len}");
    // Forwarded by q at once: free.
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    for r in &records {
        assert!(
            !nt.insert_from(r.clone(), Source::Peer(q))
                .unwrap()
                .is_empty()
        );
    }
    assert!(!nt.cut_off(&q));
    // From p itself, a minute apart: free.
    let (_d, nt) = open(&m);
    let now = clock(&nt, T0, ClockState::Synced);
    for (i, r) in records.iter().enumerate() {
        now.store(T0 + i as u64 * 60_000, Ordering::SeqCst);
        nt.insert_from(r.clone(), Source::Peer(p)).unwrap();
    }
    assert!(!nt.cut_off(&p));
    // From p at once: four free, then each counts.
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let free = PEER_RECORD_BURST as usize;
    let over = (PEER_JUNK_BUDGET / len) as usize;
    for r in &records[..free + over] {
        nt.insert_from(r.clone(), Source::Peer(p)).unwrap();
    }
    assert!(!nt.cut_off(&p), "{over} beyond the pace fit the budget");
    // Sent again, or older ones, they count for nothing: duplicates and
    // stale records read what this node holds.
    for r in &records[..free + over] {
        assert!(
            nt.insert_from(r.clone(), Source::Peer(p))
                .unwrap()
                .is_empty()
        );
    }
    assert!(!nt.cut_off(&p));
    nt.insert_from(records[free + over].clone(), Source::Peer(p))
        .unwrap();
    assert!(nt.cut_off(&p));
}

// ---------------------------------------------------------------------------
// The pace of PeerRecords this node sends (§7.1, row 35 (c)).
// ---------------------------------------------------------------------------

/// Four at once per origin and peer, then one per `peer_record_min_interval`
/// (60 s) on L and W links, one per 5 min on C and S links; each origin
/// and each peer has its own.
#[test]
fn records_go_to_each_peer_at_the_pace() {
    let m = Mesh::new(35_906);
    let (_d, nt) = open(&m);
    let now = clock(&nt, T0, ClockState::Synced);
    let to = m.nodes["n2"].key.kid();
    let other = m.nodes["n3"].key.kid();
    let origin = m.nodes["n1"].key.kid();
    for _ in 0..PEER_RECORD_BURST {
        assert!(nt.pace_record(to, origin, false));
    }
    assert!(!nt.pace_record(to, origin, false));
    assert!(nt.pace_record(other, origin, false), "another peer");
    assert!(nt.pace_record(to, other, false), "another origin");
    now.store(T0 + 59_999, Ordering::SeqCst);
    assert!(!nt.pace_record(to, origin, false));
    now.store(T0 + 60_000, Ordering::SeqCst);
    assert!(nt.pace_record(to, origin, false));
    assert!(!nt.pace_record(to, origin, false));
    // On a C or S link.
    let slow = m.nodes["n4"].key.kid();
    for _ in 0..PEER_RECORD_BURST {
        assert!(nt.pace_record(slow, origin, true));
    }
    now.store(T0 + 60_000 + 60_000, Ordering::SeqCst);
    assert!(!nt.pace_record(slow, origin, true));
    now.store(T0 + 60_000 + PEER_RECORD_SLOW_INTERVAL_MS, Ordering::SeqCst);
    assert!(nt.pace_record(slow, origin, true));
    // What the pace held back goes as the newest held.
    let r = record(&m.nodes["n1"].key, &m, 9, false, T0);
    nt.insert(r.clone()).unwrap();
    assert_eq!(nt.peer_record_of(&origin), Some(r.oid()));
}

/// Two PeerRecords of one origin arriving at once (row 35 (c), "always the
/// newest it holds"): a send picked for the first after the second was
/// stored goes as the second, and clears what was owed of that origin.
#[test]
fn a_record_superseded_before_the_send_goes_as_the_newest() {
    let m = Mesh::new(35_915);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let to = m.nodes["n2"].key.kid();
    let origin = m.nodes["n1"].key.kid();
    let k = &m.nodes["n1"].key;
    let r1 = record(k, &m, 101, false, T0);
    let r2 = record(k, &m, 102, false, T0 + 1);
    assert_eq!(
        nt.insert_from(r1.clone(), Source::Peer(to)).unwrap(),
        vec![r1.oid()]
    );
    // The batch to send is built with r1; r2 is stored before it goes.
    let records = vec![(r1.oid(), origin)];
    nt.insert_from(r2.clone(), Source::Peer(m.nodes["n3"].key.kid()))
        .unwrap();
    assert!(!nt.contains(&r1.oid()));
    let (send, owed) = nt.records_to_send(to, false, &records);
    assert_eq!(send, vec![(r2.oid(), origin)]);
    assert!(owed.is_empty());
    let oids: Vec<Oid> = send.iter().map(|(o, _)| *o).collect();
    assert_eq!(nt.encoded(&oids), vec![r2.encode()]);
    let mut backlog = std::collections::BTreeSet::from([origin]);
    nt.settle_owed(&send, owed, &mut backlog);
    assert!(backlog.is_empty(), "the newest went out: nothing owed");
}

/// A record superseded after its send was picked, before it was encoded,
/// leaves its origin owed, so the backlog sends the newest (row 35 (c));
/// what the pace held back is owed too.
#[test]
fn a_record_superseded_after_the_send_was_picked_stays_owed() {
    let m = Mesh::new(35_916);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let to = m.nodes["n2"].key.kid();
    let origin = m.nodes["n1"].key.kid();
    let other = m.nodes["n3"].key.kid();
    let k = &m.nodes["n1"].key;
    let r1 = record(k, &m, 101, false, T0);
    let r2 = record(k, &m, 102, false, T0 + 1);
    let o1 = record(&m.nodes["n3"].key, &m, 101, false, T0);
    nt.insert_from(r1.clone(), Source::Peer(to)).unwrap();
    nt.insert_from(o1.clone(), Source::Peer(to)).unwrap();
    for _ in 0..PEER_RECORD_BURST {
        assert!(nt.pace_record(to, other, false));
    }
    let (send, owed) = nt.records_to_send(to, false, &[(r1.oid(), origin), (o1.oid(), other)]);
    assert_eq!(send, vec![(r1.oid(), origin)]);
    assert_eq!(owed, vec![other], "the pace held n3's back");
    nt.insert_from(r2.clone(), Source::Peer(to)).unwrap();
    let mut backlog = std::collections::BTreeSet::new();
    nt.settle_owed(&send, owed, &mut backlog);
    assert_eq!(
        backlog,
        std::collections::BTreeSet::from([origin, other]),
        "r1 went out superseded: n1 is still owed its newest"
    );
}

/// A clock that moved back (a node that ran a day ahead, §19.3 step 7, and
/// was set right) neither keeps a peer cut off past 10 min of the clock
/// now, nor stalls the pace, nor counts junk "in the future" against it.
#[test]
fn a_clock_that_moves_back_lengthens_no_cut_off_and_stalls_no_pace() {
    let m = Mesh::new(35_909);
    let (_d, nt) = open(&m);
    let now = clock(&nt, T0 + DAY, ClockState::Synced);
    let p = m.nodes["n1"].key.kid();
    let n = (PEER_JUNK_BUDGET / 1000) as u32 + 2;
    for i in 0..n {
        let _ = nt.insert_bytes(&garbage(i), Source::Peer(p));
    }
    assert!(nt.cut_off(&p));
    // Junk just within the budget, a day ahead; then the clock goes back.
    let q = m.nodes["n2"].key.kid();
    for i in 0..n - 4 {
        let _ = nt.insert_bytes(&garbage(i), Source::Peer(q));
    }
    assert!(!nt.cut_off(&q));
    now.store(T0, Ordering::SeqCst);
    assert!(!nt.cut_off(&p), "a cut-off ends with the clock set back");
    for i in 0..10 {
        let _ = nt.insert_bytes(&garbage(i), Source::Peer(q));
    }
    assert!(
        !nt.cut_off(&q),
        "what was counted a day ahead counts no more"
    );
    // The pace: used up a day ahead, it holds at most a burst after.
    let (to, origin) = (m.nodes["n3"].key.kid(), m.nodes["n4"].key.kid());
    now.store(T0 + DAY, Ordering::SeqCst);
    for _ in 0..PEER_RECORD_BURST {
        assert!(nt.pace_record(to, origin, false));
    }
    now.store(T0, Ordering::SeqCst);
    assert!(!nt.pace_record(to, origin, false));
    now.store(T0 + 60_000, Ordering::SeqCst);
    assert!(
        nt.pace_record(to, origin, false),
        "one interval on, one goes"
    );
}

/// Row 35 (d): a Revocation that a better one of the same signer and
/// subject displaces is deleted from the log too, so a restart does not
/// bring it back, and is not passed on.
#[test]
fn displaced_revocations_leave_the_log() {
    let m = Mesh::new(35_910);
    let dir = trust_common::tempdir();
    let k = SigningKey::from_seed(&m.nodes["n2"].key.to_seed());
    let mut own: Vec<SignedObject> = (0..20u64)
        .map(|i| {
            mint::revoke_self(
                &k,
                m.mesh,
                Revocation {
                    subject: k.kid(),
                    subject_kind: revoke::NODE,
                    reason: revoke::COMPROMISE,
                    effective: T0,
                    last_good: None,
                    evidence: vec![],
                },
                hlc(T0 + i),
            )
            .unwrap()
        })
        .collect();
    // Best last: each one displaces the one before.
    own.sort_by_key(|r| std::cmp::Reverse(r.oid()));
    let from = Source::Peer(m.nodes["n3"].key.kid());
    {
        let nt = NodeTrust::open(dir.path(), m.trust(&["n1", "n2", "n3", "n4"])).unwrap();
        clock(&nt, T0, ClockState::Synced);
        for r in &own {
            let stored = nt.insert_from(r.clone(), from).unwrap();
            assert_eq!(stored, vec![r.oid()], "each is stored and passed on");
        }
        let held = own.iter().filter(|r| nt.object_type(&r.oid()).is_some());
        assert_eq!(held.count(), 1);
    }
    let nt = NodeTrust::open(dir.path(), m.trust(&["n1", "n2", "n3", "n4"])).unwrap();
    let held: Vec<Oid> = own
        .iter()
        .map(SignedObject::oid)
        .filter(|o| nt.object_type(o).is_some())
        .collect();
    assert_eq!(held, vec![own.last().unwrap().oid()]);
}

// ---------------------------------------------------------------------------
// The pruner over every class (§9.1, row 35).
// ---------------------------------------------------------------------------

/// The pruner deletes NodeKeys past their life and PeerRecords of nodes
/// whose NodeCert is no longer kept, from the set and the log.
#[test]
fn the_pruner_covers_nodekeys_and_peer_records() {
    let m = Mesh::new(35_907);
    let (dir, nt) = open(&m);
    let k = &m.nodes["n1"].key;
    let keys = mint::node_keys(
        k,
        m.mesh,
        5,
        [5; 32],
        (T0 + 10 * DAY, T0 + 40 * DAY),
        hlc(T0),
    )
    .unwrap();
    let rec = record(k, &m, 3, false, T0);
    nt.insert(keys.clone()).unwrap();
    nt.insert(rec.clone()).unwrap();
    nt.prune(T0).unwrap();
    assert!(nt.contains(&keys.oid()) && nt.contains(&rec.oid()));
    // Past the NodeKeys' life and overlap: gone.
    nt.prune(T0 + 100 * DAY).unwrap();
    assert!(!nt.contains(&keys.oid()));
    assert!(nt.contains(&rec.oid()), "n1's NodeCert is still kept");
    // Past n1's NodeCert's life: its PeerRecord goes with it.
    nt.prune(T0 + 5000 * DAY).unwrap();
    assert!(!nt.contains(&rec.oid()));
    // And from the log: a restart does not bring them back.
    drop(nt);
    let nt = NodeTrust::open(dir.path(), m.genesis_trust()).unwrap();
    assert!(!nt.contains(&keys.oid()) && !nt.contains(&rec.oid()));
}

// ---------------------------------------------------------------------------
// Endorsement subjects, fetched as asked for (row 35 (a)).
// ---------------------------------------------------------------------------

/// A stored Endorsement whose NodeCert is not held: the fetch loop asks a
/// Ready peer for it and stores the answer as asked for.
#[test]
fn an_endorsements_subject_is_fetched_and_stored() {
    let m = Mesh::new(35_908);
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), m.trust(&["n1", "n2", "n3"])).unwrap();
    clock(&nt, T0, ClockState::Synced);
    let n4 = &m.nodes["n4"];
    let p = m.nodes["n1"].key.kid();
    nt.insert_from(n4.endorsements[0].clone(), Source::Peer(p))
        .unwrap();
    assert!(nt.contains(&n4.endorsements[0].oid()));
    assert!(!nt.contains(&n4.cert.oid()));
    let cert = n4.cert.clone();
    let asked = std::sync::Mutex::new(Vec::<Oid>::new());
    let stored = futures_lite_block_on(nt.fetch_missing_links(T0, &[(p, ())], |_, ids| {
        asked.lock().unwrap().extend(ids.iter().copied());
        let want = ids.contains(&cert.oid());
        let c = cert.clone();
        async move { Some(if want { vec![c.encode()] } else { Vec::new() }) }
    }));
    assert!(asked.lock().unwrap().contains(&n4.cert.oid()));
    assert!(stored.contains(&n4.cert.oid()));
    assert!(nt.contains(&n4.cert.oid()));
}

/// A NodeCert the node asked for by oid, as a missing link of its
/// operator's chain, is stored though no Endorsement names it (row 35 (a)).
#[test]
fn an_asked_for_chain_link_is_stored_though_unendorsed() {
    let mut m = Mesh::new(35_911);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let p = m.nodes["n1"].key.kid();
    let (k1, k2) = (
        SigningKey::generate(&mut m.rng),
        SigningKey::generate(&mut m.rng),
    );
    // op1 certifies j1 (endorsed by nobody), then endorses j2: j1's
    // NodeCert is the link before that Endorsement in op1's chain.
    let c1 = m.cert_for(&k1, "j1", "op1", (T0, T0 + 300 * DAY), hlc(T0));
    let c2 = m.cert_for(&k2, "j2", "op2", (T0, T0 + 300 * DAY), hlc(T0));
    let e = m.endorse("op1", &c2, hlc(T0) + 1);
    assert!(
        nt.insert_from(c2.clone(), Source::Peer(p))
            .unwrap()
            .is_empty()
    );
    let stored = nt.insert_from(e.clone(), Source::Peer(p)).unwrap();
    assert!(stored.contains(&e.oid()) && stored.contains(&c2.oid()));
    assert!(!nt.contains(&c1.oid()));
    // op1 revokes itself with that Endorsement as its last good statement:
    // the walk down from it needs j1's NodeCert.
    let op1 = m.ops.get_mut("op1").unwrap();
    let r = mint::revoke_chained(
        &op1.key,
        &mut op1.chain,
        m.mesh,
        Revocation {
            subject: op1.key.kid(),
            subject_kind: revoke::OPERATOR,
            reason: revoke::RETIRED,
            effective: T0,
            last_good: Some(e.oid()),
            evidence: vec![],
        },
        hlc(T0) + 2,
    )
    .unwrap();
    nt.insert_from(r, Source::Peer(p)).unwrap();
    let link = c1.clone();
    let stored = futures_lite_block_on(nt.fetch_missing_links(T0, &[(p, ())], |_, ids| {
        let want = ids.contains(&link.oid());
        let c = link.clone();
        async move { Some(if want { vec![c.encode()] } else { Vec::new() }) }
    }));
    assert!(stored.contains(&c1.oid()), "{stored:?}");
    assert!(nt.contains(&c1.oid()));
}

/// Endorsement subjects never crowd a chain link out of the fetch: op1
/// endorses 300 NodeCerts that no peer holds, each with an `oid` below the
/// link's, and its Revocation of itself needs a link of its chain; the
/// link is asked for first, and stored.
#[test]
fn a_chain_link_is_fetched_before_endorsement_subjects() {
    let mut m = Mesh::new(35_913);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let p = m.nodes["n1"].key.kid();
    let k1 = SigningKey::generate(&mut m.rng);
    let c1 = m.cert_for(&k1, "j1", "op1", (T0, T0 + 300 * DAY), hlc(T0));
    let mut last = None;
    let mut endorsed = 0;
    for i in 0..5000u64 {
        if endorsed == 300 {
            break;
        }
        let o = SigningKey::generate(&mut m.rng);
        let k = SigningKey::generate(&mut m.rng);
        let req = mint::join_request(&k, &m.mesh, &o.kid(), "junk", &mut m.rng);
        let c = mint::node_cert(
            &o,
            &mut Chain::new(),
            m.mesh,
            &req,
            "junk",
            3,
            (T0, T0 + 300 * DAY),
            None,
            hlc(T0) + i,
        )
        .unwrap();
        if c.oid() > c1.oid() {
            continue;
        }
        let e = m.endorse("op1", &c, hlc(T0) + 1 + i);
        assert!(
            !nt.insert_from(e.clone(), Source::Peer(p))
                .unwrap()
                .is_empty()
        );
        last = Some(e.oid());
        endorsed += 1;
    }
    assert_eq!(endorsed, 300);
    let op1 = m.ops.get_mut("op1").unwrap();
    let r = mint::revoke_chained(
        &op1.key,
        &mut op1.chain,
        m.mesh,
        Revocation {
            subject: op1.key.kid(),
            subject_kind: revoke::OPERATOR,
            reason: revoke::RETIRED,
            effective: T0,
            last_good: last,
            evidence: vec![],
        },
        hlc(T0) + 1000,
    )
    .unwrap();
    nt.insert_from(r, Source::Peer(p)).unwrap();
    assert_eq!(nt.read().missing_subjects(T0).len(), 300);
    let link = c1.clone();
    let asks = std::sync::Mutex::new(Vec::<Vec<Oid>>::new());
    let stored = futures_lite_block_on(nt.fetch_missing_links(T0, &[(p, ())], |_, ids| {
        asks.lock().unwrap().push(ids.clone());
        let want = ids.contains(&link.oid());
        let c = link.clone();
        async move { Some(if want { vec![c.encode()] } else { Vec::new() }) }
    }));
    assert!(stored.contains(&c1.oid()), "{}", stored.len());
    // Asked first, ahead of the 300 subjects whose `oid`s sort below it:
    // sorted with them, it would be 301st.
    let asks = asks.into_inner().unwrap();
    assert_eq!(asks[0].first(), Some(&c1.oid()), "{} asks", asks.len());
}

/// An Endorsement subject past the first GetObjects is still asked for in
/// the same round (row 35 (a)): op1 endorses 300 NodeCerts that no peer
/// holds and one, with the highest `oid`, that the peer holds. Asked only
/// 256 at a time with one GetObjects a peer a round, that round would
/// bring nothing, end the fetch, and never ask for the one held. The 300
/// the peer did not give are not asked of it again in the same fetch.
#[test]
fn subjects_past_the_first_get_objects_are_asked_in_the_same_round() {
    let mut m = Mesh::new(35_914);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let p = m.nodes["n1"].key.kid();
    let mut certs: Vec<SignedObject> = (0..301u64)
        .map(|i| {
            let o = SigningKey::generate(&mut m.rng);
            let k = SigningKey::generate(&mut m.rng);
            let req = mint::join_request(&k, &m.mesh, &o.kid(), "j", &mut m.rng);
            mint::node_cert(
                &o,
                &mut Chain::new(),
                m.mesh,
                &req,
                "j",
                3,
                (T0, T0 + 300 * DAY),
                None,
                hlc(T0) + i,
            )
            .unwrap()
        })
        .collect();
    certs.sort_by_key(SignedObject::oid);
    for (i, c) in certs.iter().enumerate() {
        let e = m.endorse("op1", c, hlc(T0) + 1 + i as u64);
        assert!(!nt.insert_from(e, Source::Peer(p)).unwrap().is_empty());
    }
    let held = certs.last().unwrap().clone();
    assert_eq!(nt.read().missing_subjects(T0).len(), 301);
    let asked = std::sync::Mutex::new(std::collections::BTreeSet::<Oid>::new());
    let gets = std::sync::atomic::AtomicUsize::new(0);
    let stored = futures_lite_block_on(nt.fetch_missing_links(T0, &[(p, ())], |_, ids| {
        gets.fetch_add(1, Ordering::SeqCst);
        asked.lock().unwrap().extend(ids.iter().copied());
        let want = ids.contains(&held.oid());
        let c = held.clone();
        async move { Some(if want { vec![c.encode()] } else { Vec::new() }) }
    }));
    assert!(stored.contains(&held.oid()), "{}", stored.len());
    assert!(nt.contains(&held.oid()));
    assert_eq!(asked.into_inner().unwrap().len(), 301);
    // Round one: 256 and 45. Round two asks for nothing: the peer was
    // asked for each of the 300 still missing in this fetch (it asked for
    // them again, 256 and 44, before each ask was once a fetch).
    assert_eq!(gets.load(Ordering::SeqCst), 2);
}

/// `n`'s waiting Revocations of itself, each naming a made-up `last_good`
/// with a low `oid` that no peer holds, sent by `n` itself as far as its
/// per-peer bound lets it. Returns how many wait.
fn fake_last_goods(m: &Mesh, nt: &NodeTrust, n: &str, tag: u8, count: usize) -> usize {
    let k = &m.nodes[n].key;
    let kid = k.kid();
    let mint_one = |i: usize| {
        let mut lg = [0u8; 32];
        lg[27] = tag;
        lg[28..].copy_from_slice(&(i as u32 + 1).to_be_bytes());
        mint::revoke_self(
            k,
            m.mesh,
            Revocation {
                subject: kid,
                subject_kind: revoke::NODE,
                reason: revoke::COMPROMISE,
                effective: T0,
                last_good: Some(Oid(lg)),
                evidence: vec![],
            },
            hlc(T0) + 10 + i as u64,
        )
        .unwrap()
    };
    // Signing thousands of Revocations is the test's own set-up: it is
    // spread over the CPUs. They are sent one by one, in order.
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let per = count.div_ceil(threads).max(1);
    let revocations: Vec<SignedObject> = std::thread::scope(|s| {
        let parts: Vec<_> = (0..count)
            .step_by(per)
            .map(|from| {
                s.spawn(move || {
                    (from..count.min(from + per))
                        .map(mint_one)
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        parts.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    let mut waiting = 0;
    for rv in revocations {
        if matches!(nt.insert_from(rv, Source::Peer(kid)), Ok(v) if v.is_empty()) {
            waiting += 1;
        }
    }
    waiting
}

/// One allied peer (or a thief of one node key) cannot keep a real chain
/// link from being fetched (row 35 (e)): its 4096 waiting Revocations of
/// itself name made-up `last_good`s that sort below the link. Asked for in
/// `oid` order, the link was 4097th, past the 4096 a peer is asked for in a
/// round, so no peer was ever asked for it, an honest one that holds it
/// included.
#[test]
fn fake_last_goods_of_one_peer_do_not_crowd_out_a_chain_link() {
    let mut m = Mesh::new(35_917);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let honest = m.nodes["n1"].key.kid();
    let rogue = m.nodes["n4"].key.kid();
    let (k1, k2) = (
        SigningKey::generate(&mut m.rng),
        SigningKey::generate(&mut m.rng),
    );
    let c1 = m.cert_for(&k1, "j1", "op1", (T0, T0 + 300 * DAY), hlc(T0));
    let c2 = m.cert_for(&k2, "j2", "op2", (T0, T0 + 300 * DAY), hlc(T0));
    let e = m.endorse("op1", &c2, hlc(T0) + 1);
    nt.insert_from(c2.clone(), Source::Peer(honest)).unwrap();
    nt.insert_from(e.clone(), Source::Peer(honest)).unwrap();
    let op1 = m.ops.get_mut("op1").unwrap();
    let r = mint::revoke_chained(
        &op1.key,
        &mut op1.chain,
        m.mesh,
        Revocation {
            subject: op1.key.kid(),
            subject_kind: revoke::OPERATOR,
            reason: revoke::RETIRED,
            effective: T0,
            last_good: Some(e.oid()),
            evidence: vec![],
        },
        hlc(T0) + 2,
    )
    .unwrap();
    nt.insert_from(r, Source::Peer(honest)).unwrap();
    let waiting = fake_last_goods(&m, &nt, "n4", 0, MAX_PENDING_REVOCATIONS_PER_PEER + 100);
    assert_eq!(waiting, MAX_PENDING_REVOCATIONS_PER_PEER);
    // In `oid` order the link comes after every made-up `last_good`.
    let details = nt.read().missing_link_details(T0);
    assert_eq!(
        details.iter().position(|d| d.oid == c1.oid()),
        Some(MAX_PENDING_REVOCATIONS_PER_PEER)
    );
    // The walk link is told apart from the made-up `last_good`s.
    for d in &details {
        let kind = if d.oid == c1.oid() {
            LinkKind::Walk
        } else {
            LinkKind::LastGood
        };
        assert_eq!(d.kind, kind, "{:?}", d.oid);
    }
    let link = c1.clone();
    let asked = std::sync::atomic::AtomicBool::new(false);
    let stored = futures_lite_block_on(nt.fetch_missing_links(
        T0,
        &[(rogue, false), (honest, true)],
        |holds, ids| {
            let want = ids.contains(&link.oid());
            asked.fetch_or(want, Ordering::SeqCst);
            let c = link.clone();
            let give = *holds && want;
            async move { Some(if give { vec![c.encode()] } else { Vec::new() }) }
        },
    ));
    assert!(asked.load(Ordering::SeqCst), "the link was never asked for");
    assert!(stored.contains(&c1.oid()), "{}", stored.len());
    assert!(nt.contains(&c1.oid()));
}

/// Two rogue keys' made-up `last_good`s (4096 each) do not crowd out the
/// `last_good` an honest node's Revocation of itself waits for (row 35
/// (e)): each key takes one place in each turn of each group that vouches
/// for it, so the honest one is asked for in the first round, though its
/// `oid` sorts after all 8192.
///
/// Slow (8192 Revocations signed and checked): run with `--features
/// slow-tests`. In CI the turns are the unit tests
/// `links_are_asked_for_one_key_in_turn_walk_links_first` and
/// `links_are_asked_for_one_voucher_group_in_turn` (mm-admission's
/// chain_links), and that the node itself asks for `last_good`s in those
/// turns is `two_keys_made_up_last_goods_are_asked_in_turns`.
#[test]
#[cfg_attr(
    not(feature = "slow-tests"),
    ignore = "slow: run with --features slow-tests"
)]
fn fake_last_goods_of_two_keys_do_not_crowd_out_an_honest_last_good() {
    let m = Mesh::new(35_918);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let honest = m.nodes["n2"].key.kid();
    let n1 = &m.nodes["n1"].key;
    let good = record(n1, &m, 7, false, T0);
    let rv = mint::revoke_self(
        n1,
        m.mesh,
        Revocation {
            subject: n1.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: Some(good.oid()),
            evidence: vec![],
        },
        hlc(T0) + 5,
    )
    .unwrap();
    assert!(nt.insert_from(rv, Source::Peer(honest)).unwrap().is_empty());
    for (n, tag) in [("n3", 1), ("n4", 2)] {
        assert_eq!(
            fake_last_goods(&m, &nt, n, tag, MAX_PENDING_REVOCATIONS_PER_PEER),
            MAX_PENDING_REVOCATIONS_PER_PEER
        );
    }
    let details = nt.read().missing_link_details(T0);
    assert_eq!(
        details.iter().position(|d| d.oid == good.oid()),
        Some(2 * MAX_PENDING_REVOCATIONS_PER_PEER)
    );
    let peers: Vec<_> = ["n3", "n4", "n2"]
        .iter()
        .map(|n| (m.nodes[*n].key.kid(), *n == "n2"))
        .collect();
    let g = good.clone();
    let stored = futures_lite_block_on(nt.fetch_missing_links(T0, &peers, |holds, ids| {
        let give = *holds && ids.contains(&g.oid());
        let c = g.clone();
        async move { Some(if give { vec![c.encode()] } else { Vec::new() }) }
    }));
    assert!(stored.contains(&good.oid()), "{}", stored.len());
    assert!(nt.contains(&good.oid()));
}

/// The node asks in turns with few made-up `last_good`s too (row 35 (e)):
/// the honest key's `last_good`, whose `oid` sorts after the six made-up
/// ones of two other keys, is in the first two turns of the first ask.
/// Four groups vouch for these keys (the root and op1 for n1, op1 and op2
/// for n4, the root and op3 for n3), and n1 is first or second of the
/// root's, so the root's group takes it in its first or second turn. The
/// quick CI check that the node uses `MissingLink::fetch_order`; the
/// full-size case is the slow test above.
#[test]
fn two_keys_made_up_last_goods_are_asked_in_turns() {
    let m = Mesh::new(35_918);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let honest = m.nodes["n2"].key.kid();
    let n1 = &m.nodes["n1"].key;
    let good = record(n1, &m, 7, false, T0);
    let rv = mint::revoke_self(
        n1,
        m.mesh,
        Revocation {
            subject: n1.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: Some(good.oid()),
            evidence: vec![],
        },
        hlc(T0) + 5,
    )
    .unwrap();
    assert!(nt.insert_from(rv, Source::Peer(honest)).unwrap().is_empty());
    for (n, tag) in [("n3", 1), ("n4", 2)] {
        assert_eq!(fake_last_goods(&m, &nt, n, tag, 3), 3);
    }
    // In `oid` order the honest `last_good` comes after all six.
    let details = nt.read().missing_link_details(T0);
    assert_eq!(details.iter().position(|d| d.oid == good.oid()), Some(6));
    let first = std::sync::Mutex::new(None::<Vec<Oid>>);
    let peers = vec![(honest, ())];
    let g = good.clone();
    futures_lite_block_on(nt.fetch_missing_links(T0, &peers, |_, ids| {
        first.lock().unwrap().get_or_insert(ids.clone());
        let give = ids.contains(&g.oid());
        let c = g.clone();
        async move { Some(if give { vec![c.encode()] } else { Vec::new() }) }
    }));
    let first = first.lock().unwrap().clone().unwrap();
    let at = first.iter().position(|o| *o == good.oid()).unwrap();
    assert!(
        at < 2 * 4,
        "honest last_good asked at {at} of {}",
        first.len()
    );
    assert!(nt.contains(&good.oid()));
}

/// Revocations of `signer`'s node key by itself, each naming a made-up
/// `last_good` with a low `oid` that no peer holds, signed with the
/// (stolen) key and sent from `sender`, as far as its per-peer bound lets
/// it. Returns how many wait.
fn stolen_key_fakes(
    m: &Mesh,
    nt: &NodeTrust,
    signer: &SigningKey,
    sender: Source,
    tag: u8,
    count: usize,
) -> usize {
    let mut waiting = 0;
    for i in 0..count {
        let mut lg = [0u8; 32];
        lg[27] = tag;
        lg[28..].copy_from_slice(&(i as u32 + 1).to_be_bytes());
        let rv = mint::revoke_self(
            signer,
            m.mesh,
            Revocation {
                subject: signer.kid(),
                subject_kind: revoke::NODE,
                reason: revoke::COMPROMISE,
                effective: T0,
                last_good: Some(Oid(lg)),
                evidence: vec![],
            },
            hlc(T0) + 100 + i as u64,
        )
        .unwrap();
        if matches!(nt.insert_from(rv, sender), Ok(v) if v.is_empty()) {
            waiting += 1;
        }
    }
    waiting
}

/// n1's honest Revocation of itself, naming a real `last_good` (one of its
/// PeerRecords) that this node does not hold.
fn honest_self_revocation(m: &Mesh) -> (SignedObject, SignedObject) {
    let n1 = &m.nodes["n1"].key;
    let good = record(n1, m, 7, false, T0);
    let rv = mint::revoke_self(
        n1,
        m.mesh,
        Revocation {
            subject: n1.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: Some(good.oid()),
            evidence: vec![],
        },
        hlc(T0) + 5,
    )
    .unwrap();
    (good, rv)
}

/// Fetches the missing links from `peers`, of which only `holder` holds
/// `good`; whether `good` was ever asked for.
fn fetch_from(nt: &NodeTrust, peers: &[Kid], holder: Kid, good: &SignedObject) -> bool {
    let peers: Vec<_> = peers.iter().map(|p| (*p, *p == holder)).collect();
    let asked = std::sync::atomic::AtomicBool::new(false);
    futures_lite_block_on(nt.fetch_missing_links(T0, &peers, |holds, ids| {
        let want = ids.contains(&good.oid());
        asked.fetch_or(want, Ordering::SeqCst);
        let c = good.clone();
        let give = *holds && want;
        async move { Some(if give { vec![c.encode()] } else { Vec::new() }) }
    }));
    asked.load(Ordering::SeqCst)
}

/// A thief of n1's node key cannot keep n1's honest Revocation of itself
/// waiting (row 35 (e)): it signs 4096 Revocations of n1 with the stolen
/// key, each naming a made-up `last_good` that sorts below the real one,
/// and sends them from n1 itself, and 64 more from each of two more
/// allied peers it controls. Within one key the `last_good`s were asked
/// for in `oid` order, so the real one came after all 4224 and was never
/// asked for; in turns by sender it is asked for in the first round, at
/// the latest fourth of n1's, and the Revocation is stored.
#[test]
fn a_key_thiefs_fake_last_goods_do_not_hide_the_keys_own_revocation() {
    let m = Mesh::new(35_919);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let kid = |n: &str| m.nodes[n].key.kid();
    let (good, rv) = honest_self_revocation(&m);
    assert!(
        nt.insert_from(rv.clone(), Source::Peer(kid("n2")))
            .unwrap()
            .is_empty()
    );
    let stolen = &m.nodes["n1"].key;
    let n = MAX_PENDING_REVOCATIONS_PER_PEER;
    for (p, tag, count, waiting) in [("n1", 1, n + 10, n), ("n3", 2, 64, 64), ("n4", 3, 64, 64)] {
        let from = Source::Peer(kid(p));
        assert_eq!(stolen_key_fakes(&m, &nt, stolen, from, tag, count), waiting);
    }
    let details = nt.read().missing_link_details(T0);
    assert_eq!(details.len(), n + 2 * 64 + 1);
    let order = MissingLink::fetch_order(&details);
    let at = order.iter().position(|o| *o == good.oid()).unwrap();
    assert!(at < 4, "{at}");
    // Asked of the thief's peers alone, nothing comes: the alert shows the
    // links without their senders, which are no evidence, at most
    // MAX_ALERT_LINKS_PER_KEY of the key, the honest `last_good` among
    // them, and counts the rest.
    let thieves = [kid("n1"), kid("n3"), kid("n4")];
    assert!(fetch_from(&nt, &thieves, kid("n2"), &good));
    let a = nt.alerts();
    assert_eq!(a.missing_links.len(), MAX_ALERT_LINKS_PER_KEY);
    assert_eq!(
        a.missing_link_counts,
        BTreeMap::from([(kid("n1"), details.len())])
    );
    assert!(a.missing_links.iter().any(|m| m.oid == good.oid()));
    assert!(a.missing_links.iter().all(|m| m.senders.is_empty()));
    let peers = [kid("n1"), kid("n3"), kid("n4"), kid("n2")];
    assert!(fetch_from(&nt, &peers, kid("n2"), &good), "never asked");
    assert!(nt.contains(&good.oid()));
    assert!(
        nt.contains(&rv.oid()),
        "the honest Revocation was not stored"
    );
}

/// `n`'s Revocation of itself naming one of its PeerRecords, which this
/// node does not hold, as `last_good`: (the record, the Revocation).
fn self_revocation(m: &Mesh, n: &str, seq: u64) -> (SignedObject, SignedObject) {
    let k = &m.nodes[n].key;
    let good = record(k, m, seq, false, T0);
    let rv = mint::revoke_self(
        k,
        m.mesh,
        Revocation {
            subject: k.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: Some(good.oid()),
            evidence: vec![],
        },
        hlc(T0) + 5,
    )
    .unwrap();
    (good, rv)
}

/// The messages of the warnings logged on this thread while it is set.
#[derive(Default)]
struct Warnings(std::sync::Mutex<Vec<String>>);

impl Warnings {
    /// The warnings about chain links that `f` logs.
    fn of<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
        // While one subscriber alone is registered, tracing takes any
        // thread's default as everyone's when a callsite registers: a test
        // on another thread, with none, then turns this one's events off.
        // A second subscriber that lives for good keeps it from that.
        static SECOND: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        SECOND.get_or_init(|| tracing::Dispatch::new(Self::default()));
        let w = Arc::new(Self::default());
        let out = tracing::subscriber::with_default(w.clone(), f);
        let lines = w.0.lock().unwrap().clone();
        (out, lines)
    }
}

impl tracing::Subscriber for Warnings {
    fn register_callsite(&self, _: &tracing::Metadata<'_>) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::sometimes()
    }
    fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
        *m.level() == tracing::Level::WARN
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        struct Message(String);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                if f.name() == "message" {
                    self.0 = format!("{v:?}");
                }
            }
        }
        let mut m = Message(String::new());
        e.record(&mut m);
        if m.0.contains("held by no Ready peer") {
            self.0.lock().unwrap().push(m.0);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// One allied peer's 4096 made-up `last_good`s, which no peer holds, cost
/// each peer one ask each a fetch and the operators one bounded alert and
/// one log line (row 53, draft). Two honest nodes' Revocations of
/// themselves wait too: the honest peer gives n1's `last_good` in the
/// first round, so the fetch takes a second, which asked every peer for
/// all 4096 again; now it asks a peer again only for what came after the
/// last object it gave in a GetObjects (an answer may be cut short by its
/// page's bytes). The alert listed and logged each made-up `last_good`; now it
/// lists at most [`MAX_ALERT_LINKS_PER_KEY`] of a key and counts the rest,
/// with a line a key. n3's `last_good`, which no peer holds at first,
/// still alerts, and reaches the honest peer late: the next fetch asks for
/// it again and stores it.
#[test]
fn fake_last_goods_cost_one_ask_each_a_fetch_and_one_alert_a_key() {
    let m = Mesh::new(35_931);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let kid = |n: &str| m.nodes[n].key.kid();
    let (g1, r1) = self_revocation(&m, "n1", 7);
    let (g3, r3) = self_revocation(&m, "n3", 9);
    for r in [&r1, &r3] {
        assert!(
            nt.insert_from(r.clone(), Source::Peer(kid("n2")))
                .unwrap()
                .is_empty()
        );
    }
    let n = MAX_PENDING_REVOCATIONS_PER_PEER;
    assert_eq!(fake_last_goods(&m, &nt, "n4", 0, n), n);
    assert_eq!(nt.read().missing_link_details(T0).len(), n + 2);
    // n4 holds nothing; n2 holds what `gives` names.
    let peers = [(kid("n4"), 0usize), (kid("n2"), 1)];
    let asks = std::sync::Mutex::new([BTreeMap::<Oid, usize>::new(), BTreeMap::new()]);
    let fetch = |gives: Vec<SignedObject>| {
        asks.lock().unwrap().iter_mut().for_each(BTreeMap::clear);
        Warnings::of(|| {
            futures_lite_block_on(nt.fetch_missing_links(T0, &peers, |p, ids| {
                let mut a = asks.lock().unwrap();
                for o in &ids {
                    *a[*p].entry(*o).or_default() += 1;
                }
                let out: Vec<Vec<u8>> = if *p == 1 {
                    gives
                        .iter()
                        .filter(|g| ids.contains(&g.oid()))
                        .map(SignedObject::encode)
                        .collect()
                } else {
                    Vec::new()
                };
                async move { Some(out) }
            }))
        })
    };
    let (stored, lines) = fetch(vec![g1.clone()]);
    assert!(stored.contains(&g1.oid()) && nt.contains(&r1.oid()));
    {
        let a = asks.lock().unwrap();
        // Every link was asked of each peer. n4, which gave nothing, was
        // asked for each once. n2's answer gave n1's `last_good`, and
        // could have been cut short by its page's bytes, so only the ids
        // of that GetObjects past it were asked of n2 again.
        for a in a.iter() {
            assert_eq!(a.len(), n + 2, "{}", a.len());
        }
        assert_eq!(a[0].values().max(), Some(&1));
        assert!(a[1].values().all(|&c| c <= 2));
        let again = a[1].values().filter(|&&c| c == 2).count();
        assert!(again < MAX_GET_IDS, "{again}");
    }
    let a = nt.alerts();
    assert_eq!(
        a.missing_link_counts,
        BTreeMap::from([(kid("n3"), 1), (kid("n4"), n)])
    );
    assert_eq!(a.missing_links.len(), MAX_ALERT_LINKS_PER_KEY + 1);
    assert!(a.missing_links.iter().any(|m| m.oid == g3.oid()));
    // A line for each of the two keys, not for each link.
    assert_eq!(lines.len(), 2, "{lines:?}");
    // Nothing new: asked again in the next fetch, each at most once (4096
    // of the 4097 a round), and no new line.
    let (stored, lines) = fetch(Vec::new());
    assert!(stored.is_empty());
    assert!(
        asks.lock()
            .unwrap()
            .iter()
            .all(|a| a.values().all(|&c| c == 1))
    );
    assert!(lines.is_empty(), "{lines:?}");
    // n3's `last_good` reaches n2 late: the next fetch stores it, and the
    // alert keeps n4's alone, in one line.
    let (stored, lines) = fetch(vec![g3.clone()]);
    assert!(stored.contains(&g3.oid()) && nt.contains(&r3.oid()));
    let a = nt.alerts();
    assert_eq!(a.missing_link_counts, BTreeMap::from([(kid("n4"), n)]));
    assert_eq!(a.missing_links.len(), MAX_ALERT_LINKS_PER_KEY);
    assert_eq!(lines.len(), 1, "{lines:?}");
}

/// An ask that gets no answer (a timeout on a slow or broken link) is
/// asked again in the same fetch's next round: n3 holds n3's `last_good`
/// but its first answer is lost; n2 gives n1's, so a second round runs,
/// and asks n3 again.
#[test]
fn an_ask_with_no_answer_is_asked_again_in_the_next_round() {
    let m = Mesh::new(35_932);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let kid = |n: &str| m.nodes[n].key.kid();
    let (g1, r1) = self_revocation(&m, "n1", 7);
    let (g3, r3) = self_revocation(&m, "n3", 9);
    for r in [&r1, &r3] {
        assert!(
            nt.insert_from(r.clone(), Source::Peer(kid("n2")))
                .unwrap()
                .is_empty()
        );
    }
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let peers = [(kid("n3"), g3.clone()), (kid("n2"), g1.clone())];
    let stored = futures_lite_block_on(nt.fetch_missing_links(T0, &peers, |holds, ids| {
        let lost = holds.oid() == g3.oid() && calls.fetch_add(1, Ordering::SeqCst) == 0;
        let give = ids.contains(&holds.oid());
        let c = holds.clone();
        async move { (!lost).then(|| if give { vec![c.encode()] } else { Vec::new() }) }
    }));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(stored.contains(&g1.oid()) && stored.contains(&g3.oid()));
    assert!(nt.contains(&r1.oid()) && nt.contains(&r3.oid()));
    assert!(nt.alerts().missing_links.is_empty());
}

/// An answer cut short by the peer's page bytes answers only up to its
/// last object: n2 holds both honest `last_good`s but gives one object an
/// answer, and the fetch asks again for what came after it, so both are
/// stored in one fetch.
#[test]
fn an_answer_cut_short_is_asked_again_past_its_last_object() {
    let m = Mesh::new(35_933);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let kid = |n: &str| m.nodes[n].key.kid();
    let (g1, r1) = self_revocation(&m, "n1", 7);
    let (g3, r3) = self_revocation(&m, "n3", 9);
    for r in [&r1, &r3] {
        assert!(
            nt.insert_from(r.clone(), Source::Peer(kid("n2")))
                .unwrap()
                .is_empty()
        );
    }
    let held = [g1.clone(), g3.clone()];
    let stored = futures_lite_block_on(nt.fetch_missing_links(T0, &[(kid("n2"), ())], |_, ids| {
        // A page with room for one object: the first held, in the order asked.
        let first = ids
            .iter()
            .find_map(|o| held.iter().find(|g| g.oid() == *o))
            .map(SignedObject::encode);
        async move { Some(first.into_iter().collect()) }
    }));
    assert!(stored.contains(&g1.oid()) && stored.contains(&g3.oid()));
    assert!(nt.contains(&r1.oid()) && nt.contains(&r3.oid()));
    assert!(nt.alerts().missing_links.is_empty());
}

/// A thief that sends the key's honest Revocation of itself first, from
/// its own peer, ahead of made-up ones, takes no turn from the honest
/// peer that sends it after (row 35 (e)): the Revocation counts both
/// senders, and so does the store after a restart. With the first sender
/// alone, the real `last_good` sorted last among the thief's.
#[test]
fn a_thief_that_sends_the_honest_revocation_first_takes_no_turn_from_it() {
    let m = Mesh::new(35_920);
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), m.trust(&["n1", "n2", "n3", "n4"])).unwrap();
    clock(&nt, T0, ClockState::Synced);
    let kid = |n: &str| m.nodes[n].key.kid();
    let (good, rv) = honest_self_revocation(&m);
    let thief = Source::Peer(kid("n4"));
    assert!(nt.insert_from(rv.clone(), thief).unwrap().is_empty());
    let stolen = &m.nodes["n1"].key;
    assert_eq!(stolen_key_fakes(&m, &nt, stolen, thief, 1, 64), 64);
    // The honest peer's copy: no new object, one more sender.
    assert!(
        nt.insert_from(rv.clone(), Source::Peer(kid("n2")))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        nt.read().waiting_senders(&rv.oid()),
        vec![thief, Source::Peer(kid("n2"))]
    );
    // A third copy from either adds nothing.
    nt.insert_from(rv.clone(), Source::Asked(kid("n2")))
        .unwrap();
    nt.insert_from(rv.clone(), thief).unwrap();
    assert_eq!(nt.read().waiting_senders(&rv.oid()).len(), 2);
    drop(nt);
    let nt = NodeTrust::open(dir.path(), m.trust(&["n1", "n2", "n3", "n4"])).unwrap();
    clock(&nt, T0, ClockState::Synced);
    assert_eq!(
        nt.read().waiting_senders(&rv.oid()),
        vec![thief, Source::Peer(kid("n2"))]
    );
    // The honest peer's turn: first or second of the key's, not 65th.
    let order = MissingLink::fetch_order(&nt.read().missing_link_details(T0));
    let at = order.iter().position(|o| *o == good.oid()).unwrap();
    assert!(at < 2, "{at}");
    let peers = [kid("n4"), kid("n2")];
    assert!(fetch_from(&nt, &peers, kid("n2"), &good), "never asked");
    assert!(
        nt.contains(&rv.oid()),
        "the honest Revocation was not stored"
    );
    // Its later sender's row went with it.
    assert_eq!(rows(dir.path(), "pending_senders"), 0);
}

/// The rows of a table in the trust store at `dir`.
fn rows(dir: &std::path::Path, table: &str) -> i64 {
    rusqlite::Connection::open(dir.join("trust.db"))
        .unwrap()
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

/// When the honest Revocation comes only from the key's own node, it
/// shares that sender's turns with the thief's made-up ones, and other
/// peers the thief runs come before it in each turn: here 2100 from each
/// of n3 and n4, and 2100 from n1 itself, with the honest one last of
/// n1's, past what a round asks a peer for. Half of each round then goes
/// to a window over the rest that moves on each round, so it is asked for
/// within a few rounds (row 35 (e)); without it, never.
#[test]
fn a_last_good_past_the_round_is_asked_for_within_a_few_rounds() {
    let m = Mesh::new(35_922);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let kid = |n: &str| m.nodes[n].key.kid();
    let (good, rv) = honest_self_revocation(&m);
    let stolen = &m.nodes["n1"].key;
    for (p, tag) in [("n3", 1), ("n4", 2), ("n1", 3)] {
        let from = Source::Peer(kid(p));
        assert_eq!(stolen_key_fakes(&m, &nt, stolen, from, tag, 2100), 2100);
    }
    assert!(
        nt.insert_from(rv.clone(), Source::Peer(kid("n1")))
            .unwrap()
            .is_empty()
    );
    let order = MissingLink::fetch_order(&nt.read().missing_link_details(T0));
    let at = order.iter().position(|o| *o == good.oid()).unwrap();
    assert!(at > 4096, "{at}");
    // n1's own node answers with the honest `last_good`.
    let peers = [kid("n3"), kid("n4"), kid("n1")];
    let mut calls = 0;
    while !nt.contains(&good.oid()) {
        calls += 1;
        assert!(calls <= 4, "not asked for in {} calls", calls - 1);
        fetch_from(&nt, &peers, kid("n1"), &good);
    }
    assert!(nt.contains(&rv.oid()));
}

/// A waiting Revocation dropped behind the store's back (here: its
/// `last_good` came, signed by another key) leaves no row, nor rows of its
/// later senders, so a restart does not hold it again, charged to them.
#[test]
fn a_dropped_waiting_revocation_leaves_no_rows() {
    let m = Mesh::new(35_923);
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), m.trust(&["n1", "n2", "n3", "n4"])).unwrap();
    clock(&nt, T0, ClockState::Synced);
    let kid = |n: &str| m.nodes[n].key.kid();
    let n1 = &m.nodes["n1"].key;
    let other = record(&m.nodes["n2"].key, &m, 9, false, T0);
    let rv = mint::revoke_self(
        n1,
        m.mesh,
        Revocation {
            subject: n1.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: Some(other.oid()),
            evidence: vec![],
        },
        hlc(T0) + 5,
    )
    .unwrap();
    for p in ["n3", "n4"] {
        nt.insert_from(rv.clone(), Source::Peer(kid(p))).unwrap();
    }
    assert_eq!(nt.read().waiting_senders(&rv.oid()).len(), 2);
    assert_eq!(rows(dir.path(), "pending_senders"), 1);
    nt.insert_from(other.clone(), Source::Peer(kid("n2")))
        .unwrap();
    assert!(nt.read().waiting_senders(&rv.oid()).is_empty());
    nt.sweep().unwrap();
    assert_eq!(rows(dir.path(), "pending"), 0);
    assert_eq!(rows(dir.path(), "pending_senders"), 0);
}

/// A thief that sends a Revocation first does not put it through the
/// intake rules that a join kit's later copy is exempt from (row 35): when
/// its signer's NodeCert comes, it is admitted as the kit's, and stored,
/// not held again for its `last_good` as the thief's would be.
#[test]
fn a_waiting_revocation_is_admitted_as_its_kits_copy() {
    let mut m = Mesh::new(35_924);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let kid = |m: &Mesh, n: &str| m.nodes[n].key.kid();
    let (thief, honest) = (Source::Peer(kid(&m, "n4")), Source::Peer(kid(&m, "n2")));
    let k = SigningKey::generate(&mut m.rng);
    let c = m.cert_for(&k, "x1", "op1", (T0, T0 + 300 * DAY), hlc(T0));
    let e = m.endorse("op1", &c, hlc(T0) + 1);
    let rv = mint::revoke_self(
        &k,
        m.mesh,
        Revocation {
            subject: k.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: Some(Oid([0; 32])),
            evidence: vec![],
        },
        hlc(T0) + 5,
    )
    .unwrap();
    assert!(nt.insert_from(rv.clone(), thief).unwrap().is_empty());
    assert!(nt.insert_from(rv.clone(), Source::Kit).unwrap().is_empty());
    assert_eq!(
        nt.read().waiting_senders(&rv.oid()),
        vec![thief, Source::Kit]
    );
    nt.insert_from(e, honest).unwrap();
    nt.insert_from(c.clone(), honest).unwrap();
    assert!(nt.contains(&c.oid()));
    assert!(nt.contains(&rv.oid()), "admitted as the thief's");
}

/// A thief of an operator key can mint nodes, but they come after every
/// other peer in each of the key's turns (row 35 (e)): a node with a
/// NodeCert the stolen key signed, whose id sorts before the honest
/// peer's, sends Revocations of the key by itself with made-up
/// `last_good`s, and the honest Revocation's `last_good` still comes
/// first of the key's.
#[test]
fn nodes_a_stolen_operator_key_minted_come_after_other_peers() {
    let mut m = Mesh::new(35_921);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let honest = m.nodes["n2"].key.kid();
    // The honest `last_good`: an Endorsement by op1 this node lacks.
    let k2 = SigningKey::generate(&mut m.rng);
    let c2 = m.cert_for(&k2, "j2", "op2", (T0, T0 + 300 * DAY), hlc(T0));
    let e = m.endorse("op1", &c2, hlc(T0) + 1);
    let op1 = m.ops["op1"].key.kid();
    let revoke_op1 = |m: &mut Mesh, lg: Oid, at: u64| {
        let o = m.ops.get_mut("op1").unwrap();
        mint::revoke_chained(
            &o.key,
            &mut o.chain,
            m.mesh,
            Revocation {
                subject: op1,
                subject_kind: revoke::OPERATOR,
                reason: revoke::COMPROMISE,
                effective: T0,
                last_good: Some(lg),
                evidence: vec![],
            },
            at,
        )
        .unwrap()
    };
    let rv = revoke_op1(&mut m, e.oid(), hlc(T0) + 2);
    assert!(
        nt.insert_from(rv.clone(), Source::Peer(honest))
            .unwrap()
            .is_empty()
    );
    // The thief mints a node under op1 whose id sorts first, endorses it
    // with the stolen key, and sends from it.
    let minted = loop {
        let k = SigningKey::generate(&mut m.rng);
        if k.kid() < honest {
            break k;
        }
    };
    let c = m.cert_for(&minted, "x1", "op1", (T0, T0 + 300 * DAY), hlc(T0) + 3);
    let ec = m.endorse("op1", &c, hlc(T0) + 4);
    let rogue = m.nodes["n4"].key.kid();
    nt.insert_from(ec, Source::Peer(rogue)).unwrap();
    nt.insert_from(c, Source::Peer(rogue)).unwrap();
    let from = Source::Peer(minted.kid());
    for i in 0..64u32 {
        let mut lg = [0u8; 32];
        lg[28..].copy_from_slice(&(i + 1).to_be_bytes());
        let fake = revoke_op1(&mut m, Oid(lg), hlc(T0) + 10 + u64::from(i));
        assert!(nt.insert_from(fake, from).unwrap().is_empty());
    }
    let details = nt.read().missing_link_details(T0);
    let senders = |oid: Oid| {
        details
            .iter()
            .find(|d| d.oid == oid && d.kind == LinkKind::LastGood)
            .map(|d| d.senders.clone())
    };
    assert_eq!(senders(e.oid()), Some(vec![Sender::Other(honest)]));
    let mut lg = [0u8; 32];
    lg[31] = 1;
    assert_eq!(senders(Oid(lg)), Some(vec![Sender::Under(minted.kid())]));
    let op1_last_goods: Vec<Oid> = MissingLink::fetch_order(&details)
        .into_iter()
        .filter(|o| details.iter().any(|d| d.oid == *o && d.key == op1))
        .collect();
    assert_eq!(op1_last_goods.first(), Some(&e.oid()));
}

/// What a thief of operator key `op` mints, each sent from `rogue`.
struct Minter<'a> {
    m: &'a mut Mesh,
    nt: &'a NodeTrust,
    op: &'static str,
    rogue: Source,
    /// The next `hlc` offset from T0, rising with `op`'s chain.
    at: u64,
}

impl Minter<'_> {
    fn next(&mut self) -> u64 {
        self.at += 4;
        hlc(T0) + self.at
    }

    /// NodeCert `c`, anchored by `op`'s Endorsement; both sent.
    fn anchor(&mut self, c: &SignedObject) {
        let at = self.next();
        let e = self.m.endorse(self.op, c, at);
        self.nt.insert_from(e, self.rogue).unwrap();
        self.nt.insert_from(c.clone(), self.rogue).unwrap();
        assert!(self.nt.contains(&c.oid()), "minted NodeCert not stored");
    }

    /// A NodeCert of `k` signed by the fresh operator key `by`.
    fn fresh_cert(&mut self, k: &SigningKey, by: &SigningKey, chain: &mut Chain) -> SignedObject {
        let at = self.next();
        let req = mint::join_request(k, &self.m.mesh, &by.kid(), "x", &mut self.m.rng);
        let validity = (T0 - DAY, T0 + 300 * DAY);
        mint::node_cert(by, chain, self.m.mesh, &req, "x", 3, validity, None, at).unwrap()
    }

    /// A fresh node key whose id sorts below `below`, certified by `op`
    /// itself or, with `fresh_operator`, by a fresh operator key that `op`
    /// endorses, sending one Revocation of itself that names a made-up
    /// `last_good`. Whether it waits.
    fn node(&mut self, below: Kid, fresh_operator: bool, tag: u32) -> (Kid, bool) {
        let k = loop {
            let k = SigningKey::generate(&mut self.m.rng);
            if k.kid() < below {
                break k;
            }
        };
        let c = if fresh_operator {
            let f = SigningKey::generate(&mut self.m.rng);
            self.fresh_cert(&k, &f, &mut Chain::new())
        } else {
            let at = self.next();
            let validity = (T0 - DAY, T0 + 300 * DAY);
            self.m.cert_for(&k, "x", self.op, validity, at)
        };
        self.anchor(&c);
        let mut lg = [0u8; 32];
        lg[24..28].copy_from_slice(&tag.to_be_bytes());
        let at = self.next();
        let rv = mint::revoke_self(
            &k,
            self.m.mesh,
            Revocation {
                subject: k.kid(),
                subject_kind: revoke::NODE,
                reason: revoke::COMPROMISE,
                effective: T0,
                last_good: Some(Oid(lg)),
                evidence: vec![],
            },
            at,
        )
        .unwrap();
        let waits = matches!(self.nt.insert_from(rv, self.rogue), Ok(v) if v.is_empty());
        (k.kid(), waits)
    }

    /// A fresh operator key, known from NodeCerts it signed that `op`
    /// endorses, which revokes itself naming the third as `last_good` and
    /// withholds the second: its walk breaks there.
    fn operator_with_a_gap(&mut self) -> Kid {
        let f = SigningKey::generate(&mut self.m.rng);
        let mut chain = Chain::new();
        let certs: Vec<SignedObject> = (0..3)
            .map(|_| {
                let k = SigningKey::generate(&mut self.m.rng);
                self.fresh_cert(&k, &f, &mut chain)
            })
            .collect();
        self.anchor(&certs[0]);
        self.anchor(&certs[2]);
        let at = self.next();
        let rv = mint::revoke_chained(
            &f,
            &mut chain,
            self.m.mesh,
            Revocation {
                subject: f.kid(),
                subject_kind: revoke::OPERATOR,
                reason: revoke::COMPROMISE,
                effective: T0,
                last_good: Some(certs[2].oid()),
                evidence: vec![],
            },
            at,
        )
        .unwrap();
        self.nt.insert_from(rv, self.rogue).unwrap();
        f.kid()
    }
}

/// Keys that one stolen operator key mints take one turn between them
/// (row 35 (e)): a thief of op2 mints node keys whose ids sort below n1's,
/// under op2 itself and under fresh operator keys it endorses, each with
/// a Revocation of itself naming a made-up `last_good`, and fresh operator
/// keys whose own Revocations break their walks, all sent from one allied
/// peer; it also endorses n1's NodeCert. All of them are vouched for by
/// op2 alone, so n1's honest `last_good` is in the first turn and the
/// first ask, and is stored. In turns by key it came after every minted
/// key. The full-size case (4096 keys) is the slow test below.
#[test]
fn keys_one_stolen_operator_key_minted_take_one_turn() {
    let mut m = Mesh::new(35_925);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let kid = |m: &Mesh, n: &str| m.nodes[n].key.kid();
    let (good, rv) = honest_self_revocation(&m);
    assert!(
        nt.insert_from(rv.clone(), Source::Peer(kid(&m, "n2")))
            .unwrap()
            .is_empty()
    );
    let n1 = kid(&m, "n1");
    let op2 = m.ops["op2"].key.kid();
    let rogue = Source::Peer(kid(&m, "n4"));
    let n1_cert = m.nodes["n1"].cert.clone();
    let e = m.endorse("op2", &n1_cert, hlc(T0) + 1);
    nt.insert_from(e, rogue).unwrap();
    let mut t = Minter {
        m: &mut m,
        nt: &nt,
        op: "op2",
        rogue,
        at: 8,
    };
    let mut minted = Vec::new();
    for i in 0..24 {
        let (k, waits) = t.node(n1, i % 3 == 2, i + 1);
        assert!(waits);
        minted.push(k);
    }
    let fresh: Vec<Kid> = (0..8).map(|_| t.operator_with_a_gap()).collect();
    let details = nt.read().missing_link_details(T0);
    let vouchers = |k: &Kid| {
        details
            .iter()
            .find(|d| d.key == *k)
            .map(|d| d.vouchers.clone())
    };
    for k in minted.iter().chain(&fresh) {
        assert_eq!(vouchers(k), Some(vec![op2]), "{k}");
    }
    let walks = details.iter().filter(|d| d.kind == LinkKind::Walk).count();
    assert_eq!(walks, fresh.len());
    let theirs = vouchers(&n1).unwrap();
    assert!(theirs.contains(&op2) && theirs.contains(&m.ops["op1"].key.kid()));
    let order = MissingLink::fetch_order(&details);
    let at = order.iter().position(|o| *o == good.oid()).unwrap();
    // One walk link and one `last_good` of op2's group, then n1's.
    assert!(at < 4, "honest last_good at {at} of {}", order.len());
    let first = std::sync::Mutex::new(None::<Vec<Oid>>);
    let peers = [(kid(&m, "n4"), false), (kid(&m, "n2"), true)];
    let g = good.clone();
    futures_lite_block_on(nt.fetch_missing_links(T0, &peers, |holds, ids| {
        first.lock().unwrap().get_or_insert(ids.clone());
        let give = *holds && ids.contains(&g.oid());
        let c = g.clone();
        async move { Some(if give { vec![c.encode()] } else { Vec::new() }) }
    }));
    let first = first.lock().unwrap().clone().unwrap();
    assert!(first[..4].contains(&good.oid()));
    assert!(nt.contains(&good.oid()));
    assert!(
        nt.contains(&rv.oid()),
        "the honest Revocation was not stored"
    );
}

/// The full-size case of `keys_one_stolen_operator_key_minted_take_one_turn`
/// (row 35 (e)): a thief of op2 mints and endorses 4096 node keys whose ids
/// sort below n1's, as many as one peer's bound lets wait, each with a
/// Revocation of itself naming a made-up `last_good`, all sent from one
/// allied peer. In turns by key n1's honest `last_good` came at place 4096,
/// past what the first round asks for; in turns by voucher it is asked for
/// in the first ask of the first round, and stored.
///
/// Slow (4096 keys minted, certified, endorsed and checked): run with
/// `--features slow-tests`.
#[test]
#[cfg_attr(
    not(feature = "slow-tests"),
    ignore = "slow: run with --features slow-tests"
)]
fn a_stolen_operator_keys_4096_minted_keys_do_not_hide_an_honest_last_good() {
    let mut m = Mesh::new(35_926);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let kid = |m: &Mesh, n: &str| m.nodes[n].key.kid();
    let (good, rv) = honest_self_revocation(&m);
    assert!(
        nt.insert_from(rv.clone(), Source::Peer(kid(&m, "n2")))
            .unwrap()
            .is_empty()
    );
    let n1 = kid(&m, "n1");
    let rogue = Source::Peer(kid(&m, "n4"));
    let mut t = Minter {
        m: &mut m,
        nt: &nt,
        op: "op2",
        rogue,
        at: 8,
    };
    let n = MAX_PENDING_REVOCATIONS_PER_PEER;
    for i in 0..n as u32 {
        assert!(t.node(n1, false, i + 1).1);
    }
    let details = nt.read().missing_link_details(T0);
    assert_eq!(details.len(), n + 1);
    let order = MissingLink::fetch_order(&details);
    let at = order.iter().position(|o| *o == good.oid()).unwrap();
    assert!(at < 3, "honest last_good at {at} of {}", order.len());
    let asked = std::sync::atomic::AtomicBool::new(false);
    let peers = [(kid(&m, "n4"), false), (kid(&m, "n2"), true)];
    let g = good.clone();
    futures_lite_block_on(nt.fetch_missing_links(T0, &peers, |holds, ids| {
        let want = ids.contains(&g.oid());
        asked.fetch_or(want, Ordering::SeqCst);
        let give = *holds && want;
        let c = g.clone();
        async move { Some(if give { vec![c.encode()] } else { Vec::new() }) }
    }));
    assert!(asked.load(Ordering::SeqCst), "never asked for");
    assert!(nt.contains(&good.oid()));
    assert!(
        nt.contains(&rv.oid()),
        "the honest Revocation was not stored"
    );
}

/// A Revocation of op2 by itself for compromise, naming `last_good`.
fn op2_revokes_itself(m: &mut Mesh, last_good: Oid, at: u64) -> SignedObject {
    let op2 = m.ops["op2"].key.kid();
    let o = m.ops.get_mut("op2").unwrap();
    mint::revoke_chained(
        &o.key,
        &mut o.chain,
        m.mesh,
        Revocation {
            subject: op2,
            subject_kind: revoke::OPERATOR,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: Some(last_good),
            evidence: vec![],
        },
        at,
    )
    .unwrap()
}

/// op2 is stolen. Its holder revokes it, naming as `last_good` an
/// Endorsement by op2 that this node lacks, and an honest peer sends that
/// Revocation; the thief mints `minted` node keys under op2, each with a
/// Revocation of itself naming a made-up `last_good`, and signs one more
/// Revocation of op2 naming a made-up `last_good`, all sent from an allied
/// peer whose id sorts ahead of the honest one's. Returns the honest
/// `last_good`'s place in the fetch order, the links in all, and whether
/// the first fetch call asked for it; it asserts that the honest
/// Revocation is then stored.
fn stolen_operator_keys_own_revocation(seed: u64, minted: usize) -> (usize, usize, bool) {
    let mut m = Mesh::new(seed);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    // Two peers that op2 did not certify, the thief's ahead.
    let mut peers = [m.nodes["n3"].key.kid(), m.nodes["n4"].key.kid()];
    peers.sort();
    let [rogue, honest] = peers;
    let k = SigningKey::generate(&mut m.rng);
    let c = m.cert_for(&k, "j2", "op1", (T0, T0 + 300 * DAY), hlc(T0));
    let good = m.endorse("op2", &c, hlc(T0) + 1);
    let rv = op2_revokes_itself(&mut m, good.oid(), hlc(T0) + 2);
    assert!(
        nt.insert_from(rv.clone(), Source::Peer(honest))
            .unwrap()
            .is_empty()
    );
    let mut t = Minter {
        m: &mut m,
        nt: &nt,
        op: "op2",
        rogue: Source::Peer(rogue),
        at: 8,
    };
    for i in 0..minted as u32 {
        assert!(t.node(Kid([0xff; 32]), false, i + 1).1);
    }
    let at = t.next();
    let mut lg = [0u8; 32];
    lg[31] = 1;
    let fake = op2_revokes_itself(&mut m, Oid(lg), at);
    assert!(matches!(nt.insert_from(fake, Source::Peer(rogue)), Ok(v) if v.is_empty()));
    let details = nt.read().missing_link_details(T0);
    assert_eq!(details.len(), minted + 2);
    let order = MissingLink::fetch_order(&details);
    let place = order.iter().position(|o| *o == good.oid()).unwrap();
    let asked = std::sync::atomic::AtomicBool::new(false);
    let g = good.clone();
    futures_lite_block_on(nt.fetch_missing_links(
        T0,
        &[(rogue, false), (honest, true)],
        |holds, ids| {
            let want = ids.contains(&g.oid());
            asked.fetch_or(want, Ordering::SeqCst);
            let give = *holds && want;
            let c = g.clone();
            async move { Some(if give { vec![c.encode()] } else { Vec::new() }) }
        },
    ));
    let asked = asked.load(Ordering::SeqCst);
    if asked {
        assert!(nt.contains(&good.oid()));
        assert!(
            nt.contains(&rv.oid()),
            "the honest Revocation was not stored"
        );
    }
    (place, order.len(), asked)
}

/// A stolen operator key's own honest Revocation of itself is not pushed
/// back by the keys the thief mints under it (row 35 (e)): they share the
/// key's group, but the key's own links take every other place of it. In
/// turns by key, the key's own first, op2's honest `last_good` came after
/// the thief's fake and all 24 minted keys' (place 25 of 26, counted
/// from 0); now it comes at place 2, third, after one of each. The full-size case is the slow test below.
#[test]
fn a_stolen_operator_keys_minted_keys_do_not_push_back_its_own_revocation() {
    let (place, total, asked) = stolen_operator_keys_own_revocation(35_927, 24);
    assert_eq!(total, 26);
    assert_eq!(place, 2, "honest last_good at place {place} of {total}");
    assert!(asked, "not asked for in the first fetch");
}

/// The full-size case of
/// `a_stolen_operator_keys_minted_keys_do_not_push_back_its_own_revocation`
/// (row 35 (e)): 4095 minted keys and the thief's fake fill the thief
/// peer's bound of waiting Revocations. In turns by key the honest
/// `last_good` came at place 4096 of 4097 (counted from 0), and was asked
/// for only in the second fetch; now it is at place 2, asked for in the
/// first, and stored.
///
/// Slow (4095 keys minted, certified, endorsed and checked): run with
/// `--features slow-tests`.
#[test]
#[cfg_attr(
    not(feature = "slow-tests"),
    ignore = "slow: run with --features slow-tests"
)]
fn a_stolen_operator_keys_4095_minted_keys_do_not_push_back_its_own_revocation() {
    let n = MAX_PENDING_REVOCATIONS_PER_PEER - 1;
    let (place, total, asked) = stolen_operator_keys_own_revocation(35_928, n);
    assert_eq!(total, n + 2);
    assert_eq!(place, 2, "honest last_good at place {place} of {total}");
    assert!(asked, "not asked for in the first fetch");
}

/// What the operators' alert shows when a thief of op2 floods it: op2's
/// holder revokes it, naming an Endorsement by op2 that no peer holds, and
/// n1 revokes itself naming one of its PeerRecords that no peer holds
/// either, both sent by an honest peer. The thief endorses n1's NodeCert
/// with op2, mints `minted` node keys under op2 whose ids sort below n1's,
/// each with a Revocation of itself naming a made-up `last_good`, and
/// `fresh` operator keys whose walks break, and signs one more Revocation
/// of op2 naming a made-up `last_good`, all sent from an allied peer that
/// holds nothing, which alone is asked. Returns the alert, the warnings
/// logged, the keys with links no peer held, n1's and op2's honest
/// `last_good`s, and op2's id.
fn alert_after_a_minting_thief(
    seed: u64,
    minted: usize,
    fresh: usize,
) -> (TrustAlerts, Vec<String>, usize, Oid, Oid, Kid) {
    let mut m = Mesh::new(seed);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let kid = |m: &Mesh, n: &str| m.nodes[n].key.kid();
    let (honest, rogue) = (kid(&m, "n2"), kid(&m, "n4"));
    let n1 = kid(&m, "n1");
    let op2 = m.ops["op2"].key.kid();
    let (g1, r1) = honest_self_revocation(&m);
    let k = SigningKey::generate(&mut m.rng);
    let c = m.cert_for(&k, "j2", "op1", (T0, T0 + 300 * DAY), hlc(T0));
    let g2 = m.endorse("op2", &c, hlc(T0) + 1);
    let r2 = op2_revokes_itself(&mut m, g2.oid(), hlc(T0) + 2);
    for r in [&r1, &r2] {
        assert!(
            nt.insert_from(r.clone(), Source::Peer(honest))
                .unwrap()
                .is_empty()
        );
    }
    let n1_cert = m.nodes["n1"].cert.clone();
    let e = m.endorse("op2", &n1_cert, hlc(T0) + 3);
    nt.insert_from(e, Source::Peer(rogue)).unwrap();
    let mut t = Minter {
        m: &mut m,
        nt: &nt,
        op: "op2",
        rogue: Source::Peer(rogue),
        at: 8,
    };
    for i in 0..minted as u32 {
        assert!(t.node(n1, false, i + 1).1);
    }
    for _ in 0..fresh {
        t.operator_with_a_gap();
    }
    let at = t.next();
    let mut lg = [0u8; 32];
    lg[31] = 1;
    let fake = op2_revokes_itself(&mut m, Oid(lg), at);
    assert!(matches!(nt.insert_from(fake, Source::Peer(rogue)), Ok(v) if v.is_empty()));
    let details = nt.read().missing_link_details(T0);
    let keys: BTreeSet<Kid> = details.iter().map(|d| d.key).collect();
    // n1 and op2, the minted keys and the fresh operator keys.
    assert_eq!(keys.len(), 2 + minted + fresh);
    let ((), lines) = Warnings::of(|| {
        futures_lite_block_on(
            nt.fetch_missing_links(T0, &[(rogue, ())], |_, _| async { Some(Vec::new()) }),
        );
    });
    (nt.alerts(), lines, keys.len(), g1.oid(), g2.oid(), op2)
}

/// Checks the alert of [`alert_after_a_minting_thief`]: whatever the thief
/// mints adds at most [`MAX_ALERT_KEYS_PER_GROUP`] keys to it, all in op2's
/// group, and a log line or two, while n1's and op2's honest gaps are both
/// listed; the keys left out are counted under op2.
fn check_minting_thiefs_alert(seed: u64, minted: usize, fresh: usize) {
    let (a, lines, keys, g1, g2, op2) = alert_after_a_minting_thief(seed, minted, fresh);
    let listed: BTreeSet<Kid> = a.missing_links.iter().map(|m| m.key).collect();
    assert_eq!(listed, a.missing_link_counts.keys().copied().collect());
    // op2's group lists op2 and 15 more; n1, which op1 vouches for too,
    // is listed in op1's, wherever it comes in op2's.
    assert!(
        listed.len() <= MAX_ALERT_KEYS_PER_GROUP + 1,
        "{} keys listed of {keys}",
        listed.len()
    );
    assert!(
        a.missing_links.len() <= (MAX_ALERT_KEYS_PER_GROUP + 1) * 2,
        "{} links listed",
        a.missing_links.len()
    );
    assert!(
        a.missing_links.iter().any(|m| m.oid == g1),
        "n1's gap hidden"
    );
    assert!(
        a.missing_links.iter().any(|m| m.oid == g2),
        "op2's gap hidden"
    );
    assert!(a.missing_link_counts.contains_key(&op2));
    // The rest are counted under op2, the only group with more keys.
    assert_eq!(a.unlisted_keys.keys().collect::<Vec<_>>(), vec![&op2]);
    assert_eq!(a.unlisted_keys[&op2].keys, keys - listed.len());
    assert_eq!(a.unlisted_keys[&op2].links, a.unlisted_keys[&op2].keys);
    // A line for each listed key, at most MAX_ALERT_WARNINGS and one for
    // the rest, and one for the keys left out.
    assert!(lines.len() <= MAX_ALERT_WARNINGS + 2, "{lines:?}");
    assert!(
        lines.iter().any(|l| l.contains("past the alert's")),
        "{lines:?}"
    );
}

/// A thief of an operator key floods no alert (row 53, draft): the alert
/// listed an entry for each made-up `last_good` and each broken walk of
/// each key the thief minted, 42 here, and thousands with 4096; it now
/// lists at most [`MAX_ALERT_KEYS_PER_GROUP`] keys of the stolen key's
/// group, the key's own first (the 16 minted operator keys' walk links
/// come before its `last_good`), and counts the rest. n1's and op2's
/// honest gaps are both listed: n1, which the thief endorsed, in op1's
/// group, past op2's first keys. The full-size case is the slow test
/// below.
#[test]
fn a_stolen_operator_keys_minted_keys_add_a_bounded_alert() {
    check_minting_thiefs_alert(35_933, 24, 16);
}

/// The full-size case of `a_stolen_operator_keys_minted_keys_add_a_bounded_alert`:
/// 4095 minted keys and the thief's fake fill the thief peer's bound of
/// waiting Revocations, and the alert still lists at most
/// [`MAX_ALERT_KEYS_PER_GROUP`] keys of op2's group, with n1's and op2's
/// honest gaps.
///
/// Slow (4095 keys minted, certified, endorsed and checked): run with
/// `--features slow-tests`.
#[test]
#[cfg_attr(
    not(feature = "slow-tests"),
    ignore = "slow: run with --features slow-tests"
)]
fn a_stolen_operator_keys_4095_minted_keys_add_a_bounded_alert() {
    check_minting_thiefs_alert(35_934, MAX_PENDING_REVOCATIONS_PER_PEER - 1, 0);
}

/// The store judges NodeKeys at the authenticator's clock (row 35 (b)):
/// one more than a rotation ahead of it is refused.
#[test]
fn nodekeys_are_judged_at_the_authenticators_clock() {
    let m = Mesh::new(35_912);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let k = &m.nodes["n1"].key;
    let ahead = mint::node_keys(
        k,
        m.mesh,
        1000,
        [7; 32],
        (T0 + 100 * DAY, T0 + 110 * DAY),
        hlc(T0),
    )
    .unwrap();
    assert!(
        nt.insert_from(ahead, Source::Peer(m.nodes["n2"].key.kid()))
            .is_err()
    );
}

// ---------------------------------------------------------------------------
// A round's link list against a long chain (§6.8 "Chain links").
// ---------------------------------------------------------------------------

/// A thief of op2's key grows its chain and makes its Revocations of itself
/// wait: `certs` NodeCerts of fresh node keys, each after an Endorsement of
/// it by the stolen key, sent from n4 (two chain statements each, all
/// stored, signed from `at` on), then `revs` Revocations of op2 by itself, each naming a made-up
/// `last_good`, half from n4 and half from n3 (one peer's bytes bound
/// holds about 3700 of them). Returns the first NodeCert and how many
/// Revocations wait.
fn long_chain_and_waiting_self_revocations(
    m: &mut Mesh,
    nt: &NodeTrust,
    at: u64,
    certs: usize,
    revs: usize,
) -> (SignedObject, usize) {
    let op2 = m.ops["op2"].key.kid();
    let (n3, n4) = (m.nodes["n3"].key.kid(), m.nodes["n4"].key.kid());
    let mut first = None;
    for i in 0..certs as u64 {
        let k = SigningKey::generate(&mut m.rng);
        let c = m.cert_for(&k, "x", "op2", (T0, T0 + 300 * DAY), at + 2 * i);
        let e = m.endorse("op2", &c, at + 2 * i + 1);
        assert!(!nt.insert_from(e, Source::Peer(n4)).unwrap().is_empty());
        assert!(
            !nt.insert_from(c.clone(), Source::Peer(n4))
                .unwrap()
                .is_empty()
        );
        first.get_or_insert(c);
    }
    let at = at + 2 * certs as u64 + 10;
    let mut waiting = 0;
    for i in 0..revs {
        let mut lg = [0u8; 32];
        lg[28..].copy_from_slice(&(i as u32 + 1).to_be_bytes());
        let o = m.ops.get_mut("op2").unwrap();
        let rv = mint::revoke_chained(
            &o.key,
            &mut o.chain,
            m.mesh,
            Revocation {
                subject: op2,
                subject_kind: revoke::OPERATOR,
                reason: revoke::COMPROMISE,
                effective: T0,
                last_good: Some(Oid(lg)),
                evidence: vec![],
            },
            at + i as u64,
        )
        .unwrap();
        let from = if i % 2 == 0 { n4 } else { n3 };
        if matches!(nt.insert_from(rv, Source::Peer(from)), Ok(v) if v.is_empty()) {
            waiting += 1;
        }
    }
    (first.unwrap(), waiting)
}

/// One stolen operator key's long chain and its many waiting Revocations of
/// itself leave a fetch round's link list, and the alert built from it,
/// within a bound of what the node holds plus what waits (§6.8 "Chain
/// links"): every link of the key shares one list of its chain. With a copy
/// of the chain for each link, 3744 Revocations and a chain of 8194 took
/// 1.8 GB and 68 s a round (a debug build). Every made-up `last_good` is still a link, and
/// every alert still shows the whole chain it leaves undecided; the alert
/// lists [`MAX_ALERT_LINKS_PER_KEY`] of the key's links and counts all.
fn a_long_chain_is_held_once_in_a_round(seed: u64, certs: usize, revs: usize) {
    let mut m = Mesh::new(seed);
    let (_d, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let op2 = m.ops["op2"].key.kid();
    let (cert, waiting) =
        long_chain_and_waiting_self_revocations(&mut m, &nt, hlc(T0), certs, revs);
    assert_eq!(waiting, revs);
    let details = nt.read().missing_link_details(T0);
    assert_eq!(details.len(), revs);
    let chain = details[0].undecided.len();
    assert!(chain >= 2 * certs, "{chain}");
    for d in &details {
        assert_eq!((d.key, d.kind), (op2, LinkKind::LastGood));
        assert_eq!(d.undecided.len(), chain);
        assert!(d.undecided.contains(&cert.oid()));
    }
    let bound = chain + revs;
    assert!(MissingLink::held_size(&details) <= bound);
    // No peer holds any: the alert keeps the key's first links with their
    // evidence, the chain shared alike, counts every link, and a second
    // round leaves it as it was.
    let peers = [(m.nodes["n2"].key.kid(), ())];
    for _ in 0..2 {
        futures_lite_block_on(
            nt.fetch_missing_links(T0, &peers, |_, _| async { Some(Vec::new()) }),
        );
        let a = nt.alerts();
        assert_eq!(a.missing_link_counts, BTreeMap::from([(op2, revs)]));
        let alerts = a.missing_links;
        assert_eq!(alerts.len(), MAX_ALERT_LINKS_PER_KEY);
        assert!(alerts.iter().all(|a| a.undecided.len() == chain));
        assert!(alerts.iter().all(|a| a.undecided.contains(&cert.oid())));
        assert!(MissingLink::held_size(&alerts) <= bound);
        assert!(MissingLink::same_lists(&alerts, &{
            let listed: BTreeSet<Oid> = alerts.iter().map(|a| a.oid).collect();
            let mut d = details.clone();
            d.retain(|x| listed.contains(&x.oid));
            // As the alert does, leave out who sent and who vouches.
            d.iter_mut().for_each(|x| {
                x.senders.clear();
                x.vouchers.clear();
            });
            d
        }));
    }
    // The chain grows by two: the next round's alert shows them.
    let before = nt.alerts().missing_links;
    let later = hlc(T0) + 2 * (certs + revs) as u64 + 100;
    long_chain_and_waiting_self_revocations(&mut m, &nt, later, 1, 0);
    futures_lite_block_on(nt.fetch_missing_links(T0, &peers, |_, _| async { Some(Vec::new()) }));
    let after = nt.alerts().missing_links;
    assert_eq!(after.len(), MAX_ALERT_LINKS_PER_KEY);
    assert!(!MissingLink::same_lists(&before, &after));
    assert!(after.iter().all(|a| a.undecided.len() == chain + 2));
}

/// [`a_long_chain_is_held_once_in_a_round`] at a size CI runs in about a
/// second: a chain of 512 statements and more, and 512 waiting
/// Revocations.
#[test]
fn a_long_chain_is_held_once_in_a_round_quick() {
    a_long_chain_is_held_once_in_a_round(35_930, 256, 512);
}

/// [`a_long_chain_is_held_once_in_a_round`] at the size of the attack:
/// 4096 waiting Revocations and a chain of 8192 statements and more. Slow (about
/// 16,000 statements signed and checked): run with `--features
/// slow-tests`.
#[test]
#[cfg_attr(
    not(feature = "slow-tests"),
    ignore = "slow: run with --features slow-tests"
)]
fn a_long_chain_is_held_once_in_a_round_at_attack_size() {
    a_long_chain_is_held_once_in_a_round(35_931, 4096, 4096);
}

fn futures_lite_block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

// ---------------------------------------------------------------------------
// Waiting rows per sender (row 35 (f)).
// ---------------------------------------------------------------------------

/// NodeCerts nobody endorsed wait as pending, at most 256 per sending
/// peer; the rows on disk follow the set, so a restart holds no more.
#[test]
fn waiting_rows_follow_the_per_peer_bound() {
    let mut m = Mesh::new(35_909);
    let (dir, nt) = open(&m);
    clock(&nt, T0, ClockState::Synced);
    let p = m.nodes["n1"].key.kid();
    for i in 0..MAX_PENDING_PER_PEER as u64 + 40 {
        let o = SigningKey::generate(&mut m.rng);
        let k = SigningKey::generate(&mut m.rng);
        let req = mint::join_request(&k, &m.mesh, &o.kid(), "junk", &mut m.rng);
        let c = mint::node_cert(
            &o,
            &mut Chain::new(),
            m.mesh,
            &req,
            "junk",
            3,
            (T0, T0 + 300 * DAY),
            None,
            hlc(T0 + i),
        )
        .unwrap();
        assert!(nt.insert_from(c, Source::Peer(p)).unwrap().is_empty());
    }
    assert_eq!(nt.read().pending_len(), MAX_PENDING_PER_PEER);
    // The rows on disk follow the set.
    let rows: i64 = rusqlite::Connection::open(dir.path().join("trust.db"))
        .unwrap()
        .query_row("SELECT COUNT(*) FROM pending", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows as usize, MAX_PENDING_PER_PEER);
    assert!(
        !nt.cut_off(&p),
        "40 dropped NodeCerts are within the budget"
    );
    // The dropped NodeCerts count as junk (§9.4): some 200 more pass it.
    for i in 0..200u64 {
        let o = SigningKey::generate(&mut m.rng);
        let k = SigningKey::generate(&mut m.rng);
        let req = mint::join_request(&k, &m.mesh, &o.kid(), "junk", &mut m.rng);
        let c = mint::node_cert(
            &o,
            &mut Chain::new(),
            m.mesh,
            &req,
            "junk",
            3,
            (T0, T0 + 300 * DAY),
            None,
            hlc(T0 + 1000 + i),
        )
        .unwrap();
        let _ = nt.insert_from(c, Source::Peer(p));
    }
    assert!(nt.cut_off(&p));
    drop(nt);
    let nt = NodeTrust::open(dir.path(), m.genesis_trust()).unwrap();
    assert!(nt.read().pending_len() <= MAX_PENDING_PER_PEER);
}
