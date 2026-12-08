//! Directory records go to each neighbour in STATE_DELTAs sized to that
//! session's link frame, one after another, with a time limit from the
//! link's rate: the records a session's start sends and every flood alike.
//! Each neighbour has its own outbox, which holds one record per address,
//! the newest: a slow neighbour holds back no other, and what waits for
//! it stays bounded.
//!
//! From the review of #86 (findings 1 to 3).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use mm_net::PeerId;
use mm_node::PeerAddr;

use super::*;
use crate::node::{
    DELTA_BASE_TIMEOUT, DELTA_MAX_TIMEOUT, FLOOD_MAX_FRAME, Neighbour, Outbox, RecordKey,
    delta_frame_len, delta_timeout, flood_batches, lock,
};

/// A Severe link's frame (`mm_net::LinkClass::Severe`).
const SEVERE_FRAME: usize = 16 * 1024;

/// Records of the given material sizes, versions 1, 2, ...
fn records(sizes: &[usize]) -> Vec<(u64, Vec<u8>)> {
    sizes
        .iter()
        .enumerate()
        .map(|(i, n)| (i as u64 + 1, vec![i as u8; *n]))
        .collect()
}

/// The encoded frame of a STATE_DELTA of `batch`.
fn frame_of(batch: &[(u64, Vec<u8>)]) -> usize {
    mm_net::frame::encode(&MailCore::delta_request(batch).to_value()).len()
}

/// Every batch's frame fits the link's frame unless it holds one record
/// too large for it; no batch could have taken the next record; and the
/// batches hold every record once, in order.
#[test]
fn delta_batches_fill_the_link_frame_and_no_more() {
    let sizes: Vec<usize> = (0..300)
        .map(|i| [10, 700, 3000, 9000, 40][i % 5] + i)
        .collect();
    let all = records(&sizes);
    for frame in [SEVERE_FRAME, 64 * 1024, FLOOD_MAX_FRAME, 4096] {
        let batches = flood_batches(all.clone(), frame);
        let mut seen = Vec::new();
        for (i, b) in batches.iter().enumerate() {
            assert!(!b.is_empty());
            let real = frame_of(b);
            assert!(real <= delta_frame_len(b), "the bound holds the real frame");
            assert!(
                real <= frame || b.len() == 1,
                "batch {i} at frame {frame}: {real} bytes"
            );
            if let Some(next) = batches.get(i + 1) {
                let mut more = b.clone();
                more.push(next[0].clone());
                assert!(delta_frame_len(&more) > frame, "batch {i} could take more");
            }
            seen.extend(b.iter().map(|r| r.0));
        }
        let want: Vec<u64> = all.iter().map(|r| r.0).collect();
        assert_eq!(seen, want, "every record once, in order");
    }
    // A record over the frame goes alone; nothing gives no batch.
    let b = flood_batches(records(&[100, 20_000, 100]), SEVERE_FRAME);
    assert_eq!(b.iter().map(Vec::len).collect::<Vec<_>>(), vec![1, 1, 1]);
    assert!(flood_batches(Vec::new(), SEVERE_FRAME).is_empty());
    assert_eq!(flood_batches(records(&[5]), 1).len(), 1);
}

/// An outbox holds one record per address, the newest, in the place the
/// address was first queued; once taken, an older or equal one does not
/// queue again and a newer one does, unless the batch is taken back.
#[test]
fn an_outbox_keeps_the_newest_record_per_address() {
    let key = |a: &str| RecordKey::Address(a.into());
    let plain = |b: Vec<(RecordKey, u64, Vec<u8>)>| -> Vec<(u64, Vec<u8>)> {
        b.into_iter().map(|(_, v, m)| (v, m)).collect()
    };
    let mut o = Outbox::default();
    o.put(&key("a"), 1, b"a1");
    o.put(&key("b"), 5, b"b5");
    o.put(&key("a"), 3, b"a3");
    o.put(&key("a"), 2, b"a2");
    o.put(&key("b"), 5, b"b5 again");
    assert_eq!(
        plain(o.take(FLOOD_MAX_FRAME)),
        vec![(3, b"a3".to_vec()), (5, b"b5".to_vec())]
    );
    assert!(o.take(FLOOD_MAX_FRAME).is_empty());
    for (k, v) in [("a", 3), ("a", 1), ("b", 5), ("b", 2)] {
        o.put(&key(k), v, b"given");
    }
    assert!(o.take(FLOOD_MAX_FRAME).is_empty(), "given already");
    o.put(&key("a"), 4, b"a4");
    let batch = o.take(FLOOD_MAX_FRAME);
    assert_eq!(plain(batch.clone()), vec![(4, b"a4".to_vec())]);
    // Not answered: taken back, it queues again, behind a newer b.
    o.put(&key("b"), 6, b"b6");
    o.retake(batch);
    assert_eq!(
        plain(o.take(FLOOD_MAX_FRAME)),
        vec![(6, b"b6".to_vec()), (4, b"a4".to_vec())]
    );
}

/// Records the neighbour already got from this session, at those versions,
/// are not sent again: a flood of them sends nothing.
#[test]
fn records_a_neighbour_holds_are_not_sent_again() {
    let m = Mesh::new(3);
    let slow = m.neighbour(&m.n2);
    let held = m.held();
    m.wait_sent(&slow, 0, held.len());
    m.n1.core.flood(held.clone());
    m.n1.core.flood(vec![(held[0].0 + 1, held[0].1.clone())]);
    let got = m.wait_sent(&slow, held.len(), 1);
    assert_eq!(got, vec![held[0].0 + 1]);
}

/// The time limit of a delta grows with its size over the link's rate,
/// twice over, above the time any request gets, up to ten minutes; with
/// no usable rate it assumes 9.6 kbit/s.
#[test]
fn a_delta_gets_time_for_its_size_at_the_link_rate() {
    let ms = |d: Duration| d.as_millis() as u64;
    let base = ms(DELTA_BASE_TIMEOUT);
    // 16 KiB at 9 kbit/s: 14.6 s on the wire, 29.2 s allowed.
    assert_eq!(ms(delta_timeout(SEVERE_FRAME, Some(9.0))), base + 29_128);
    // 256 KiB at 50 Mbit/s: 84 ms.
    assert_eq!(
        ms(delta_timeout(FLOOD_MAX_FRAME, Some(50_000.0))),
        base + 84
    );
    let assumed = delta_timeout(SEVERE_FRAME, Some(9.6));
    for bad in [
        None,
        Some(0.0),
        Some(-3.0),
        Some(f64::NAN),
        Some(f64::INFINITY),
    ] {
        assert_eq!(delta_timeout(SEVERE_FRAME, bad), assumed, "{bad:?}");
    }
    // 256 KiB with nothing known: 437 s allowed, where a fixed 60 s
    // limit could not carry it under 35 kbit/s.
    assert!(delta_timeout(FLOOD_MAX_FRAME, None) > Duration::from_secs(60 + 436));
    // A peer that answers slowly cannot stretch it past ten minutes.
    assert_eq!(delta_timeout(1 << 20, Some(1.0)), DELTA_MAX_TIMEOUT);
}

/// Three nodes: n1 with accounts, n2 on a link n1's operator rates at
/// 9 kbit/s (a Severe link, 16 KiB frames), n3 on loopback (a LAN link).
/// Only n1 dials.
struct Mesh {
    _rt: tokio::runtime::Runtime,
    _tmp: tempfile::TempDir,
    n1: MailNode,
    n2: MailNode,
    n3: MailNode,
}

/// Starts node `name` with accounts `locals`, a device enrolled for each.
fn start_with_devices(
    rt: &tokio::runtime::Runtime,
    mesh: MeshId,
    entries: &[NodeEntry],
    name: &str,
    locals: &[String],
    dir: &std::path::Path,
    clock: Arc<TestClock>,
) -> MailNode {
    let locals: Vec<&str> = locals.iter().map(String::as_str).collect();
    let node = start(rt, mesh, name, &locals, entries, dir, clock);
    let home = Kid(node.core.id().0);
    let issued = now_ms();
    for local in &locals {
        let (cert, bundle) = device_secrets(local, name, home).enrolment(&mesh, issued);
        node.core.admit_device(&cert, Some(&bundle)).unwrap();
    }
    node
}

impl Mesh {
    /// n1 with `accounts` accounts, n2 and n3 with none.
    fn new(accounts: usize) -> Self {
        Self::build(accounts, 0, Duration::ZERO)
    }

    /// n1 with `accounts` accounts and n2 with `n2_accounts`; each of n1's
    /// deltas waits `pause` in flight (a slow link).
    fn build(accounts: usize, n2_accounts: usize, pause: Duration) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock::default());
        let mesh = MeshId(seed("mesh"));
        let entries = vec![node_entry("n1"), node_entry("n2"), node_entry("n3")];
        let names = |p: &str, n: usize| (0..n).map(|i| format!("{p}{i}")).collect::<Vec<_>>();
        let go = |name: &str, locals: &[String]| {
            start_with_devices(&rt, mesh, &entries, name, locals, tmp.path(), clock.clone())
        };
        let n1 = go("n1", &names("u", accounts));
        lock(&n1.core.faults.sent).pause = pause;
        let n2 = go("n2", &names("w", n2_accounts));
        let n3 = go("n3", &[]);
        for (to, rate) in [(&n2, Some(9)), (&n3, None)] {
            n1.handle
                .add_peer(PeerAddr {
                    id: PeerId(to.core.id().0),
                    name: to.core.name().to_owned(),
                    addr: to.handle.local_addr().unwrap(),
                    link_rate_kbps: rate,
                })
                .unwrap();
        }
        Self {
            _rt: rt,
            _tmp: tmp,
            n1,
            n2,
            n3,
        }
    }

    /// n1's live session to `to`.
    fn neighbour(&self, to: &MailNode) -> Neighbour {
        let peer = PeerId(to.core.id().0);
        let until = Instant::now() + Duration::from_secs(20);
        loop {
            let found = lock(&self.n1.core.sessions)
                .iter()
                .find(|n| n.session.peer() == peer && !n.session.is_closed())
                .cloned();
            if let Some(n) = found {
                return n;
            }
            assert!(Instant::now() < until, "no session to {}", to.core.name());
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// n1's own records, as it holds them now.
    fn held(&self) -> Vec<(u64, Vec<u8>)> {
        self.n1
            .core
            .records()
            .into_iter()
            .map(|(_, v, m)| (v, m))
            .collect()
    }

    fn sent(&self) -> std::sync::MutexGuard<'_, SentDeltas> {
        lock(&self.n1.core.faults.sent)
    }

    /// The deltas n1 sent on `session`, in order.
    fn deltas(&self, session: u64) -> Vec<Delta> {
        self.sent()
            .deltas
            .iter()
            .filter(|d| d.session == session)
            .cloned()
            .collect()
    }

    /// The versions n1 sent on `session`, in order.
    fn versions(&self, session: u64) -> Vec<u64> {
        self.deltas(session)
            .iter()
            .flat_map(|d| d.versions.clone())
            .collect()
    }

    /// Whether n1's sender for `n` has stopped, all its deltas answered.
    fn idle(&self, n: &Neighbour) -> bool {
        !lock(&n.outbox).draining
            && self
                .sent()
                .in_flight
                .get(&n.session.id())
                .is_none_or(|f| f.0 == 0)
    }

    /// Waits until n1 sent at least `count` versions to `n` in all, and
    /// its sender stopped; returns the versions after the first `skip`.
    fn wait_sent(&self, n: &Neighbour, skip: usize, count: usize) -> Vec<u64> {
        let until = Instant::now() + Duration::from_secs(20);
        loop {
            let got = self.versions(n.session.id());
            if got.len() >= skip + count && self.idle(n) {
                return got[skip..].to_vec();
            }
            assert!(
                Instant::now() < until,
                "waiting on session {}: {got:?}",
                n.session.id()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Checks every delta n1 sent to `n`: its frame fits `frame` (or holds
    /// one record), its time limit covers it at `kbps` where that is the
    /// rate (else at least the base), and only one was in flight on the
    /// session at a time. Returns how many there were.
    fn check_deltas(&self, n: &Neighbour, frame: usize, kbps: Option<f64>) -> usize {
        let deltas = self.deltas(n.session.id());
        for d in &deltas {
            assert!(
                d.frame <= frame || d.versions.len() == 1,
                "a {}-byte delta on a {frame}-byte link",
                d.frame
            );
            let least = kbps.map_or(DELTA_BASE_TIMEOUT, |k| delta_timeout(d.frame, Some(k)));
            assert!(d.timeout >= least, "{d:?}");
        }
        assert_eq!(
            self.sent().in_flight.get(&n.session.id()).map(|f| f.1),
            Some(1),
            "one delta at a time"
        );
        deltas.len()
    }
}

/// `records` at versions raised by `by`.
fn raised(records: &[(u64, Vec<u8>)], by: u64) -> Vec<(u64, Vec<u8>)> {
    records.iter().map(|(v, m)| (v + by, m.clone())).collect()
}

/// The records a session's start sends, and a flood, go to a neighbour on
/// a Severe link in 16 KiB frames with time for 9 kbit/s, and to one on a
/// LAN link in larger frames: one at a time on each, and all of them, in
/// order. The Severe neighbour takes them.
#[test]
fn records_go_to_each_neighbour_in_frames_of_its_link_one_at_a_time() {
    let m = Mesh::new(40);
    let held = m.held();
    let total: usize = held.iter().map(|r| r.1.len()).sum();
    assert!(
        total > 2 * SEVERE_FRAME,
        "{total} bytes of records span frames"
    );
    let versions: Vec<u64> = held.iter().map(|r| r.0).collect();
    let slow = m.neighbour(&m.n2);
    let fast = m.neighbour(&m.n3);
    assert_eq!(slow.session.link().max_frame, SEVERE_FRAME);

    // The session's start.
    assert_eq!(m.wait_sent(&slow, 0, versions.len()), versions);
    assert_eq!(m.wait_sent(&fast, 0, versions.len()), versions);
    let slow_n = m.check_deltas(&slow, SEVERE_FRAME, Some(9.0));
    let fast_n = m.check_deltas(&fast, FLOOD_MAX_FRAME, None);
    assert!(slow_n >= 3 && fast_n < slow_n, "{slow_n} and {fast_n}");

    // A flood of every record at a raised version.
    let flood = raised(&held, 1000);
    let flooded: Vec<u64> = flood.iter().map(|r| r.0).collect();
    m.n1.core.flood(flood);
    let n = versions.len();
    assert_eq!(m.wait_sent(&slow, n, flooded.len()), flooded);
    assert_eq!(m.wait_sent(&fast, n, flooded.len()), flooded);
    assert!(m.check_deltas(&slow, SEVERE_FRAME, Some(9.0)) >= 2 * slow_n);
    m.check_deltas(&fast, FLOOD_MAX_FRAME, None);

    // n2 took them: it serves u0's record as n1 does.
    let address = "u0@n1".to_owned();
    assert_eq!(
        m.n2.core.lookup(std::slice::from_ref(&address)),
        m.n1.core.lookup(std::slice::from_ref(&address))
    );
}

/// While one neighbour's sender is busy (a slow link still carrying
/// earlier deltas), a flood still reaches the other at once, whichever
/// comes first in the list; the busy one gets it once its sender is free.
#[test]
fn a_neighbour_whose_sender_is_busy_holds_back_no_other() {
    let m = Mesh::new(1);
    let a = m.neighbour(&m.n2);
    let b = m.neighbour(&m.n3);
    let start = m.held().len();
    m.wait_sent(&a, 0, start);
    m.wait_sent(&b, 0, start);
    for (i, (busy, free)) in [(&a, &b), (&b, &a)].into_iter().enumerate() {
        let skip = start + i;
        let version = 1000 + i as u64;
        lock(&busy.outbox).draining = true;
        m.n1.core.flood(vec![(version, vec![7u8; 100])]);
        assert_eq!(m.wait_sent(free, skip, 1), vec![version]);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(
            m.versions(busy.session.id()).len(),
            skip,
            "nothing goes while its sender is busy"
        );
        lock(&busy.outbox).draining = false;
        m.n1.core.drain(busy);
        assert_eq!(m.wait_sent(busy, skip, 1), vec![version]);
    }
}

/// A record superseded while it waits for a busy neighbour never goes:
/// the neighbour gets each address once, at its newest version, however
/// many floods came meanwhile.
#[test]
fn a_record_superseded_while_it_waits_never_goes() {
    let m = Mesh::new(2);
    let slow = m.neighbour(&m.n2);
    let held = m.held();
    let start = held.len();
    m.wait_sent(&slow, 0, start);
    lock(&slow.outbox).draining = true;
    for by in [1, 3, 2, 3] {
        m.n1.core.flood(raised(&held, by));
    }
    m.n1.core.flood(vec![(9, vec![7u8; 100])]);
    assert_eq!(lock(&slow.outbox).order.len(), start + 1, "one per address");
    lock(&slow.outbox).draining = false;
    m.n1.core.drain(&slow);
    let mut want: Vec<u64> = held.iter().map(|r| r.0 + 3).collect();
    want.push(9);
    assert_eq!(m.wait_sent(&slow, start, want.len()), want);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(m.versions(slow.session.id()).len(), start + want.len());
}

/// A delta that fails while its session stays up is sent once more; one
/// that fails twice goes back in the outbox behind the deltas after it,
/// which still go, and is sent again after them.
#[test]
fn a_failed_delta_is_sent_once_more() {
    let m = Mesh::new(1);
    let a = m.neighbour(&m.n2);
    let b = m.neighbour(&m.n3);
    let start = m.held().len();
    m.wait_sent(&a, 0, start);
    m.wait_sent(&b, 0, start);
    // n2's sender is held, so the failures fall on n3's deltas.
    lock(&a.outbox).draining = true;
    m.sent().fail = 1;
    m.n1.core.flood(vec![(500, vec![7u8; 100])]);
    assert_eq!(m.wait_sent(&b, start, 2), vec![500, 500]);
    // Two failures: back in the outbox, and the next batch goes first. A
    // 300 KB record fills any frame alone.
    m.sent().fail = 2;
    m.n1.core
        .flood(vec![(501, vec![7u8; 300_000]), (502, vec![8u8; 100])]);
    assert_eq!(m.wait_sent(&b, start + 2, 4), vec![501, 501, 502, 501]);
    lock(&a.outbox).draining = false;
    m.n1.core.drain(&a);
    assert_eq!(m.wait_sent(&a, start, 3), vec![500, 501, 502]);
}

/// A flood that comes while a session's start is still sending its
/// records joins the same outbox: one delta at a time on the link, and
/// every address goes last at its newest version, the records still
/// waiting sent once.
#[test]
fn a_flood_during_the_session_start_joins_its_outbox() {
    let m = Mesh::build(40, 0, Duration::from_millis(40));
    let slow = m.neighbour(&m.n2);
    let held = m.held();
    m.n1.core.flood(raised(&held, 1000));
    let until = Instant::now() + Duration::from_secs(20);
    while !(m.idle(&slow) && !m.deltas(slow.session.id()).is_empty()) {
        assert!(Instant::now() < until, "waiting on the Severe session");
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut last: HashMap<String, u64> = HashMap::new();
    let mut sent = 0;
    for d in m.deltas(slow.session.id()) {
        for (v, a) in d.versions.iter().zip(d.addresses) {
            last.insert(a.expect("a record"), *v);
            sent += 1;
        }
    }
    assert_eq!(last.len(), held.len());
    assert!(last.values().all(|v| *v > 1000), "{last:?}");
    assert!(sent < 2 * held.len(), "waiting records went once: {sent}");
    assert!(m.check_deltas(&slow, SEVERE_FRAME, Some(9.0)) >= 3);
}

/// Records a neighbour sends go on to the others, not back to it.
#[test]
fn a_flood_skips_the_neighbour_it_came_from() {
    let m = Mesh::build(1, 1, Duration::ZERO);
    let from = m.neighbour(&m.n2);
    let other = m.neighbour(&m.n3);
    // n1's own record at each start (n2's may follow, as n1 learns it).
    m.wait_sent(&from, 0, 1);
    m.wait_sent(&other, 0, 1);
    // n2's own record, at a version n1 has not seen, as n2 sends it.
    let (_, v, w0) = m.n2.core.records().pop().expect("n2's record");
    let fresh = (v + 1000, w0);
    m.n1.core
        .node_request(
            PeerId(m.n2.core.id().0),
            &MailCore::delta_request(std::slice::from_ref(&fresh)),
        )
        .unwrap();
    let until = Instant::now() + Duration::from_secs(20);
    while !m.versions(other.session.id()).contains(&fresh.0) {
        assert!(Instant::now() < until, "n2's record reaches n3");
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        !m.versions(from.session.id()).contains(&fresh.0),
        "n2's record went back to n2"
    );
}
