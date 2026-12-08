//! Discovery and the authenticator share the node's trust set, and std's
//! `RwLock` lets no new reader in while a writer waits. So the two must
//! take their locks in one order: the trust set first, then discovery's
//! state. A beacon-shaped datagram, which anyone on the LAN can send, once
//! locked discovery's state and then read the trust set, while a handshake
//! read the trust set and then built its Hello, which locked discovery's
//! state: with a writer queued between them, all three waited for good.
//!
//! These tests run the real `Discovery`, its Hello source and the shared
//! trust set from plain threads, and fail (rather than hang) when the
//! threads stop making progress.

use crate::common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use common::Net;
use mm_admission::NodeId;
use mm_admission::TrustSet;
use mm_admission::beacon;
use mm_admission::net::{HelloSource, system_clock};
use mm_admission::rng::SeededRng;
use mm_admission::sig::Signer;
use mm_discovery::lan::BoxFuture;
use mm_discovery::{Dialer, Discovery, DiscoveryConfig, hello_source};
use mm_node::Spawner;
use mm_testkit::LinkProfile;

/// A dialer that dials nothing.
struct NoDialer;

impl Dialer for NoDialer {
    fn dial(&self, _: NodeId, _: &str, _: SocketAddr) {}

    fn probe(&self, _: NodeId, _: &str, _: SocketAddr) -> BoxFuture<'_, bool> {
        Box::pin(async { false })
    }

    fn connected(&self) -> Vec<NodeId> {
        Vec::new()
    }
}

struct Rig {
    disc: Arc<Discovery>,
    trust: Arc<RwLock<TrustSet>>,
    hello: HelloSource,
    /// A valid beacon from N2, an allied node.
    beacon: Vec<u8>,
    /// A beacon-shaped datagram under a key nobody holds.
    junk: Vec<u8>,
    from: SocketAddr,
}

fn rig(seed: u64) -> Rig {
    let net = Net::new(seed, LinkProfile::perfect());
    let boot = net.boot("N1");
    let key = boot.kit.disc_key.clone().unwrap();
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let disc = Discovery::new(
        DiscoveryConfig::new(boot.identity().kid()),
        Some(key.clone()),
        trust.clone(),
        system_clock(),
    );
    // Discovery's own loops are not run: these tests drive it by hand.
    // The dialer lets `review` and `on_datagram` go all the way.
    let spawn: Spawner = Arc::new(|_| {});
    disc.start(Arc::new(NoDialer), None, None, spawn);
    let n2 = net.id("N2");
    let sent_from: SocketAddr = "10.0.0.2:47700".parse().unwrap();
    let mut rng = SeededRng::new(seed);
    let beacon = beacon::build(&key, 0, sent_from, &n2, &mut rng).to_vec();
    let other = beacon::DiscKey {
        epoch: key.epoch + 1,
        key: [0x5a; 32],
    };
    let junk = beacon::build(&other, 0, sent_from, &n2, &mut rng).to_vec();
    Rig {
        hello: hello_source(&disc),
        disc,
        trust,
        beacon,
        junk,
        from: "10.0.0.2:51000".parse().unwrap(),
    }
}

/// Waits up to `limit` for `n` messages; returns the names received.
fn finished(rx: &mpsc::Receiver<&'static str>, n: usize, limit: Duration) -> Vec<&'static str> {
    let deadline = Instant::now() + limit;
    let mut done = Vec::new();
    while done.len() < n {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        match rx.recv_timeout(left) {
            Ok(name) => done.push(name),
            Err(_) => break,
        }
    }
    done.sort_unstable();
    done
}

/// The order that closed the cycle on the old code, forced step by step:
/// H holds a read lock on the trust set and builds the Hello there (as the
/// responder's judge did); W queues to write; then discovery gets to work
/// (`work`). Every one of them must finish.
fn forced(work: Work) -> Vec<&'static str> {
    let r = Arc::new(rig(41));
    let (tx, rx) = mpsc::channel::<&'static str>();

    let (held_tx, held_rx) = mpsc::channel::<()>();
    {
        let (r, tx) = (r.clone(), tx.clone());
        thread::spawn(move || {
            let guard = r.trust.read().unwrap();
            held_tx.send(()).unwrap();
            // Long enough for W to queue and discovery to lock its state.
            thread::sleep(Duration::from_millis(400));
            let _hello = (r.hello)();
            drop(guard);
            let _ = tx.send("hello");
        });
    }
    held_rx.recv().unwrap();
    {
        let (r, tx) = (r.clone(), tx.clone());
        thread::spawn(move || {
            drop(r.trust.write().unwrap());
            let _ = tx.send("writer");
        });
    }
    thread::sleep(Duration::from_millis(100));
    {
        let (r, tx) = (r.clone(), tx.clone());
        thread::spawn(move || {
            work(&r);
            let _ = tx.send("discovery");
        });
    }
    drop(tx);
    finished(&rx, 3, Duration::from_secs(5))
}

/// One step of a worker thread.
type Work = fn(&Rig);

const ALL: [&str; 3] = ["discovery", "hello", "writer"];

#[test]
fn a_hello_built_under_the_trust_lock_waits_out_a_writer_and_a_beacon() {
    let done = forced(|r| r.disc.on_datagram(r.from, &r.beacon));
    assert_eq!(done, ALL, "stuck: a beacon, a Hello and a trust writer");
}

#[test]
fn a_hello_built_under_the_trust_lock_waits_out_a_writer_and_a_beacon_nobody_can_verify() {
    let done = forced(|r| r.disc.on_datagram(r.from, &r.junk));
    assert_eq!(
        done, ALL,
        "stuck: an outsider's datagram, a Hello and a trust writer"
    );
}

#[test]
fn a_hello_built_under_the_trust_lock_waits_out_a_writer_and_a_tick() {
    let done = forced(|r| r.disc.tick());
    assert_eq!(done, ALL, "stuck: a tick, a Hello and a trust writer");
}

/// Everything that takes the two locks, free-running side by side with a
/// trust writer, for a while: datagrams from an allied node and from an
/// outsider, ticks, reviews, Hellos built under the trust set's read lock,
/// and a reader that takes the trust set and then discovery's state (the
/// one allowed order). On the old code this wedged within half a second.
#[test]
fn free_running_beacons_ticks_reviews_hellos_and_writers_never_wedge() {
    let r = Arc::new(rig(42));
    let stop = Arc::new(AtomicBool::new(false));
    let rounds: Arc<Vec<AtomicU64>> = Arc::new((0..6).map(|_| AtomicU64::new(0)).collect());
    let (tx, rx) = mpsc::channel::<&'static str>();
    let workers: [(&'static str, Work); 6] = [
        ("beacon", |r| r.disc.on_datagram(r.from, &r.beacon)),
        ("junk", |r| r.disc.on_datagram(r.from, &r.junk)),
        ("tick", |r| r.disc.tick()),
        ("review", |r| r.disc.review()),
        ("hello", |r| {
            let _g = r.trust.read().unwrap();
            let _ = (r.hello)();
        }),
        ("trust then state", |r| {
            let _g = r.trust.read().unwrap();
            let _ = r.disc.current_key();
        }),
    ];
    for (i, (name, work)) in workers.into_iter().enumerate() {
        let (r, stop, rounds, tx) = (r.clone(), stop.clone(), rounds.clone(), tx.clone());
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                work(&r);
                rounds[i].fetch_add(1, Ordering::Relaxed);
            }
            let _ = tx.send(name);
        });
    }
    {
        let (r, stop, tx) = (r.clone(), stop.clone(), tx.clone());
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                drop(r.trust.write().unwrap());
                thread::yield_now();
            }
            let _ = tx.send("writer");
        });
    }
    drop(tx);
    thread::sleep(Duration::from_millis(1500));
    stop.store(true, Ordering::Relaxed);
    let done = finished(&rx, 7, Duration::from_secs(5));
    let counts: Vec<u64> = rounds.iter().map(|c| c.load(Ordering::Relaxed)).collect();
    assert_eq!(
        done.len(),
        7,
        "wedged; finished: {done:?}, rounds: {counts:?}"
    );
    assert!(counts.iter().all(|&c| c > 0), "rounds: {counts:?}");
}
