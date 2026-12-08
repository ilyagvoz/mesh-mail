//! Discovery's rules one at a time, with no network: a recording dialer
//! stands in for the node, and beacons are built by hand.

use crate::common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use common::{Net, fast_params, now_ms};
use mm_admission::NodeId;
use mm_admission::TrustSet;
use mm_admission::beacon::{self, DiscKey, FLAG_JOINERS};
use mm_admission::ids::Kid;
use mm_admission::net::system_clock;
use mm_admission::object::{ObjectType, Revocation, revoke};
use mm_admission::rng::SeededRng;
use mm_admission::sig::Signer;
use mm_admission::trust::ClockState;
use mm_discovery::lan::BoxFuture;
use mm_discovery::{Dialer, Discovery, DiscoveryConfig, DiscoveryParams, wire};
use mm_net::rpc::status;
use mm_net::{PeerId, Request, Value};
use mm_testkit::LinkProfile;

#[derive(Default)]
struct Recorder {
    dials: Mutex<Vec<(NodeId, SocketAddr)>>,
    probes: Mutex<Vec<(NodeId, SocketAddr)>>,
    connected: Mutex<Vec<NodeId>>,
}

impl Dialer for Recorder {
    fn dial(&self, node: NodeId, _: &str, addr: SocketAddr) {
        self.dials.lock().unwrap().push((node, addr));
    }

    fn probe(&self, node: NodeId, _: &str, addr: SocketAddr) -> BoxFuture<'_, bool> {
        self.probes.lock().unwrap().push((node, addr));
        Box::pin(async { false })
    }

    fn connected(&self) -> Vec<NodeId> {
        self.connected.lock().unwrap().clone()
    }
}

impl Recorder {
    fn beacon_dials(&self) -> Vec<(NodeId, SocketAddr)> {
        self.dials.lock().unwrap().clone()
    }
}

struct Setup {
    net: Net,
    disc: Arc<Discovery>,
    dialer: Arc<Recorder>,
    key: DiscKey,
    n2: Kid,
    trust: Arc<std::sync::RwLock<mm_admission::TrustSet>>,
}

/// N1's discovery with no contacts to dial at start (so every dial seen
/// comes from a beacon), its kit's trust set and key.
fn setup(joining: bool, key: Option<DiscKey>, params: DiscoveryParams) -> Setup {
    let net = Net::new(41, LinkProfile::perfect());
    let boot = net.boot(if joining { "N4" } else { "N1" });
    let kit_key = boot.kit.disc_key.clone().unwrap();
    let mut dc = DiscoveryConfig::new(boot.identity().kid());
    dc.params = params;
    dc.joining = joining;
    // The kit's contacts, so a stale-key attempt would have someone to try.
    dc.contacts = mm_discovery::joiner::kit_contacts(&boot.kit);
    let trust = Arc::new(std::sync::RwLock::new(boot.kit.trust_set().unwrap()));
    let disc = Discovery::new(
        dc,
        key.or(Some(kit_key.clone())),
        trust.clone(),
        system_clock(),
    );
    let dialer = Arc::new(Recorder::default());
    // No contacts dialled at start: the resolver answers nothing.
    disc.start(
        dialer.clone(),
        None,
        Some(Arc::new(|_: &Kid| None)),
        mm_node::tokio_spawner(),
    );
    let n2 = net.id("N2");
    Setup {
        net,
        disc,
        dialer,
        key: kit_key,
        n2,
        trust,
    }
}

fn from(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

#[tokio::test]
async fn a_beacon_from_an_allied_node_dials_it_once_and_nothing_else_does() {
    let s = setup(false, None, fast_params());
    let mut rng = SeededRng::new(1);
    let at = from("10.0.0.2:47700");
    let b = beacon::build(&s.key, FLAG_JOINERS, at, &s.n2, &mut rng);

    s.disc.on_datagram(from("10.0.0.2:51000"), &b);
    assert_eq!(
        s.dialer.beacon_dials(),
        vec![(s.n2, at)],
        "dials the packet's source with the port field"
    );

    // A replay of the same beacon, from the same address: dropped.
    s.disc.on_datagram(from("10.0.0.2:51000"), &b);
    // Moved to another address: the tag binds the sender's address.
    s.disc.on_datagram(from("10.0.0.3:51000"), &b);
    // Under another key of the same epoch (an outsider's guess).
    let other = DiscKey {
        epoch: 1,
        key: [7; 32],
    };
    s.disc.on_datagram(
        from("10.0.0.2:51000"),
        &beacon::build(&other, 0, at, &s.n2, &mut rng),
    );
    // From a node that is not allied here (the hint names nobody known).
    s.disc.on_datagram(
        from("10.0.0.2:51000"),
        &beacon::build(&s.key, 0, at, &Kid([9; 32]), &mut rng),
    );
    // Not a beacon at all.
    s.disc.on_datagram(from("10.0.0.2:51000"), &[0u8; 48]);
    s.disc.on_datagram(from("10.0.0.2:51000"), &b[..40]);
    // Its own beacon, looped back.
    let me = s.net.id("N1");
    s.disc.on_datagram(
        from("10.0.0.1:51000"),
        &beacon::build(&s.key, 0, from("10.0.0.1:47700"), &me, &mut rng),
    );
    assert_eq!(s.dialer.beacon_dials().len(), 1);
    let st = s.disc.stats();
    assert_eq!(st.beacon_dials, 1);
    assert_eq!(st.beacons_recognised, 1);
    assert_eq!(st.stale_attempts, 0);

    // A fresh beacon at the same address soon after: no redial, so a
    // beacon every few seconds never defeats the node's backoff.
    s.disc.on_datagram(
        from("10.0.0.2:51000"),
        &beacon::build(&s.key, 0, at, &s.n2, &mut rng),
    );
    assert_eq!(s.dialer.beacon_dials().len(), 1);
    // At a new address it is news.
    let moved = from("10.0.0.4:47700");
    s.disc.on_datagram(
        from("10.0.0.4:51000"),
        &beacon::build(&s.key, 0, moved, &s.n2, &mut rng),
    );
    assert_eq!(s.dialer.beacon_dials().last(), Some(&(s.n2, moved)));
    // While a session is up, a beacon dials nobody.
    s.dialer.connected.lock().unwrap().push(s.n2);
    let n3 = s.net.id("N3");
    s.dialer.connected.lock().unwrap().push(n3);
    s.disc.on_datagram(
        from("10.0.0.5:51000"),
        &beacon::build(&s.key, 0, from("10.0.0.5:47700"), &n3, &mut rng),
    );
    assert_eq!(s.dialer.beacon_dials().len(), 2);
}

#[tokio::test]
async fn old_epoch_beacons_are_not_heard_and_the_one_before_is() {
    let s = setup(false, None, fast_params());
    let mut rng = SeededRng::new(2);
    let at = from("10.0.0.2:47700");
    // Adopt epoch 3 from an allied peer: epoch 1 is two behind.
    let k3 = DiscKey {
        epoch: 3,
        key: [3; 32],
    };
    assert!(
        s.disc
            .serve(PeerId(s.n2.0), &wire::key_request(&k3))
            .is_ok()
    );
    assert_eq!(s.disc.epoch(), 3);
    s.disc.on_datagram(
        from("10.0.0.2:51000"),
        &beacon::build(&s.key, 0, at, &s.n2, &mut rng),
    );
    assert!(
        s.dialer.beacon_dials().is_empty(),
        "an epoch two behind is not heard"
    );
    // Epoch 3, and the previous key when it is the one before.
    let k4 = DiscKey {
        epoch: 4,
        key: [4; 32],
    };
    assert!(
        s.disc
            .serve(PeerId(s.n2.0), &wire::key_request(&k4))
            .is_ok()
    );
    s.disc.on_datagram(
        from("10.0.0.2:51000"),
        &beacon::build(&k3, 0, at, &s.n2, &mut rng),
    );
    assert_eq!(
        s.dialer.beacon_dials().len(),
        1,
        "the epoch before is heard"
    );
}

#[tokio::test]
async fn a_joiner_with_a_stale_key_tries_each_contact_once_at_an_unverified_beacon() {
    let mut p = fast_params();
    p.stale_gap = std::time::Duration::ZERO;
    let s = setup(true, None, p.clone());
    let mut rng = SeededRng::new(3);
    let newer = DiscKey {
        epoch: 2,
        key: [2; 32],
    };
    let at = from("10.0.0.2:47700");
    for _ in 0..20 {
        s.disc.on_datagram(
            from("10.0.0.2:51000"),
            &beacon::build(&newer, 0, at, &s.n2, &mut rng),
        );
        tokio::task::yield_now().await;
    }
    let probes = s.dialer.probes.lock().unwrap().clone();
    let contacts: Vec<Kid> = ["N1", "N2", "N3"].iter().map(|n| s.net.id(n)).collect();
    assert_eq!(
        probes,
        contacts.iter().map(|c| (*c, at)).collect::<Vec<_>>(),
        "one attempt per kit contact, at the beacon's address, then none"
    );
    assert!(s.dialer.beacon_dials().is_empty());
    // A beacon at our own epoch that fails its tag may come from the key
    // that won an equal-epoch race (§7.3): the contacts are tried there too.
    let s2 = setup(true, None, p.clone());
    let same_epoch = DiscKey {
        epoch: 1,
        key: [8; 32],
    };
    for _ in 0..20 {
        s2.disc.on_datagram(
            from("10.0.0.2:51000"),
            &beacon::build(&same_epoch, 0, at, &s2.n2, &mut rng),
        );
        tokio::task::yield_now().await;
    }
    assert_eq!(
        *s2.dialer.probes.lock().unwrap(),
        contacts.iter().map(|c| (*c, at)).collect::<Vec<_>>(),
        "a beacon at our epoch that we cannot verify is tried like a newer one"
    );
    // An older epoch counts too (row 42): the LAN node may not have caught
    // up with the rotation our kit was made after, and a stated epoch
    // costs a sender nothing. The same per-contact bound holds.
    let s3 = setup(true, None, p);
    let older = DiscKey {
        epoch: 0,
        key: [9; 32],
    };
    for _ in 0..20 {
        s3.disc.on_datagram(
            from("10.0.0.2:51000"),
            &beacon::build(&older, 0, at, &s3.n2, &mut rng),
        );
        tokio::task::yield_now().await;
    }
    assert_eq!(
        *s3.dialer.probes.lock().unwrap(),
        contacts.iter().map(|c| (*c, at)).collect::<Vec<_>>(),
        "a beacon at an older epoch that we cannot verify is tried too"
    );
}

#[tokio::test]
async fn a_node_that_has_joined_makes_no_stale_key_attempts() {
    let s = setup(false, None, fast_params());
    let mut rng = SeededRng::new(4);
    let newer = DiscKey {
        epoch: 2,
        key: [2; 32],
    };
    s.disc.on_datagram(
        from("10.0.0.2:51000"),
        &beacon::build(&newer, 0, from("10.0.0.2:47700"), &s.n2, &mut rng),
    );
    tokio::task::yield_now().await;
    assert!(s.dialer.probes.lock().unwrap().is_empty());
    assert_eq!(s.disc.stats().stale_attempts, 0);
}

#[tokio::test]
async fn a_node_without_the_key_hears_nothing_and_dials_nobody() {
    let net = Net::new(42, LinkProfile::perfect());
    let boot = net.boot("N1");
    let key = boot.kit.disc_key.clone().unwrap();
    // A listener with no kit contacts and no key: an outsider on the LAN.
    let dc = DiscoveryConfig {
        joining: true,
        ..DiscoveryConfig::new(Kid([0xee; 32]))
    };
    let trust = Arc::new(std::sync::RwLock::new(boot.kit.trust_set().unwrap()));
    let disc = Discovery::new(dc, None, trust, system_clock());
    let dialer = Arc::new(Recorder::default());
    disc.start(dialer.clone(), None, None, mm_node::tokio_spawner());
    let mut rng = SeededRng::new(5);
    for i in 0..50u8 {
        let at = SocketAddr::new([10, 0, 0, i].into(), 47700);
        disc.on_datagram(
            at,
            &beacon::build(&key, FLAG_JOINERS, at, &net.id("N2"), &mut rng),
        );
    }
    tokio::task::yield_now().await;
    let st = disc.stats();
    assert_eq!(st.datagrams_heard, 50);
    assert_eq!(st.tags_verified, 0);
    assert_eq!(st.beacons_recognised, 0);
    assert!(dialer.beacon_dials().is_empty() && dialer.probes.lock().unwrap().is_empty());
    assert_eq!(
        disc.hello(),
        mm_admission::cbor::Value::Map(Vec::new()),
        "states no epoch"
    );
}

#[tokio::test]
async fn op_13_is_served_only_to_allied_peers_and_only_well_formed() {
    let s = setup(false, None, fast_params());
    let newer = DiscKey {
        epoch: 5,
        key: [5; 32],
    };
    // A peer this node does not find allied: refused, nothing adopted.
    let r = s.disc.serve(PeerId([0x77; 32]), &wire::key_request(&newer));
    assert_eq!(r.status, status::NOT_ALLIED);
    assert_eq!(s.disc.epoch(), 1);
    // Malformed.
    let r = s.disc.serve(
        PeerId(s.n2.0),
        &Request::new(13, Value::map([(0, Value::Uint(5))])),
    );
    assert_eq!(r.status, status::BAD_REQUEST);
    assert_eq!(s.disc.stats().keys_refused, 2);
    // An older key from an allied peer changes nothing.
    let old = DiscKey {
        epoch: 0,
        key: [1; 32],
    };
    assert!(
        s.disc
            .serve(PeerId(s.n2.0), &wire::key_request(&old))
            .is_ok()
    );
    assert_eq!(s.disc.epoch(), 1);
    // A newer one is adopted, and the Hello says so.
    assert!(
        s.disc
            .serve(PeerId(s.n2.0), &wire::key_request(&newer))
            .is_ok()
    );
    assert_eq!(s.disc.current_key(), Some(newer));
    assert_eq!(wire::hello_epoch(&s.disc.hello()), Some(5));
    assert_eq!(s.disc.stats().keys_adopted, 1);
}

#[tokio::test]
async fn learning_of_a_revocation_rotates_the_key_after_a_short_wait() {
    let s = setup(false, None, fast_params());
    let trust_handle = {
        // The same trust set discovery reads: insert as trust sync would.
        let boot = s.net.boot("N3");
        let n3 = boot.identity();
        let mesh = boot.kit.trust_set().unwrap().mesh_id();
        let now = now_ms();
        mm_admission::mint::revoke_self(
            &n3,
            mesh,
            Revocation {
                subject: n3.kid(),
                subject_kind: revoke::NODE,
                reason: revoke::COMPROMISE,
                effective: now - 60_000,
                last_good: None,
                evidence: Vec::new(),
            },
            mm_admission::mint::hlc(now - 60_000),
        )
        .unwrap()
    };
    let before = s.disc.current_key().unwrap();
    // Nothing happens without news.
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    assert_eq!(s.disc.current_key(), Some(before.clone()));
    s.trust.write().unwrap().insert(trust_handle).unwrap();
    let t0 = std::time::Instant::now();
    while s.disc.epoch() == 1 && t0.elapsed() < std::time::Duration::from_secs(5) {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(s.disc.epoch(), 2, "rotated to epoch 2");
    assert_ne!(s.disc.current_key().unwrap().key, before.key);
    assert_eq!(s.disc.stats().rotations, 1);
    assert!(!s.disc.is_allied(&s.net.id("N3")));
}

/// A beacon that arrives first refreshes the allied list; the revocation
/// it brought must still start a rotation at the next tick.
#[tokio::test]
async fn a_revocation_is_noticed_even_when_a_beacon_refreshes_first() {
    let s = setup(false, None, fast_params());
    let boot = s.net.boot("N3");
    let n3 = boot.identity();
    let now = now_ms();
    let rev = mm_admission::mint::revoke_self(
        &n3,
        boot.kit.trust_set().unwrap().mesh_id(),
        Revocation {
            subject: n3.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: now - 60_000,
            last_good: None,
            evidence: Vec::new(),
        },
        mm_admission::mint::hlc(now - 60_000),
    )
    .unwrap();
    // Beacon-shaped, so the listener reads that far, with a tag that fails.
    let mut junk = [0u8; beacon::BEACON_LEN];
    junk[..4].copy_from_slice(beacon::MAGIC);
    s.trust.write().unwrap().insert(rev).unwrap();
    s.disc.on_datagram(from("10.0.0.7:47701"), &junk);
    let t0 = std::time::Instant::now();
    while s.disc.epoch() == 1 && t0.elapsed() < std::time::Duration::from_secs(5) {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(s.disc.epoch(), 2, "rotated to epoch 2");
}

/// A kit contact whose PeerRecord lists two addresses: the node keeps the
/// first as the neighbour's, and the second is tried once after a wait.
#[tokio::test]
async fn every_recorded_address_of_a_contact_is_tried() {
    let net = Net::new(42, LinkProfile::perfect());
    let boot = net.boot("N1");
    let trust = boot.kit.trust_set().unwrap();
    let mesh = trust.mesh_id();
    let n2 = net.boot("N2").identity();
    let addr = |last: u8| mm_admission::object::PeerAddr {
        ip: vec![192, 0, 2, last],
        port: 47700,
        kind: 2,
    };
    let record = mm_admission::mint::peer_record(
        &n2,
        mesh,
        mm_admission::object::PeerRecord {
            seq: 2,
            addrs: vec![addr(10), addr(11)],
            links: Vec::new(),
            queue: None,
            time: None,
            disc_epoch: 1,
            sw: String::new(),
            elog: None,
        },
        mm_admission::mint::hlc(now_ms()),
    )
    .unwrap();
    let trust = Arc::new(std::sync::RwLock::new(trust));
    trust.write().unwrap().insert(record).unwrap();
    let mut dc = DiscoveryConfig::new(boot.identity().kid());
    dc.params = fast_params();
    dc.contacts = vec![n2.kid()];
    let disc = Discovery::new(dc, boot.kit.disc_key.clone(), trust, system_clock());
    let dialer = Arc::new(Recorder::default());
    disc.start(dialer.clone(), None, None, mm_node::tokio_spawner());
    assert_eq!(
        dialer.beacon_dials(),
        vec![(n2.kid(), from("192.0.2.10:47700"))]
    );
    assert!(
        dialer.probes.lock().unwrap().is_empty(),
        "not before the wait"
    );
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    assert_eq!(
        dialer.probes.lock().unwrap().clone(),
        vec![(n2.kid(), from("192.0.2.11:47700"))]
    );
}

/// The real LAN: two nodes' discovery over UDP multicast on loopback. N1
/// hears N2's beacon and dials N2's QUIC port at the interface address.
#[tokio::test]
async fn beacons_over_udp_multicast_lead_to_the_senders_quic_port() {
    use mm_discovery::{UdpLan, UdpLanConfig};
    let port = 20_000 + (std::process::id() % 20_000) as u16;
    let lan = |quic| -> Option<Arc<dyn mm_discovery::Lan>> {
        match UdpLan::bind(UdpLanConfig {
            v4: vec![std::net::Ipv4Addr::LOCALHOST],
            v6: Vec::new(),
            quic_port: quic,
            beacon_port: port,
        }) {
            Ok(l) => Some(Arc::new(l)),
            Err(e) => {
                eprintln!("skipped: no multicast here: {e}");
                None
            }
        }
    };
    let net = Net::new(43, LinkProfile::perfect());
    let start = |name: &str, quic: u16| -> Option<(Arc<Discovery>, Arc<Recorder>)> {
        let boot = net.boot(name);
        let mut dc = DiscoveryConfig::new(boot.identity().kid());
        dc.params = fast_params();
        let trust = Arc::new(std::sync::RwLock::new(boot.kit.trust_set().unwrap()));
        let disc = Discovery::new(dc, boot.kit.disc_key.clone(), trust, system_clock());
        let dialer = Arc::new(Recorder::default());
        disc.start(
            dialer.clone(),
            Some(lan(quic)?),
            Some(Arc::new(|_: &Kid| None)),
            mm_node::tokio_spawner(),
        );
        Some((disc, dialer))
    };
    let (Some((_d1, r1)), Some((d2, _r2))) = (start("N1", 47801), start("N2", 47802)) else {
        return;
    };
    let t0 = std::time::Instant::now();
    while r1.beacon_dials().is_empty() && t0.elapsed() < std::time::Duration::from_secs(5) {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(d2.stats().beacons_sent > 0);
    assert_eq!(
        r1.beacon_dials().first(),
        Some(&(net.id("N2"), from("127.0.0.1:47802")))
    );
}

#[tokio::test]
async fn op_13_refuses_an_epoch_above_the_cap_and_paces_raises() {
    // §7.3 (row 36). The insider's plant at the top epoch: refused, and
    // nothing changes.
    let s = setup(false, None, DiscoveryParams::default());
    let top = DiscKey {
        epoch: u32::MAX,
        key: [0x42; 32],
    };
    let r = s.disc.serve(PeerId(s.n2.0), &wire::key_request(&top));
    assert_eq!(r.status, status::POLICY_REFUSED);
    assert_eq!(s.disc.epoch(), 1);
    assert_eq!(s.disc.stats().keys_refused, 1);
    // Within the cap: adopted.
    let cap = mm_discovery::keys::epoch_cap(now_ms(), &DiscoveryParams::default());
    let high = DiscKey {
        epoch: cap - 10,
        key: [9; 32],
    };
    assert!(
        s.disc
            .serve(PeerId(s.n2.0), &wire::key_request(&high))
            .is_ok()
    );
    assert_eq!(s.disc.epoch(), cap - 10);
    // A second raise within the gap: later, with the wait.
    let next = DiscKey {
        epoch: cap - 9,
        key: [9; 32],
    };
    let r = s.disc.serve(PeerId(s.n2.0), &wire::key_request(&next));
    assert_eq!(r.status, status::RATE_LIMITED);
    let wait = r.retry_after_ms.expect("a wait");
    assert!(wait > 50_000 && wait <= 60_000, "{wait}");
    assert_eq!(s.disc.epoch(), cap - 10);
    assert_eq!(s.disc.stats().keys_deferred, 1);
    // Just above the cap: later, until the cap reaches it. Three above,
    // so a minute that turns during the test still leaves two.
    let above = DiscKey {
        epoch: cap + 3,
        key: [9; 32],
    };
    let r = s.disc.serve(PeerId(s.n2.0), &wire::key_request(&above));
    assert_eq!(r.status, status::RATE_LIMITED);
    assert!(r.retry_after_ms.unwrap() > 60_000);
}

#[tokio::test]
async fn a_node_without_a_key_takes_its_first_within_the_cap() {
    // §7.3 (row 36): a node that starts with no key takes the first one
    // offered within the cap, and that adoption starts the gap.
    let net = Net::new(43, LinkProfile::perfect());
    let boot = net.boot("N1");
    let dc = DiscoveryConfig::new(boot.identity().kid());
    let trust = Arc::new(std::sync::RwLock::new(boot.kit.trust_set().unwrap()));
    let disc = Discovery::new(dc, None, trust, system_clock());
    let n2 = net.id("N2");
    assert_eq!(disc.epoch(), 0);
    let top = DiscKey {
        epoch: u32::MAX,
        key: [0x42; 32],
    };
    let r = disc.serve(PeerId(n2.0), &wire::key_request(&top));
    assert_eq!(r.status, status::POLICY_REFUSED);
    assert_eq!(disc.current_key(), None);
    let cap = mm_discovery::keys::epoch_cap(now_ms(), &DiscoveryParams::default());
    let first = DiscKey {
        epoch: cap - 10,
        key: [3; 32],
    };
    assert!(disc.serve(PeerId(n2.0), &wire::key_request(&first)).is_ok());
    assert_eq!(disc.current_key(), Some(first));
    let next = DiscKey {
        epoch: cap - 9,
        key: [3; 32],
    };
    let r = disc.serve(PeerId(n2.0), &wire::key_request(&next));
    assert_eq!(r.status, status::RATE_LIMITED);
}

/// Row 36: a node that starts on a key above its epoch cap (a kit made
/// before the cap) states no epoch in its Hello, and its own rotation
/// makes a fresh key just under its cap, not the top epoch again.
#[tokio::test]
async fn a_node_on_a_key_above_its_cap_rotates_to_a_fresh_key_under_it() {
    let top = DiscKey {
        epoch: u32::MAX,
        key: [0x42; 32],
    };
    let s = setup(false, Some(top.clone()), fast_params());
    let p = DiscoveryParams::default();
    assert_eq!(
        wire::hello_epoch(&s.disc.hello()),
        None,
        "no epoch stated while held over"
    );
    let t0 = std::time::Instant::now();
    while s.disc.stats().rotations == 0 && t0.elapsed() < std::time::Duration::from_secs(5) {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let k = s.disc.current_key().unwrap();
    assert_eq!(s.disc.stats().rotations, 1);
    assert_ne!(k, top);
    let cap = mm_discovery::keys::epoch_cap(now_ms(), &p);
    assert!(
        k.epoch < cap && k.epoch + 3 >= cap,
        "epoch {} cap {cap}",
        k.epoch
    );
    assert_eq!(wire::hello_epoch(&s.disc.hello()), Some(u64::from(k.epoch)));
}

// ----- what a node keeps across a restart (§18.1, row 36) -----

/// A clock the test moves.
fn moved_clock(at: &Arc<AtomicU64>) -> mm_admission::net::Clock {
    let at = at.clone();
    Arc::new(move || (at.load(Ordering::SeqCst), ClockState::Synced))
}

/// N1 as a node starts it: its discovery kept in `dir`, on its kit's key
/// unless `key` is given. No loops run: the test calls `tick`.
fn start_n1(
    net: &Net,
    dir: &std::path::Path,
    trust: &Arc<RwLock<TrustSet>>,
    key: Option<DiscKey>,
    t: &Arc<AtomicU64>,
) -> Arc<Discovery> {
    let boot = net.boot("N1");
    let key = key.or(boot.kit.disc_key.clone());
    let dc = DiscoveryConfig::new(boot.identity().kid());
    Discovery::open(dc, key, trust.clone(), moved_clock(t), dir).unwrap()
}

/// `who` revokes itself, as trust sync would bring it.
fn revoke(net: &Net, who: &str, trust: &RwLock<TrustSet>) {
    trust.write().unwrap().insert(revocation(net, who)).unwrap();
}

/// `who`'s revocation of itself, made now.
fn revocation(net: &Net, who: &str) -> mm_admission::object::SignedObject {
    let boot = net.boot(who);
    let id = boot.identity();
    let now = now_ms();
    mm_admission::mint::revoke_self(
        &id,
        boot.kit.trust_set().unwrap().mesh_id(),
        Revocation {
            subject: id.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: now - 60_000,
            last_good: None,
            evidence: Vec::new(),
        },
        mm_admission::mint::hlc(now - 60_000),
    )
    .unwrap()
}

const MIN: u64 = 60_000;

/// The node learns of a revocation, plans its rotation (the design's
/// wait of up to 10 minutes), and stops before rotating. Started again
/// after the wait, it rotates: the plan was kept, and the revocation,
/// already in its trust store, is not taken for old news. Started once
/// more, it keeps the new key and plans nothing.
#[test]
fn a_restart_between_learning_a_revocation_and_rotating_still_rotates() {
    let net = Net::new(44, LinkProfile::perfect());
    let boot = net.boot("N1");
    let kit = boot.kit.disc_key.clone().unwrap();
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let dir = common::tempdir();
    let t = Arc::new(AtomicU64::new(now_ms()));

    let d = start_n1(&net, dir.path(), &trust, None, &t);
    d.tick();
    assert_eq!(d.planned_rotation(), None, "nothing without news");
    revoke(&net, "N3", &trust);
    d.tick();
    let (at, baseline) = d.planned_rotation().expect("a rotation is planned");
    assert_eq!(baseline, kit.epoch);
    assert_eq!(d.current_key(), Some(kit.clone()), "not rotated yet");
    drop(d);

    // The node is down until after the planned time.
    t.store(at + MIN, Ordering::SeqCst);
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    assert_eq!(
        d.planned_rotation(),
        Some((at, baseline)),
        "the plan was kept"
    );
    d.tick();
    assert_eq!(d.epoch(), kit.epoch + 1, "rotated past the key it held");
    assert_eq!(d.stats().rotations, 1);
    let rotated = d.current_key().unwrap();
    assert_ne!(rotated, kit);
    drop(d);

    // Once more, later: the rotated key stays, and nothing is planned.
    t.fetch_add(30 * MIN, Ordering::SeqCst);
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    assert_eq!(d.current_key(), Some(rotated));
    d.tick();
    assert_eq!(d.planned_rotation(), None);
    assert_eq!(d.stats().rotations, 0);
}

/// A revocation that reached the trust store while discovery had not yet
/// acted on it (learned just before a crash, or while down) plans a
/// rotation as soon as the node starts.
#[test]
fn a_revocation_not_yet_acted_on_plans_a_rotation_at_start() {
    let net = Net::new(45, LinkProfile::perfect());
    let boot = net.boot("N1");
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let dir = common::tempdir();
    let t = Arc::new(AtomicU64::new(now_ms()));
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    d.tick();
    drop(d);
    revoke(&net, "N3", &trust);
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    assert!(d.planned_rotation().is_some(), "planned at start");
}

/// A key held above the epoch cap stays held over across a restart, its
/// rotation still planned, even though the node is started on its kit's
/// key: what was stored wins. Its rotation then makes a key under the cap.
#[test]
fn a_held_over_key_stays_held_over_across_a_restart() {
    let net = Net::new(46, LinkProfile::perfect());
    let boot = net.boot("N1");
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let dir = common::tempdir();
    let t = Arc::new(AtomicU64::new(now_ms()));
    let top = DiscKey {
        epoch: u32::MAX,
        key: [0x42; 32],
    };
    let d = start_n1(&net, dir.path(), &trust, Some(top.clone()), &t);
    d.tick();
    let plan = d
        .planned_rotation()
        .expect("a held-over key plans a rotation");
    assert_eq!(wire::hello_epoch(&d.hello()), None);
    drop(d);

    let d = start_n1(&net, dir.path(), &trust, None, &t);
    assert_eq!(d.current_key(), Some(top.clone()), "still the stored key");
    assert_eq!(wire::hello_epoch(&d.hello()), None, "still held over");
    assert_eq!(d.planned_rotation(), Some(plan));
    t.store(plan.0, Ordering::SeqCst);
    d.tick();
    let k = d.current_key().unwrap();
    let cap = mm_discovery::keys::epoch_cap(plan.0, &DiscoveryParams::default());
    assert!(k.epoch < cap, "epoch {} cap {cap}", k.epoch);
    assert_eq!(wire::hello_epoch(&d.hello()), Some(u64::from(k.epoch)));
}

/// A key adopted from a peer, and the adoption gap it started, survive a
/// restart: a second raise within the gap is still answered "later".
#[test]
fn an_adopted_key_and_its_adoption_gap_survive_a_restart() {
    let net = Net::new(47, LinkProfile::perfect());
    let boot = net.boot("N1");
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let dir = common::tempdir();
    let t = Arc::new(AtomicU64::new(now_ms()));
    let n2 = PeerId(net.id("N2").0);
    let cap = mm_discovery::keys::epoch_cap(t.load(Ordering::SeqCst), &DiscoveryParams::default());
    let high = DiscKey {
        epoch: cap - 10,
        key: [9; 32],
    };
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    assert!(d.serve(n2, &wire::key_request(&high)).is_ok());
    assert_eq!(d.current_key(), Some(high.clone()));
    drop(d);

    t.fetch_add(1_000, Ordering::SeqCst);
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    assert_eq!(d.current_key(), Some(high.clone()));
    let next = DiscKey {
        epoch: cap - 9,
        key: [9; 32],
    };
    let r = d.serve(n2, &wire::key_request(&next));
    assert_eq!(r.status, status::RATE_LIMITED, "the gap ran on");
    assert_eq!(d.current_key(), Some(high));
}

/// What was acted on is kept by object and by node, not counted: a
/// revocation that arrives while one acted on is gone from the trust set
/// (pruned, or a store rebuilt from the kit) is still news at the next
/// start. The one that was gone is news again when it comes back if its
/// node was allied in between, as it was here: it may have been handed
/// the key then.
#[test]
fn a_new_revocation_is_news_even_when_an_old_one_is_gone() {
    let net = Net::new(48, LinkProfile::perfect());
    let boot = net.boot("N1");
    let dir = common::tempdir();
    let t = Arc::new(AtomicU64::new(now_ms()));
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let n3 = revocation(&net, "N3");
    trust.write().unwrap().insert(n3.clone()).unwrap();
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    d.tick();
    assert_eq!(
        d.planned_rotation(),
        None,
        "held at the first start: no news"
    );
    drop(d);
    // Started again on a trust set without N3's revocation and with N2's:
    // as many as before, and one of them new.
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    revoke(&net, "N2", &trust);
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    let (at, _) = d.planned_rotation().expect("N2's revocation is news");
    t.store(at, Ordering::SeqCst);
    d.tick();
    assert_eq!(d.planned_rotation(), None, "rotated");
    drop(d);
    // N3 was allied in that start (its revocation gone): its revocation
    // coming back removes it again, and that is news.
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    trust.write().unwrap().insert(n3).unwrap();
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    d.tick();
    assert!(
        d.planned_rotation().is_some(),
        "N3 allied in between, then revoked again"
    );
}

/// The key a node is started on is used when nothing was stored, or when
/// it is greater than the stored key and within the cap; never a lesser
/// one, so a key held over stays held over (above).
#[test]
fn the_start_key_is_used_only_when_none_is_stored_or_it_is_greater() {
    let net = Net::new(49, LinkProfile::perfect());
    let boot = net.boot("N1");
    let kit = boot.kit.disc_key.clone().unwrap();
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let dir = common::tempdir();
    let t = Arc::new(AtomicU64::new(now_ms()));
    // Started without a key: none stored.
    let dc = DiscoveryConfig::new(boot.identity().kid());
    let d = Discovery::open(dc, None, trust.clone(), moved_clock(&t), dir.path()).unwrap();
    assert_eq!(d.current_key(), None);
    drop(d);
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    assert_eq!(
        d.current_key(),
        Some(kit.clone()),
        "the kit's key, none stored"
    );
    drop(d);
    let newer = DiscKey {
        epoch: kit.epoch + 5,
        key: [5; 32],
    };
    let d = start_n1(&net, dir.path(), &trust, Some(newer.clone()), &t);
    assert_eq!(d.current_key(), Some(newer.clone()), "a greater start key");
    drop(d);
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    assert_eq!(
        d.current_key(),
        Some(newer.clone()),
        "not the lesser kit key"
    );
    drop(d);
    let cap = mm_discovery::keys::epoch_cap(t.load(Ordering::SeqCst), &DiscoveryParams::default());
    let above = DiscKey {
        epoch: cap + 1,
        key: [6; 32],
    };
    let d = start_n1(&net, dir.path(), &trust, Some(above), &t);
    assert_eq!(d.current_key(), Some(newer), "not one above the cap");
}

/// A start time stored while the clock ran ahead counts from now once the
/// clock is put right, so the 30-day rotation is not put off by the step.
#[test]
fn a_start_time_from_a_clock_that_ran_ahead_counts_from_now() {
    let net = Net::new(52, LinkProfile::perfect());
    let boot = net.boot("N1");
    let kit = boot.kit.disc_key.clone().unwrap();
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let dir = common::tempdir();
    let real = now_ms();
    let t = Arc::new(AtomicU64::new(real + 365 * 24 * 60 * MIN));
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    drop(d);
    t.store(real, Ordering::SeqCst);
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    t.store(real + 31 * 24 * 60 * MIN, Ordering::SeqCst);
    d.tick();
    assert!(
        d.planned_rotation().is_some() || d.epoch() > kit.epoch,
        "the 30-day rotation is planned"
    );
}

/// While running too, what was acted on is kept by object: a trust set
/// that lost a revocation acted on and gained a new one (as many as
/// before) still plans a rotation.
#[test]
fn a_running_node_notices_a_new_revocation_among_as_many() {
    let net = Net::new(53, LinkProfile::perfect());
    let boot = net.boot("N1");
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    revoke(&net, "N3", &trust);
    let dir = common::tempdir();
    let t = Arc::new(AtomicU64::new(now_ms()));
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    d.tick();
    assert_eq!(d.planned_rotation(), None);
    // The store rebuilt: N3's revocation gone and N2's new, so the set
    // holds as many objects as before.
    let mut fresh = boot.kit.trust_set().unwrap();
    fresh.insert(revocation(&net, "N2")).unwrap();
    let before = trust.read().unwrap().len();
    *trust.write().unwrap() = fresh;
    assert_eq!(trust.read().unwrap().len(), before);
    d.tick();
    assert!(d.planned_rotation().is_some(), "N2's revocation is news");
}

/// A revocation learned and acted on while running is stored as acted
/// on: the next start does not take it for news and rotate again.
#[test]
fn a_revocation_acted_on_while_running_is_not_news_at_the_next_start() {
    let net = Net::new(54, LinkProfile::perfect());
    let boot = net.boot("N1");
    let kit = boot.kit.disc_key.clone().unwrap();
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let dir = common::tempdir();
    let t = Arc::new(AtomicU64::new(now_ms()));
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    d.tick();
    revoke(&net, "N3", &trust);
    d.tick();
    let (at, _) = d.planned_rotation().expect("planned");
    t.store(at, Ordering::SeqCst);
    d.tick();
    assert_eq!(d.epoch(), kit.epoch + 1);
    drop(d);
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    assert_eq!(d.planned_rotation(), None, "acted on already");
}

/// A Revocation stored before what gives it its power (rule K, §6.8):
/// op1's NodeCert of N3 and op1's Revocation of N3 are held, but not the
/// endorsements that vouch for that NodeCert, so the Revocation does not
/// count and N3 stays allied: nothing is planned. When the endorsements
/// arrive, N3 is revoked with no new Revocation: a rotation is planned
/// then, once, and is not planned again later or at the next start.
/// Before the fix the rotation came when the Revocation was stored, while
/// N3 was allied and could still be handed the new key, and none came
/// once N3 was revoked.
#[test]
fn a_revocation_rotates_the_key_once_its_power_arrives() {
    let mut net = Net::new(55, LinkProfile::perfect());
    let boot = net.boot("N1");
    let kit = boot.kit.disc_key.clone().unwrap();
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let dir = common::tempdir();
    let t = Arc::new(AtomicU64::new(now_ms()));
    let n3 = net.id("N3");
    let power = net.late_power("N3");
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    d.tick();
    for o in [power.cert, power.revocation] {
        assert!(trust.write().unwrap().insert(o).unwrap().is_stored());
    }
    d.tick();
    assert!(d.is_allied(&n3), "the Revocation does not count yet");
    assert_eq!(d.planned_rotation(), None, "nothing to rotate for yet");

    for o in power.endorsements {
        trust.write().unwrap().insert(o).unwrap();
    }
    d.tick();
    assert!(!d.is_allied(&n3), "revoked once the power is held");
    let (at, baseline) = d
        .planned_rotation()
        .expect("N3 revoked with no new Revocation plans a rotation");
    assert_eq!(baseline, kit.epoch);
    t.store(at, Ordering::SeqCst);
    d.tick();
    assert_eq!(d.epoch(), kit.epoch + 1, "rotated");
    // Later, and after a restart: N3's removal was acted on.
    t.fetch_add(MIN, Ordering::SeqCst);
    d.tick();
    assert_eq!(d.planned_rotation(), None);
    assert_eq!(d.stats().rotations, 1);
    drop(d);
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    d.tick();
    assert_eq!(d.planned_rotation(), None, "acted on already");
    assert_eq!(d.epoch(), kit.epoch + 1);
}

/// The power arrives while discovery is down (learned just before a
/// crash): the next start plans the rotation.
#[test]
fn a_revocation_whose_power_arrived_while_down_plans_a_rotation_at_start() {
    let mut net = Net::new(57, LinkProfile::perfect());
    let boot = net.boot("N1");
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let dir = common::tempdir();
    let t = Arc::new(AtomicU64::new(now_ms()));
    let power = net.late_power("N3");
    for o in [power.cert, power.revocation] {
        trust.write().unwrap().insert(o).unwrap();
    }
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    d.tick();
    assert_eq!(d.planned_rotation(), None);
    drop(d);
    for o in power.endorsements {
        trust.write().unwrap().insert(o).unwrap();
    }
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    assert!(d.planned_rotation().is_some(), "planned at start");
}

/// A Revocation of an operator key plans a rotation at once, as before:
/// its nodes' standing can change in many ways (a `last_good` that
/// excludes their NodeCerts, endorsements that stop counting).
#[test]
fn a_revocation_of_an_operator_plans_a_rotation_at_once() {
    use mm_admission::mint;
    let mut net = Net::new(58, LinkProfile::perfect());
    let boot = net.boot("N1");
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let dir = common::tempdir();
    let t = Arc::new(AtomicU64::new(now_ms()));
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    d.tick();
    let mesh = net.ops.mesh;
    let now = now_ms();
    let (op4, chain4) = net.ops.keys.get_mut("op4").unwrap();
    // Everything it signed so far stands.
    let last_good = chain4.head;
    let rev = mint::revoke_chained(
        &*op4,
        chain4,
        mesh,
        Revocation {
            subject: op4.kid(),
            subject_kind: revoke::OPERATOR,
            reason: revoke::COMPROMISE,
            effective: now - MIN,
            last_good,
            evidence: Vec::new(),
        },
        mint::hlc(now - MIN),
    )
    .unwrap();
    assert!(trust.write().unwrap().insert(rev).unwrap().is_stored());
    d.tick();
    assert!(d.planned_rotation().is_some(), "planned at once");
}

/// The revocations and suspension votes a trust set holds.
fn held_ids(trust: &RwLock<TrustSet>) -> Vec<mm_admission::Oid> {
    trust
        .read()
        .unwrap()
        .objects()
        .iter()
        .filter(|o| {
            matches!(
                o.object_type(),
                ObjectType::Revocation | ObjectType::SuspensionVote
            )
        })
        .map(|o| o.oid())
        .collect()
}

/// A store kept before removed nodes were (schema 1): what it acted on is
/// no news at the upgrade, and what it had not acted on still is.
fn schema_1_store(net: &Net, dir: &std::path::Path, acted: &[mm_admission::Oid]) {
    let kit = net.boot("N1").kit.disc_key.clone().unwrap();
    let c = rusqlite::Connection::open(dir.join(mm_discovery::store::FILE_NAME)).unwrap();
    c.execute_batch(
        "CREATE TABLE discovery (id INTEGER PRIMARY KEY CHECK (id = 1), cur_epoch INTEGER,
             cur_key BLOB, began_ms INTEGER, prev_epoch INTEGER, prev_key BLOB,
             prev_replaced_ms INTEGER, adopted_ms INTEGER, rotate_at_ms INTEGER,
             rotate_baseline INTEGER);
         CREATE TABLE discovery_acted (oid BLOB PRIMARY KEY);
         PRAGMA user_version = 1;",
    )
    .unwrap();
    c.execute(
        "INSERT INTO discovery (id, cur_epoch, cur_key, began_ms) VALUES (1, ?1, ?2, ?3)",
        rusqlite::params![kit.epoch, kit.key.to_vec(), now_ms()],
    )
    .unwrap();
    for oid in acted {
        c.execute(
            "INSERT INTO discovery_acted (oid) VALUES (?1)",
            [oid.0.to_vec()],
        )
        .unwrap();
    }
}

/// A revocation held but not acted on by a schema 1 store (learned just
/// before a crash) is still news at the upgrade.
#[test]
fn a_revocation_not_acted_on_before_the_upgrade_plans_a_rotation() {
    let net = Net::new(60, LinkProfile::perfect());
    let boot = net.boot("N1");
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let acted = held_ids(&trust);
    trust
        .write()
        .unwrap()
        .insert(revocation(&net, "N3"))
        .unwrap();
    let dir = common::tempdir();
    schema_1_store(&net, dir.path(), &acted);
    let t = Arc::new(AtomicU64::new(now_ms()));
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    assert!(d.planned_rotation().is_some(), "planned at start");
}

/// A store kept before removed nodes were (schema 1) takes the nodes
/// removed by what it acted on as no news: upgrading rotates nothing.
#[test]
fn a_store_from_before_removed_nodes_were_kept_rotates_nothing_at_upgrade() {
    let net = Net::new(59, LinkProfile::perfect());
    let boot = net.boot("N1");
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    trust
        .write()
        .unwrap()
        .insert(revocation(&net, "N3"))
        .unwrap();
    let dir = common::tempdir();
    schema_1_store(&net, dir.path(), &held_ids(&trust));
    let t = Arc::new(AtomicU64::new(now_ms()));
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    d.tick();
    assert!(!d.is_allied(&net.id("N3")));
    assert_eq!(d.planned_rotation(), None, "N3's revocation was acted on");
    drop(d);
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    d.tick();
    assert_eq!(d.planned_rotation(), None, "nor at the next start");
}

/// A schema 1 store opened by this code and left before its first save
/// (a crash, or a failed first write, which stops the node's start) is
/// taken up as schema 1 again: what it acted on is still no news.
#[test]
fn a_start_that_saved_nothing_after_the_upgrade_still_rotates_nothing() {
    let net = Net::new(63, LinkProfile::perfect());
    let boot = net.boot("N1");
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    trust
        .write()
        .unwrap()
        .insert(revocation(&net, "N3"))
        .unwrap();
    let dir = common::tempdir();
    schema_1_store(&net, dir.path(), &held_ids(&trust));
    drop(mm_discovery::KeyStore::open_in(dir.path()).unwrap());
    let t = Arc::new(AtomicU64::new(now_ms()));
    let d = start_n1(&net, dir.path(), &trust, None, &t);
    assert_eq!(d.planned_rotation(), None, "N3's revocation was acted on");
}

const DAY: u64 = 86_400_000;

/// A clock whose state the test sets: 0 synced, 1 unsynced.
fn state_clock(at: &Arc<AtomicU64>, st: &Arc<AtomicU64>) -> mm_admission::net::Clock {
    let (at, st) = (at.clone(), st.clone());
    Arc::new(move || {
        let s = match st.load(Ordering::SeqCst) {
            0 => ClockState::Synced,
            _ => ClockState::Unsynced,
        };
        (at.load(Ordering::SeqCst), s)
    })
}

/// N1 with its allied set looked at again on every tick.
fn start_n1_with(
    net: &Net,
    dir: &std::path::Path,
    trust: &Arc<RwLock<TrustSet>>,
    clock: mm_admission::net::Clock,
) -> Arc<Discovery> {
    let boot = net.boot("N1");
    let mut dc = DiscoveryConfig::new(boot.identity().kid());
    dc.params.allied_refresh = std::time::Duration::ZERO;
    Discovery::open(dc, boot.kit.disc_key.clone(), trust.clone(), clock, dir).unwrap()
}

/// Runs every planned rotation, moving the clock to each plan.
fn drain(d: &Discovery, t: &AtomicU64) {
    for _ in 0..10 {
        let Some((at, _)) = d.planned_rotation() else {
            return;
        };
        t.store(at.max(t.load(Ordering::SeqCst)), Ordering::SeqCst);
        d.tick();
    }
}

/// N3, out of date and named by a Revocation that does not count yet, is
/// then revoked by a new Revocation that counts: a rotation is planned.
#[test]
fn a_new_revocation_of_a_node_out_of_date_plans_a_rotation() {
    let mut net = Net::new(61, LinkProfile::perfect());
    let boot = net.boot("N1");
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let dir = common::tempdir();
    let n3 = net.id("N3");
    let power = net.late_power("N3");
    let t = Arc::new(AtomicU64::new(now_ms() + 301 * DAY));
    let st = Arc::new(AtomicU64::new(0));
    let d = start_n1_with(&net, dir.path(), &trust, state_clock(&t, &st));
    d.tick();
    for o in [power.cert, power.revocation] {
        trust.write().unwrap().insert(o).unwrap();
    }
    d.tick();
    drain(&d, &t);
    assert!(!d.is_allied(&n3), "N3 out of date at +301 d");
    assert_eq!(d.planned_rotation(), None);
    revoke(&net, "N3", &trust);
    d.tick();
    assert!(d.planned_rotation().is_some(), "planned");
}

/// N3 is suspended (other nodes that lack the votes still find it
/// allied), then revokes itself: the Revocation, new and about a node not
/// allied here, plans a rotation of its own, although N3 was removed
/// already.
#[test]
fn a_new_revocation_of_a_node_already_removed_plans_a_rotation() {
    use mm_admission::object::SuspensionVote;
    let mut net = Net::new(64, LinkProfile::perfect());
    let boot = net.boot("N1");
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let dir = common::tempdir();
    let n3 = net.id("N3");
    let t = Arc::new(AtomicU64::new(now_ms()));
    let st = Arc::new(AtomicU64::new(0));
    let d = start_n1_with(&net, dir.path(), &trust, state_clock(&t, &st));
    d.tick();
    let mesh = net.ops.mesh;
    for (key, chain) in net.ops.keys.values_mut() {
        let vote = mm_admission::mint::suspension_vote(
            key,
            chain,
            mesh,
            SuspensionVote {
                subject: n3,
                subject_kind: revoke::NODE,
                reason: 2,
                evidence: vec![],
                note: String::new(),
            },
            mm_admission::mint::hlc(now_ms() - MIN),
        )
        .unwrap();
        trust.write().unwrap().insert(vote).unwrap();
    }
    d.tick();
    assert!(!d.is_allied(&n3), "N3 suspended");
    drain(&d, &t);
    assert_eq!(d.planned_rotation(), None);
    let before = d.stats().rotations;
    revoke(&net, "N3", &trust);
    d.tick();
    assert!(d.planned_rotation().is_some(), "planned");
    drain(&d, &t);
    assert_eq!(d.stats().rotations, before + 1);
}

/// The node's clock state moves between synced and unsynced (validity
/// windows are not enforced while unsynced, §13.3), so N3, out of date and
/// named by a Revocation that does not count, is allied and out of date by
/// turns: no rotation.
#[test]
fn a_node_out_of_date_by_turns_rotates_nothing() {
    let mut net = Net::new(62, LinkProfile::perfect());
    let boot = net.boot("N1");
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let dir = common::tempdir();
    let n3 = net.id("N3");
    let power = net.late_power("N3");
    let t = Arc::new(AtomicU64::new(now_ms() + 301 * DAY));
    let st = Arc::new(AtomicU64::new(0));
    let d = start_n1_with(&net, dir.path(), &trust, state_clock(&t, &st));
    d.tick();
    for o in [power.cert, power.revocation] {
        trust.write().unwrap().insert(o).unwrap();
    }
    d.tick();
    drain(&d, &t);
    let before = d.stats().rotations;
    for _ in 0..6 {
        st.store(1, Ordering::SeqCst);
        d.tick();
        assert!(d.is_allied(&n3), "allied while unsynced");
        st.store(0, Ordering::SeqCst);
        d.tick();
        assert!(!d.is_allied(&n3), "out of date while synced");
        drain(&d, &t);
    }
    assert_eq!(d.stats().rotations, before, "no rotation");
}

/// N3 is suspended and its NodeCert has lapsed: while the clock is
/// synced it is out of date, and while unsynced (validity windows not
/// enforced, §13.3) it is suspended. It stays removed through every
/// change of clock state: no rotation after the first.
#[test]
fn a_suspended_node_out_of_date_by_turns_rotates_nothing() {
    use mm_admission::object::SuspensionVote;
    let mut net = Net::new(65, LinkProfile::perfect());
    let boot = net.boot("N1");
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let dir = common::tempdir();
    let n3 = net.id("N3");
    let t = Arc::new(AtomicU64::new(now_ms() + 301 * DAY));
    let st = Arc::new(AtomicU64::new(1));
    let d = start_n1_with(&net, dir.path(), &trust, state_clock(&t, &st));
    d.tick();
    let mesh = net.ops.mesh;
    for (key, chain) in net.ops.keys.values_mut() {
        let vote = mm_admission::mint::suspension_vote(
            key,
            chain,
            mesh,
            SuspensionVote {
                subject: n3,
                subject_kind: revoke::NODE,
                reason: 2,
                evidence: vec![],
                note: String::new(),
            },
            mm_admission::mint::hlc(t.load(Ordering::SeqCst) - MIN),
        )
        .unwrap();
        trust.write().unwrap().insert(vote).unwrap();
    }
    d.tick();
    assert!(!d.is_allied(&n3), "N3 suspended");
    drain(&d, &t);
    let before = d.stats().rotations;
    for _ in 0..6 {
        st.store(0, Ordering::SeqCst);
        d.tick();
        assert!(!d.is_allied(&n3), "out of date while synced");
        drain(&d, &t);
        st.store(1, Ordering::SeqCst);
        d.tick();
        assert!(!d.is_allied(&n3), "suspended while unsynced");
        drain(&d, &t);
    }
    assert_eq!(d.stats().rotations, before, "no rotation");
}
