//! A real mail server in an allied mesh runs discovery (design §6.7, §7,
//! §8.3): two mail nodes over QUIC on loopback, sharing a LAN.
//!
//! N2 is a genesis node. N4 is the joiner: its kit's contact addresses are
//! stale and it starts with no discovery key, so it can neither dial a
//! contact nor verify a beacon. It must find N2 from N2's beacon (a
//! stale-key attempt at the beacon's address, §7.6), be admitted, and get
//! the discovery key from N2 inside the session (op 13, which only the
//! node's discovery hook serves). A rogue holding N4's stolen kit and
//! bundle with its own key is refused, logged, and never allied.

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mm_acceptance::admission::{RogueCreds, found_at};
use mm_acceptance::sut::{NodePlan, Plan, RogueVariant};
use mm_admission::auth::HandshakeKey;
use mm_admission::beacon::DiscKey;
use mm_admission::kit::NodeBootstrap;
use mm_admission::net::{AlliedAuthenticator, system_clock};
use mm_admission::object::PeerAddr;
use mm_admission::sig::Signer as _;
use mm_crypto::{KemSecretKey, SigningKey};
use mm_discovery::lan::BoxFuture;
use mm_discovery::{ContactSource, DiscoveryParams, Lan};
use mm_mail::allied::{AlliedNode, AlliedSetup, SOFTWARE, start_allied_node};
use mm_mail::node::{MeshTrust, NodeIdentity};
use mm_net::{EndpointSettings, LinkClass, PeerId, Transport};
use mm_node::{NodeParams, SystemClock};
use tokio::sync::mpsc;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn plan() -> Plan {
    let np = |n: &str, op: &str, e: &[&str], stale| NodePlan {
        name: n.into(),
        operator: op.into(),
        endorsers: e.iter().map(|s| s.to_string()).collect(),
        stale_contacts: stale,
    };
    Plan {
        seed: 33,
        quorum: 2,
        operators: ["op1", "op2", "op3", "op4"].map(String::from).to_vec(),
        genesis_nodes: vec![
            np("N1", "op1", &[], false),
            np("N2", "op2", &[], false),
            np("N3", "op3", &[], false),
        ],
        joiner: np("N4", "op4", &["op1", "op2"], true),
        users: Vec::new(),
        rogues: vec![RogueVariant::StolenKit],
        time_scale: 1.0,
        two_meks: Vec::new(),
    }
}

/// A datagram heard, with the address it came from.
type Frame = (SocketAddr, Vec<u8>);

/// One broadcast domain on loopback: a beacon carries its sender's own
/// socket address, as on a real LAN.
#[derive(Default)]
struct Hub {
    members: Mutex<Vec<(SocketAddr, mpsc::UnboundedSender<Frame>)>>,
}

struct HubLan {
    hub: Arc<Hub>,
    me: SocketAddr,
    rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Frame>>,
}

impl HubLan {
    fn join(hub: &Arc<Hub>, me: SocketAddr) -> Arc<Self> {
        let (tx, rx) = mpsc::unbounded_channel();
        hub.members.lock().unwrap().push((me, tx));
        Arc::new(Self {
            hub: hub.clone(),
            me,
            rx: tokio::sync::Mutex::new(rx),
        })
    }
}

impl Lan for HubLan {
    fn broadcast(&self, build: &dyn Fn(SocketAddr) -> Vec<u8>) -> usize {
        let members = self.hub.members.lock().unwrap();
        members
            .iter()
            .filter(|(a, _)| *a != self.me)
            .filter(|(_, tx)| tx.send((self.me, build(self.me))).is_ok())
            .count()
    }

    fn recv(&self) -> BoxFuture<'_, Option<(SocketAddr, Vec<u8>)>> {
        Box::pin(async move { self.rx.lock().await.recv().await })
    }
}

fn fast() -> DiscoveryParams {
    let ms = Duration::from_millis;
    DiscoveryParams {
        beacon_fast: ms(200),
        beacon_slow: ms(400),
        beacon_redial: ms(1000),
        allied_refresh: ms(200),
        stale_gap: ms(300),
        contact_fallback: ms(300),
        review_interval: Duration::from_secs(2),
        tick: ms(100),
        key_resend: ms(300),
        request_timeout: Duration::from_secs(10),
        ..DiscoveryParams::default()
    }
}

/// Where each genesis node listens, by node id: what their PeerRecords
/// would say. The joiner's kit addresses are stale, so it gets nothing.
type Book = Arc<Mutex<HashMap<[u8; 32], SocketAddr>>>;

fn start(
    boot: &NodeBootstrap,
    hub: Option<&Arc<Hub>>,
    book: Option<&Book>,
    dir: &std::path::Path,
    joining: bool,
) -> AlliedNode {
    start_with(boot, hub, book, dir, joining, NodeParams::for_tests())
}

/// As [`start`], signing the node's own loopback address into its
/// PeerRecord.
fn start_advertised(
    boot: &NodeBootstrap,
    hub: Option<&Arc<Hub>>,
    book: Option<&Book>,
    dir: &std::path::Path,
) -> AlliedNode {
    start_full(boot, hub, book, dir, false, NodeParams::for_tests(), true)
}

fn start_with(
    boot: &NodeBootstrap,
    hub: Option<&Arc<Hub>>,
    book: Option<&Book>,
    dir: &std::path::Path,
    joining: bool,
    params: NodeParams,
) -> AlliedNode {
    start_full(boot, hub, book, dir, joining, params, false)
}

fn start_full(
    boot: &NodeBootstrap,
    hub: Option<&Arc<Hub>>,
    book: Option<&Book>,
    dir: &std::path::Path,
    joining: bool,
    params: NodeParams,
    advertise: bool,
) -> AlliedNode {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let resolver: mm_discovery::Resolver = match book {
        Some(book) => {
            book.lock().unwrap().insert(boot.identity().kid().0, addr);
            let book = book.clone();
            Arc::new(move |id: &mm_admission::NodeId| book.lock().unwrap().get(&id.0).copied())
        }
        None => Arc::new(|_: &mm_admission::NodeId| None),
    };
    let seed = *boot.identity_seed;
    let me = NodeIdentity {
        name: boot.name.clone(),
        mesh: mm_core::ids::MeshId(boot.kit.charter_chain[0].oid().0),
        signing: SigningKey::from_seed(&seed),
        release: KemSecretKey::from_bytes([7; 32]),
        release_epoch: 1,
    };
    start_allied_node(
        boot,
        me,
        AlliedSetup {
            accounts: Vec::new(),
            params,
            discovery: fast(),
            seed: seed[0].into(),
            clock: system_clock(),
            lan: hub.map(|h| {
                let l: Arc<dyn Lan> = HubLan::join(h, addr);
                l
            }),
            resolver: Some(resolver),
            joining,
            advertise: if advertise {
                vec![PeerAddr {
                    ip: vec![127, 0, 0, 1],
                    port: addr.port(),
                    kind: 1,
                }]
            } else {
                Vec::new()
            },
        },
        dir,
        socket,
        Arc::new(SystemClock),
        mm_node::tokio_spawner(),
    )
    .unwrap()
}

async fn wait(what: &str, limit: Duration, mut cond: impl FnMut() -> bool) {
    let until = Instant::now() + limit;
    while !cond() {
        assert!(Instant::now() < until, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_joiner_finds_a_mail_server_by_beacon_gets_the_key_and_a_rogue_is_refused() {
    let founding = found_at(&plan(), now_ms()).unwrap();
    let boot = |n: &str| NodeBootstrap::decode(&founding.nodes[n]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let hub = Arc::new(Hub::default());

    let book = Book::default();
    // N1 is off the LAN; it reaches N2 at the address its records give.
    let n1 = start(
        &boot("N1"),
        None,
        Some(&book),
        &dir.path().join("n1"),
        false,
    );
    let mut b2 = boot("N2");
    assert_eq!(b2.kit.disc_key.as_ref().map(|k| k.epoch), Some(1));
    b2.kit.disc_key = Some(DiscKey::generate(2, &mut mm_admission::rng::OsRng));
    let n2 = start_advertised(&b2, Some(&hub), Some(&book), &dir.path().join("n2"));
    let mut b4 = boot("N4");
    b4.kit.disc_key = None;
    let n4_id = b4.identity().kid();
    let n2_id = boot("N2").identity().kid();
    let n1_id = boot("N1").identity().kid();
    wait("N1 and N2 to connect", Duration::from_secs(10), || {
        n1.mail
            .handle
            .trust_ready()
            .is_ok_and(|r| r.contains(&PeerId(n2_id.0)))
    })
    .await;
    // N2 holds a newer key than N1's kit, and its Hello says so: N1 hands
    // it nothing, and takes N2's.
    wait("N1 to adopt N2's key", Duration::from_secs(10), || {
        n1.discovery.epoch() == 2
    })
    .await;
    assert_eq!(
        n1.discovery.stats().keys_sent,
        0,
        "{:?}",
        n1.discovery.stats()
    );
    // N2's own signed PeerRecord reached N1 with mesh state (§7.1).
    let n2_port = n2.mail.handle.local_addr().unwrap().port();
    wait("N2's PeerRecord at N1", Duration::from_secs(10), || {
        n1.trust
            .read()
            .peer_record(&n2_id)
            .is_some_and(|r| r.addrs.iter().any(|a| a.port == n2_port) && r.sw == SOFTWARE)
    })
    .await;
    for n in [&n1, &n2] {
        assert!(
            !n.mesh.nodes().iter().any(|n| n.id == n4_id.0),
            "nobody knows the joiner before it joins"
        );
    }
    let n4 = start(&b4, Some(&hub), None, &dir.path().join("n4"), true);
    assert_eq!(n4.discovery.epoch(), 0, "the joiner starts with no key");

    wait(
        "N4 to join N2 and get the key",
        Duration::from_secs(20),
        || {
            n4.discovery.first_contact().is_some()
                && n4.discovery.epoch() > 0
                && n2.mesh.nodes().iter().any(|n| n.id == n4_id.0)
        },
    )
    .await;
    // N1 never met N4: it learns of it from N2's mesh state (§9.4).
    wait("N1 to see N4 as allied", Duration::from_secs(20), || {
        n1.mesh.nodes().iter().any(|n| n.id == n4_id.0)
    })
    .await;

    let first = n4.discovery.first_contact().unwrap();
    assert_eq!(first.peer, n2_id);
    assert_eq!(first.via, ContactSource::Beacon, "found by beacon");
    assert_eq!(
        n4.discovery.epoch(),
        n2.discovery.epoch(),
        "the joiner holds N2's discovery key, handed over by op 13"
    );
    assert!(
        n2.discovery.stats().keys_sent >= 1,
        "{:?}",
        n2.discovery.stats()
    );
    // The joiner's trust store holds the mesh: N1 and N2 are allied there.
    assert!(n4.mesh.nodes().iter().any(|n| n.id == n2_id.0));
    assert!(n4.mesh.nodes().iter().any(|n| n.id == n1_id.0));

    // A rogue with the joiner's stolen kit and bundle, and its own key.
    let (rogue, rogue_id) = rogue(&founding);
    let transport = rogue_endpoint(&rogue);
    let before = n2.mail.handle.refusals().unwrap().total();
    let r = mm_admission::net::dial(
        &transport,
        &rogue,
        n2.mail.handle.local_addr().unwrap(),
        PeerId(n2_id.0),
        LinkClass::Lan.settings(),
    )
    .await;
    assert!(r.is_err(), "the rogue got a session");
    wait("N2 to log the refusal", Duration::from_secs(5), || {
        n2.mail.handle.refusals().unwrap().total() > before
    })
    .await;
    assert_eq!(
        n2.mail.handle.refusals().unwrap().since(before),
        (0, vec![mm_net::rpc::close::REFUSED])
    );
    assert!(!n2.mesh.nodes().iter().any(|n| n.id == rogue_id.0));
    assert_eq!(n2.mail.handle.stats().unwrap().hosts_blocked, 0);
    transport.shutdown();
    // Stopping a node stops its discovery: no more beacons. A running N2
    // beacons every 200 ms (±20%), so half a second would hear two.
    n2.shutdown();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let sent = n2.discovery.stats().beacons_sent;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        n2.discovery.stats().beacons_sent,
        sent,
        "N2 beacons after shutdown"
    );
    n1.shutdown();
    n4.shutdown();
}

/// An authenticator for rogue (c): the joiner's stolen kit and bundle,
/// with its own identity key.
fn rogue(founding: &mm_acceptance::sut::Founding) -> (Arc<AlliedAuthenticator>, mm_admission::Kid) {
    let creds = RogueCreds::decode(&founding.rogues[&RogueVariant::StolenKit]).unwrap();
    let kit = creds.kit.clone().unwrap();
    let key = mm_admission::sig::SigningKey::from_seed(&creds.identity_seed);
    let id = key.kid();
    let auth = Arc::new(AlliedAuthenticator::new(
        key,
        vec![HandshakeKey::from_seed(1, &[9; 32])],
        creds.bundle.clone(),
        Arc::new(std::sync::RwLock::new(kit.trust_set().unwrap())),
        system_clock(),
    ));
    (auth, id)
}

fn rogue_endpoint(auth: &Arc<AlliedAuthenticator>) -> Transport {
    Transport::new(
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        EndpointSettings::new(mm_net::ALPN),
        auth.clone(),
        1,
    )
    .unwrap()
}

/// The per-host refusal bound is the node's parameter: the acceptance run
/// raises it, since every peer there shares one loopback host.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mail_server_blocks_a_host_past_its_per_host_refusal_bound() {
    let founding = found_at(&plan(), now_ms()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let boot = NodeBootstrap::decode(&founding.nodes["N2"]).unwrap();
    let n2_id = boot.identity().kid();
    let n2 = start_with(
        &boot,
        None,
        None,
        dir.path(),
        false,
        NodeParams {
            refusals_per_minute_per_host: 2,
            ..NodeParams::for_tests()
        },
    );
    let addr = n2.mail.handle.local_addr().unwrap();
    let (rogue, _) = rogue(&founding);
    // Each dial from a fresh port: no one address passes its own bound.
    for _ in 0..3 {
        let t = rogue_endpoint(&rogue);
        let r =
            mm_admission::net::dial(&t, &rogue, addr, PeerId(n2_id.0), LinkClass::Lan.settings())
                .await;
        assert!(r.is_err());
        t.shutdown();
    }
    wait("the host block", Duration::from_secs(5), || {
        n2.mail.handle.stats().unwrap().hosts_blocked == 1
    })
    .await;
    assert_eq!(n2.mail.handle.refusals().unwrap().total(), 3);
    n2.shutdown();
}

/// A mail server keeps its discovery state in its data directory (§18.1):
/// restarted from a kit whose key is older than the one it held, it keeps
/// the newer key, which the kit's key would otherwise replace.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mail_server_keeps_its_discovery_key_across_a_restart() {
    let founding = found_at(&plan(), now_ms()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let kit = NodeBootstrap::decode(&founding.nodes["N2"]).unwrap();
    assert_eq!(kit.kit.disc_key.as_ref().map(|k| k.epoch), Some(1));
    let mut newer = NodeBootstrap::decode(&founding.nodes["N2"]).unwrap();
    newer.kit.disc_key = Some(DiscKey::generate(2, &mut mm_admission::rng::OsRng));

    let n2 = start(&newer, None, None, dir.path(), false);
    assert_eq!(n2.discovery.epoch(), 2);
    assert!(dir.path().join(mm_discovery::store::FILE_NAME).exists());
    n2.shutdown();
    drop(n2);

    let n2 = start(&kit, None, None, dir.path(), false);
    assert_eq!(
        n2.discovery.epoch(),
        2,
        "the stored key, not the kit's older one"
    );
    n2.shutdown();

    // A fresh data directory starts on the kit's key.
    let fresh = tempfile::tempdir().unwrap();
    let n2 = start(&kit, None, None, fresh.path(), false);
    assert_eq!(n2.discovery.epoch(), 1);
    n2.shutdown();
}

/// Design §7.3: a mail server's discovery waits for an op-13 answer longer
/// than a peer holds the op 13 for its trust sync (half the node's request
/// timeout), so a BUSY is not taken for no answer. Here discovery asks for
/// 10 s against the node's 60 s, whose hold is 30 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mail_servers_op13_calls_outwait_a_peers_hold() {
    let founding = found_at(&plan(), now_ms()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let boot = NodeBootstrap::decode(&founding.nodes["N1"]).unwrap();
    let params = NodeParams {
        request_timeout: Duration::from_secs(60),
        ..NodeParams::for_tests()
    };
    assert_eq!(fast().request_timeout, Duration::from_secs(10));
    let n1 = start_with(&boot, None, None, dir.path(), false, params.clone());
    let t = n1.discovery.params().request_timeout;
    n1.shutdown();
    assert!(t > params.sync_hold(), "{t:?} vs {:?}", params.sync_hold());
    assert_eq!(t, params.request_timeout);
}
