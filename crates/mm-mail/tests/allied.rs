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
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mm_acceptance::admission::{RogueCreds, found_at};
use mm_acceptance::sut::{NodePlan, Plan, RogueVariant};
use mm_admission::auth::HandshakeKey;
use mm_admission::beacon::DiscKey;
use mm_admission::kit::NodeBootstrap;
use mm_admission::net::{AlliedAuthenticator, system_clock};
use mm_admission::object::{PeerAddr, PeerRecord, Revocation, SignedObject, revoke};
use mm_admission::sig::Signer as _;
use mm_crypto::{KemSecretKey, SigningKey};
use mm_discovery::lan::BoxFuture;
use mm_discovery::{ContactSource, DiscoveryParams, Lan};
use mm_mail::allied::{AlliedNode, AlliedSetup, SOFTWARE, start_allied_node};
use mm_mail::node::{MeshTrust, NodeIdentity};
use mm_net::rpc::status;
use mm_net::{EndpointSettings, LinkClass, PeerId, Transport};
use mm_node::{Clock, NodeParams, SystemClock};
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
        // A revocation's rotation comes within a fifth of a second
        // (§7.3's wait is 0-10 minutes).
        rotation_jitter: ms(200),
        ..DiscoveryParams::default()
    }
}

/// The system clock moved by a shift the test sets: a node's own clock,
/// running ahead as a test needs (a minute, an hour) without waiting.
#[derive(Clone, Debug, Default)]
struct Shifted(Arc<AtomicI64>);

impl Shifted {
    fn ahead(&self, d: Duration) {
        self.0.fetch_add(d.as_millis() as i64, Ordering::SeqCst);
    }

    fn back(&self, d: Duration) {
        self.0.fetch_sub(d.as_millis() as i64, Ordering::SeqCst);
    }
}

impl Clock for Shifted {
    fn now_ms(&self) -> u64 {
        now_ms().saturating_add_signed(self.0.load(Ordering::SeqCst))
    }
}

/// What a node signs into its PeerRecord.
#[derive(Clone)]
enum Advertise {
    Nothing,
    /// Its own loopback address.
    Own,
    These(Vec<PeerAddr>),
}

fn addr(port: u16) -> PeerAddr {
    PeerAddr {
        ip: vec![192, 0, 2, 1],
        port,
        kind: 2,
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
    start_full(
        boot,
        hub,
        book,
        dir,
        false,
        NodeParams::for_tests(),
        Advertise::Own,
        Arc::new(SystemClock),
    )
}

fn start_with(
    boot: &NodeBootstrap,
    hub: Option<&Arc<Hub>>,
    book: Option<&Book>,
    dir: &std::path::Path,
    joining: bool,
    params: NodeParams,
) -> AlliedNode {
    start_full(
        boot,
        hub,
        book,
        dir,
        joining,
        params,
        Advertise::Nothing,
        Arc::new(SystemClock),
    )
}

/// As [`start`], with the node's own clock and what it advertises.
fn start_clocked(
    boot: &NodeBootstrap,
    book: Option<&Book>,
    dir: &std::path::Path,
    advertise: Advertise,
    clock: Arc<dyn Clock>,
) -> AlliedNode {
    start_full(
        boot,
        None,
        book,
        dir,
        false,
        NodeParams::for_tests(),
        advertise,
        clock,
    )
}

fn identity(boot: &NodeBootstrap) -> NodeIdentity {
    let seed = *boot.identity_seed;
    NodeIdentity {
        name: boot.name.clone(),
        mesh: mm_core::ids::MeshId(boot.kit.charter_chain[0].oid().0),
        signing: SigningKey::from_seed(&seed),
        release: KemSecretKey::from_bytes([7; 32]),
        release_epoch: 1,
    }
}

fn setup(params: NodeParams, seed: u64) -> AlliedSetup {
    AlliedSetup {
        accounts: Vec::new(),
        params,
        discovery: fast(),
        seed,
        lan: None,
        resolver: None,
        joining: false,
        advertise: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn start_full(
    boot: &NodeBootstrap,
    hub: Option<&Arc<Hub>>,
    book: Option<&Book>,
    dir: &std::path::Path,
    joining: bool,
    params: NodeParams,
    advertise: Advertise,
    clock: Arc<dyn Clock>,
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
    let me = identity(boot);
    start_allied_node(
        boot,
        me,
        AlliedSetup {
            lan: hub.map(|h| {
                let l: Arc<dyn Lan> = HubLan::join(h, addr);
                l
            }),
            resolver: Some(resolver),
            joining,
            advertise: match advertise {
                Advertise::Nothing => Vec::new(),
                Advertise::Own => vec![PeerAddr {
                    ip: vec![127, 0, 0, 1],
                    port: addr.port(),
                    kind: 1,
                }],
                Advertise::These(a) => a,
            },
            ..setup(params, boot.identity_seed[0].into())
        },
        dir,
        socket,
        clock,
        mm_node::tokio_spawner(),
    )
    .unwrap()
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// The node's own PeerRecord, as its trust store holds it.
fn own_record(n: &AlliedNode, boot: &NodeBootstrap) -> Option<PeerRecord> {
    n.trust.read().peer_record(&boot.identity().kid()).cloned()
}

/// Waits for the node's own PeerRecord to meet `cond`, and returns it.
async fn record_where(
    what: &str,
    n: &AlliedNode,
    boot: &NodeBootstrap,
    cond: impl Fn(&PeerRecord) -> bool,
) -> PeerRecord {
    wait(what, Duration::from_secs(5), || {
        own_record(n, boot).is_some_and(|r| cond(&r))
    })
    .await;
    own_record(n, boot).unwrap()
}

/// Checks that the node signs no new PeerRecord: after each of its next
/// six checks of whether one is due, five of which began after this was
/// called (so after whatever the test changed before it). That is as many
/// checks as the 600 ms this watched for before at the tests' 100 ms
/// tick, and a check's state may carry over from one to the next (mesh
/// time settling, a failure's retry wait), so fewer would not do. Waiting
/// on the node's own count rather than on time also fails, rather than
/// passes, if the node stops checking.
async fn no_new_record(what: &str, n: &AlliedNode, boot: &NodeBootstrap, seq: u64) {
    let from = n.own_record_checks();
    // The check under way when this was called may have begun before the
    // change; the ones after it did not.
    for k in 1..=6 {
        let until = Instant::now() + Duration::from_secs(5);
        while n.own_record_checks() < from + k {
            assert!(Instant::now() < until, "{what}: the node stopped checking");
            tokio::time::sleep(ms(5)).await;
        }
        let now = own_record(n, boot).map(|r| r.seq);
        assert_eq!(now, Some(seq), "{what}");
    }
}

/// `boot`'s node revoking its own key (as a compromised node is revoked),
/// dated a minute ago.
fn self_revocation(boot: &NodeBootstrap) -> SignedObject {
    let key = boot.identity();
    let at = now_ms() - 60_000;
    mm_admission::mint::revoke_self(
        &key,
        boot.kit.trust_set().unwrap().mesh_id(),
        Revocation {
            subject: key.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: at,
            last_good: None,
            evidence: Vec::new(),
        },
        mm_admission::mint::hlc(at),
    )
    .unwrap()
}

fn ready(n: &AlliedNode, peer: mm_admission::Kid) -> bool {
    n.mail
        .handle
        .trust_ready()
        .is_ok_and(|r| r.contains(&PeerId(peer.0)))
}

fn allied(n: &AlliedNode, peer: mm_admission::Kid) -> bool {
    n.mesh.nodes().iter().any(|e| e.id == peer.0)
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

/// A mail server restarted while its disk is full comes up: none of its
/// stores (node, mail, trust, discovery) writes on an open that has
/// nothing new to keep, so the full disk (`mm-faultdisk`, real failing
/// writes) does not stop the start.
#[cfg(feature = "fault-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mail_server_restarted_on_a_full_disk_starts() {
    let founding = found_at(&plan(), now_ms()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let kit = NodeBootstrap::decode(&founding.nodes["N2"]).unwrap();
    let n2 = start(&kit, None, None, dir.path(), false);
    n2.shutdown();
    drop(n2);

    mm_faultdisk::set_full(dir.path(), true).unwrap();
    let n2 = start(&kit, None, None, dir.path(), false);
    // And stays up on the full disk.
    tokio::time::sleep(ms(300)).await;
    assert!(n2.mail.handle.is_running());
    mm_faultdisk::set_full(dir.path(), false).unwrap();
    n2.mail.handle.check_store().unwrap();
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

/// A start that fails leaves nothing running: here the node's identity
/// names another mesh than its kit's Charter, which the start checks
/// before the node takes its socket, so the port is free again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_refused_for_another_mesh_leaves_nothing_running() {
    let founding = found_at(&plan(), now_ms()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let boot = NodeBootstrap::decode(&founding.nodes["N2"]).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let mut me = identity(&boot);
    me.mesh = mm_core::ids::MeshId([0x5a; 32]);
    let r = start_allied_node(
        &boot,
        me,
        AlliedSetup {
            advertise: vec![addr_of(addr)],
            ..setup(NodeParams::for_tests(), 1)
        },
        dir.path(),
        socket,
        Arc::new(SystemClock),
        mm_node::tokio_spawner(),
    );
    let Err(e) = r else {
        panic!("a node of another mesh started")
    };
    assert!(e.contains("mesh"), "{e}");
    UdpSocket::bind(addr).expect("the refused start still holds its port");
}

fn addr_of(a: SocketAddr) -> PeerAddr {
    PeerAddr {
        ip: vec![127, 0, 0, 1],
        port: a.port(),
        kind: 1,
    }
}

/// Design v1.4 row 48: a mail server signs its own PeerRecord only once
/// its mesh time settles, so a record is never dated by a clock that a
/// decision has not looked at yet. Here no neighbour answers: it signs
/// nothing until the settle wait has passed (shortened by the test).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mail_server_signs_its_peer_record_once_its_time_settles() {
    let founding = found_at(&plan(), now_ms()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let boot = NodeBootstrap::decode(&founding.nodes["N2"]).unwrap();
    let n2 = start_full(
        &boot,
        None,
        None,
        dir.path(),
        false,
        NodeParams {
            time_settle_wait: Duration::from_secs(600),
            ..NodeParams::for_tests()
        },
        Advertise::These(vec![addr(7000)]),
        Arc::new(SystemClock),
    );
    let before = own_record(&n2, &boot).map(|r| r.seq);
    for _ in 0..6 {
        tokio::time::sleep(ms(100)).await;
        assert!(!n2.mail.time.settled());
        assert_eq!(
            own_record(&n2, &boot).map(|r| r.seq),
            before,
            "a PeerRecord signed before the node's time settled"
        );
    }
    n2.mail.time.set_settle_wait(Duration::ZERO);
    let r = record_where("N2's PeerRecord once settled", &n2, &boot, |r| {
        Some(r.seq) != before
    })
    .await;
    assert_eq!(r.addrs, vec![addr(7000)]);
    n2.shutdown();
}

/// Every part of a mail server judges by the node's own mesh time and
/// its state (§13.3): its trust store, which closes sessions, states
/// what the node's time states, and its PeerRecord is dated by that time,
/// here three days ahead of the system's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mail_server_judges_by_its_own_mesh_time() {
    let founding = found_at(&plan(), now_ms()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let boot = NodeBootstrap::decode(&founding.nodes["N2"]).unwrap();
    let clock = Shifted::default();
    clock.ahead(Duration::from_secs(3 * 86_400));
    let n2 = start_clocked(
        &boot,
        None,
        dir.path(),
        Advertise::These(vec![addr(7000)]),
        Arc::new(clock.clone()),
    );
    let r = record_where("N2's PeerRecord", &n2, &boot, |_| true).await;
    let (now, state) = n2.mail.time.now_and_state();
    assert_eq!(n2.trust.clock_state(), state, "the trust store's clock");
    assert!(
        r.seq.abs_diff(now) < 60_000,
        "dated {} ms off the node's time",
        r.seq as i64 - now as i64
    );
    n2.shutdown();
}

/// §7.1: a mail server signs a new PeerRecord when its addresses change,
/// and every `peer_record_refresh` (1 h; that part in
/// [`a_mail_server_refreshes_its_peer_record_hourly`]), never more than one
/// per `peer_record_min_interval` (60 s); a new discovery epoch alone signs
/// nothing, and the next record carries it (row 50). The node's clock is
/// moved ahead rather than waited for. On the way, op 13 from a node that
/// is not allied is refused, and the key it offered not taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mail_server_refreshes_its_peer_record() {
    let founding = found_at(&plan(), now_ms()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let boot = NodeBootstrap::decode(&founding.nodes["N2"]).unwrap();
    let n1_id = NodeBootstrap::decode(&founding.nodes["N1"])
        .unwrap()
        .identity()
        .kid();
    let clock = Shifted::default();
    let n2 = start_clocked(
        &boot,
        None,
        dir.path(),
        Advertise::These(vec![addr(7000)]),
        Arc::new(clock.clone()),
    );
    let first = record_where("the first record", &n2, &boot, |r| r.disc_epoch == 1).await;
    no_new_record("nothing changed", &n2, &boot, first.seq).await;

    // A key from a node that is not allied is refused (§7.3).
    let (_, rogue_id) = rogue(&founding);
    let offered = DiscKey::generate(5, &mut mm_admission::rng::OsRng);
    let r = n2.discovery.serve(
        PeerId(rogue_id.0),
        &mm_discovery::wire::key_request(&offered),
    );
    assert_eq!(r.status, status::NOT_ALLIED);
    assert_eq!(n2.discovery.epoch(), 1, "took a key from a rogue");

    // From an allied node it is adopted: the record says so, once the
    // minimum interval has passed.
    let r = n2
        .discovery
        .serve(PeerId(n1_id.0), &mm_discovery::wire::key_request(&offered));
    assert_eq!(r.status, status::OK, "{r:?}");
    assert_eq!(n2.discovery.epoch(), 5);
    // A new epoch alone signs nothing (design v1.4 row 50): any allied
    // node can raise it once a minute.
    clock.ahead(Duration::from_secs(61));
    no_new_record("a new epoch alone", &n2, &boot, first.seq).await;

    // New addresses: a record at once, as the minimum interval has
    // passed, and it carries the new epoch.
    n2.set_advertise(vec![addr(7001)]);
    let second = record_where("the new address", &n2, &boot, |r| {
        r.addrs == vec![addr(7001)]
    })
    .await;
    assert!(second.seq > first.seq);
    assert_eq!(second.disc_epoch, 5);

    // New addresses again, within the minimum interval: they wait.
    n2.set_advertise(vec![addr(7001), addr(7002)]);
    no_new_record("within the minimum interval", &n2, &boot, second.seq).await;
    clock.ahead(Duration::from_secs(61));
    let third = record_where("the new addresses", &n2, &boot, |r| {
        r.addrs == vec![addr(7001), addr(7002)]
    })
    .await;
    assert!(third.seq > second.seq);
    assert_eq!(third.disc_epoch, 5);
    no_new_record("nothing changed", &n2, &boot, third.seq).await;

    // No addresses: no more records.
    n2.set_advertise(Vec::new());
    clock.ahead(Duration::from_secs(2 * 3600));
    no_new_record("with no addresses", &n2, &boot, third.seq).await;
    n2.shutdown();
}

/// §7.1, as [`a_mail_server_refreshes_its_peer_record`] goes on, on a node
/// of its own so that the two wait side by side: with nothing changed, a
/// mail server signs a new PeerRecord every `peer_record_refresh` (1 h),
/// carrying what the last one did; a clock that goes back restarts the
/// hour from the time it reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mail_server_refreshes_its_peer_record_hourly() {
    let founding = found_at(&plan(), now_ms()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let boot = NodeBootstrap::decode(&founding.nodes["N2"]).unwrap();
    let clock = Shifted::default();
    let n2 = start_clocked(
        &boot,
        None,
        dir.path(),
        Advertise::These(vec![addr(7001), addr(7002)]),
        Arc::new(clock.clone()),
    );
    let third = record_where("the first record", &n2, &boot, |_| true).await;
    assert_eq!(third.disc_epoch, 1);
    // An epoch adopted from an allied node signs nothing of its own; the
    // hourly record carries it.
    let n1_id = NodeBootstrap::decode(&founding.nodes["N1"])
        .unwrap()
        .identity()
        .kid();
    let offered = DiscKey::generate(5, &mut mm_admission::rng::OsRng);
    let r = n2
        .discovery
        .serve(PeerId(n1_id.0), &mm_discovery::wire::key_request(&offered));
    assert_eq!(r.status, status::OK, "{r:?}");

    // Nothing else changes for an hour.
    clock.ahead(Duration::from_secs(59 * 60));
    no_new_record("before the hour", &n2, &boot, third.seq).await;
    clock.ahead(Duration::from_secs(2 * 60));
    let fourth = record_where("the hourly record", &n2, &boot, |r| r.seq > third.seq).await;
    assert_eq!((&fourth.addrs, fourth.disc_epoch), (&third.addrs, 5));
    assert_eq!(fourth.sw, SOFTWARE);

    // The clock goes back two hours: no record for that, nor one a tick
    // until it catches up; the hour counts again from the time it reads.
    clock.back(Duration::from_secs(2 * 3600));
    no_new_record("after the clock went back", &n2, &boot, fourth.seq).await;
    clock.ahead(Duration::from_secs(59 * 60));
    no_new_record("before the hour, counted anew", &n2, &boot, fourth.seq).await;
    clock.ahead(Duration::from_secs(2 * 60));
    let fifth = record_where(
        "the hourly record after the clock went back",
        &n2,
        &boot,
        |r| r.seq > fourth.seq,
    )
    .await;
    no_new_record("after the hourly record", &n2, &boot, fifth.seq).await;
    n2.shutdown();
}

/// Restarted with nothing changed, a mail server signs no new PeerRecord
/// (§7.1: it keeps the one its trust store holds until the hour is up);
/// restarted with new addresses, it signs one above the held record once
/// the minimum interval has passed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restarted_mail_server_keeps_its_peer_record_until_it_changes() {
    let founding = found_at(&plan(), now_ms()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let boot = NodeBootstrap::decode(&founding.nodes["N2"]).unwrap();
    let clock = Shifted::default();
    let run = |a: Vec<PeerAddr>| {
        start_clocked(
            &boot,
            None,
            dir.path(),
            Advertise::These(a),
            Arc::new(clock.clone()),
        )
    };
    let n2 = run(vec![addr(7000)]);
    let first = record_where("the first record", &n2, &boot, |_| true).await;
    n2.shutdown();
    drop(n2);

    let n2 = run(vec![addr(7000)]);
    no_new_record("restarted unchanged", &n2, &boot, first.seq).await;
    n2.shutdown();
    drop(n2);

    let n2 = run(vec![addr(7001)]);
    no_new_record("within the minimum interval", &n2, &boot, first.seq).await;
    clock.ahead(Duration::from_secs(61));
    let second = record_where("the new address", &n2, &boot, |r| {
        r.addrs == vec![addr(7001)]
    })
    .await;
    assert!(second.seq > first.seq);
    n2.shutdown();
}

/// Design §8.6, §7.3: a peer revoked while its session is live. N2 learns
/// N3's revocation: it closes its session with N3 at once, N3 drops out
/// of the nodes N2 routes for and, through N2's mesh state, out of N1's
/// too; N2 rotates its discovery key and N1 takes the new key, which N3
/// never gets; and N3 is not let back in. Restarted, N2 still holds the
/// revocation and the newer key, and meets N1 again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_revoked_while_its_session_is_live_is_cut_off() {
    let founding = found_at(&plan(), now_ms()).unwrap();
    let boot = |n: &str| NodeBootstrap::decode(&founding.nodes[n]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let book = Book::default();
    let (b1, b2, b3) = (boot("N1"), boot("N2"), boot("N3"));
    let (id1, id2, id3) = (
        b1.identity().kid(),
        b2.identity().kid(),
        b3.identity().kid(),
    );
    let n1 = start(&b1, None, Some(&book), &dir.path().join("n1"), false);
    let n2 = start(&b2, None, Some(&book), &dir.path().join("n2"), false);
    let n3 = start(&b3, None, Some(&book), &dir.path().join("n3"), false);
    wait("all three Ready", Duration::from_secs(15), || {
        ready(&n1, id2) && ready(&n2, id1) && ready(&n2, id3) && ready(&n3, id2)
    })
    .await;
    assert!(allied(&n1, id3) && allied(&n2, id3));
    let epoch = n2.discovery.epoch();

    n2.mail.handle.insert_trust(self_revocation(&b3)).unwrap();
    assert!(!allied(&n2, id3), "N2 still routes for N3");
    assert!(!n2.discovery.is_allied(&id3));
    wait("N2 to close N3's session", Duration::from_secs(5), || {
        !ready(&n2, id3) && !n2.mail.handle.connected().unwrap().contains(&PeerId(id3.0))
    })
    .await;
    wait("N1 to drop N3", Duration::from_secs(10), || {
        !allied(&n1, id3)
    })
    .await;
    // The rotation N3's revocation causes (§7.3), and N1 takes its key.
    let mut new_key = None;
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until {
        let k = n2.discovery.current_key().unwrap();
        if k.epoch > epoch {
            new_key = Some(k.clone());
        }
        if let Some(k) = &new_key {
            assert_ne!(
                n3.discovery.current_key().map(|c| c.key),
                Some(k.key),
                "the revoked N3 got N2's new key"
            );
            if n1.discovery.current_key().is_some_and(|c| c.key == k.key) {
                break;
            }
        }
        tokio::time::sleep(ms(20)).await;
    }
    let new_key = new_key.expect("N2 never rotated its key");
    assert_eq!(
        n1.discovery.current_key().map(|k| k.key),
        Some(new_key.key),
        "N1 never took N2's new key"
    );
    // N3 keeps dialling; it is not let back in.
    for _ in 0..10 {
        tokio::time::sleep(ms(100)).await;
        assert!(!ready(&n2, id3) && !ready(&n1, id3), "N3 is back");
        assert_ne!(n3.discovery.current_key().map(|c| c.key), Some(new_key.key));
    }

    // A restart keeps what N2 learned.
    n2.shutdown();
    drop(n2);
    let n2 = start(&b2, None, Some(&book), &dir.path().join("n2"), false);
    assert!(!allied(&n2, id3), "N2 forgot N3's revocation");
    assert!(n2.discovery.epoch() >= new_key.epoch, "N2 forgot its key");
    wait("N1 and N2 to meet again", Duration::from_secs(15), || {
        ready(&n1, id2) && ready(&n2, id1)
    })
    .await;
    assert!(!ready(&n2, id3));
    for n in [&n1, &n2, &n3] {
        n.shutdown();
    }
}

/// Design §7.3, §8.6: a mail server offers its discovery key on a session
/// only once that session's trust sync is done. N2 holds its own
/// revocation (as a node does once it has heard of it); N1 has not heard
/// of it and holds a newer key. N1's sync with N2 brings the revocation
/// and ends the session: N1 must never hand N2 its key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mail_server_hands_its_key_on_only_after_the_trust_sync() {
    let founding = found_at(&plan(), now_ms()).unwrap();
    let boot = |n: &str| NodeBootstrap::decode(&founding.nodes[n]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let book = Book::default();
    let b2 = boot("N2");
    let n2 = start(&b2, None, Some(&book), &dir.path().join("n2"), false);
    n2.mail.handle.insert_trust(self_revocation(&b2)).unwrap();
    let mut b1 = boot("N1");
    let newer = DiscKey::generate(2, &mut mm_admission::rng::OsRng);
    b1.kit.disc_key = Some(newer.clone());
    let n1 = start(&b1, None, Some(&book), &dir.path().join("n1"), false);
    let id2 = b2.identity().kid();
    let until = Instant::now() + Duration::from_secs(3);
    let mut met = false;
    while Instant::now() < until {
        met |= n1.mail.handle.stats().unwrap().sessions_opened > 0
            || n2.mail.handle.stats().unwrap().sessions_opened > 0;
        assert_ne!(
            n2.discovery.current_key().map(|k| k.key),
            Some(newer.key),
            "the revoked N2 got N1's key"
        );
        tokio::time::sleep(ms(5)).await;
    }
    assert!(met, "N1 and N2 never had a session: nothing was tested");
    wait(
        "N1 to learn N2's revocation",
        Duration::from_secs(5),
        || !allied(&n1, id2),
    )
    .await;
    assert_eq!(
        n1.discovery.stats().keys_sent,
        0,
        "{:?}",
        n1.discovery.stats()
    );
    n1.shutdown();
    n2.shutdown();
}

/// A record the trust store would not keep (it holds one of this node's
/// key at the top `seq`, as one signed under a far-off clock, or by a
/// holder of a stolen key, would be) is a failure, counted and logged,
/// and tried again only a `peer_record_min_interval` later, never each
/// tick.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mail_server_retries_a_record_it_could_not_store_a_minute_later() {
    let founding = found_at(&plan(), now_ms()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let boot = NodeBootstrap::decode(&founding.nodes["N2"]).unwrap();
    let clock = Shifted::default();
    let n2 = start_clocked(
        &boot,
        None,
        dir.path(),
        Advertise::These(vec![addr(7000)]),
        Arc::new(clock.clone()),
    );
    record_where("the first record", &n2, &boot, |_| true).await;
    let at = clock.now_ms();
    let top = mm_admission::mint::peer_record(
        &boot.identity(),
        mm_admission::Oid(boot.kit.charter_chain[0].oid().0),
        PeerRecord {
            seq: u64::MAX,
            addrs: vec![addr(9)],
            links: Vec::new(),
            queue: None,
            time: None,
            disc_epoch: 1,
            sw: SOFTWARE.into(),
            elog: None,
        },
        mm_admission::mint::hlc(at),
    )
    .unwrap();
    n2.mail.handle.insert_trust(top).unwrap();
    assert_eq!(own_record(&n2, &boot).map(|r| r.seq), Some(u64::MAX));
    assert_eq!(n2.own_record_failures(), 0);

    n2.set_advertise(vec![addr(7001)]);
    clock.ahead(Duration::from_secs(61));
    wait("the first failure", Duration::from_secs(5), || {
        n2.own_record_failures() == 1
    })
    .await;
    for _ in 0..6 {
        tokio::time::sleep(ms(100)).await;
        assert_eq!(n2.own_record_failures(), 1, "tried again within the minute");
    }
    assert_eq!(own_record(&n2, &boot).map(|r| r.addrs), Some(vec![addr(9)]));
    clock.ahead(Duration::from_secs(61));
    wait("the second try", Duration::from_secs(5), || {
        n2.own_record_failures() == 2
    })
    .await;
    n2.shutdown();
}
