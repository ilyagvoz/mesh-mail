//! Real nodes (mm-node over QUIC, with allied-node admission and
//! discovery) inside the mm-testkit fault harness, founded as the
//! acceptance run founds its mesh: N1 to N3 root-endorsed, N4 a joiner
//! endorsed by two operators whose kit's contact addresses are stale.

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mm_acceptance::admission::{Operators, found_with_operators};
use mm_acceptance::lan::{LanPort, LanRx, LanSegment};
use mm_acceptance::sut::{Founding, NodePlan, Plan, RogueVariant};
use mm_admission::auth::HandshakeKey;
use mm_admission::beacon::DiscKey;
use mm_admission::ids::Kid;
use mm_admission::kit::NodeBootstrap;
use mm_admission::net::{AlliedAuthenticator, system_clock};
use mm_admission::rng::OsRng;
use mm_admission::sig::Signer;
use mm_discovery::lan::BoxFuture;
use mm_discovery::{
    Discovery, DiscoveryConfig, DiscoveryParams, Lan, NodeHook, Resolver, hello_source,
};
use mm_net::PeerId;
use mm_node::{Node, NodeConfig, NodeHandle, NodeParams, Spawner, SystemClock, TestCodec};
use mm_testkit::{LinkProfile, Mesh, NodeCtx, Proto, Seed};
use zeroize::Zeroizing;

pub use mm_acceptance::admission::RogueCreds;

pub fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

pub fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// The tests in one binary take turns, so a slow machine never runs two
/// simulated meshes at once.
pub static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

pub fn plan(seed: u64) -> Plan {
    let np = |n: &str, op: &str, e: &[&str], stale| NodePlan {
        name: n.into(),
        operator: op.into(),
        endorsers: e.iter().map(|s| s.to_string()).collect(),
        stale_contacts: stale,
    };
    Plan {
        seed,
        quorum: 2,
        operators: ["op1", "op2", "op3", "op4"].map(String::from).to_vec(),
        genesis_nodes: vec![
            np("N1", "op1", &[], false),
            np("N2", "op2", &[], false),
            np("N3", "op3", &[], false),
        ],
        joiner: np("N4", "op4", &["op1", "op2"], true),
        users: Vec::new(),
        rogues: RogueVariant::ALL.to_vec(),
        time_scale: 1.0,
        two_meks: Vec::new(),
    }
}

/// Discovery timers for tests: beacons every 100 ms, quick reviews.
pub fn fast_params() -> DiscoveryParams {
    DiscoveryParams {
        beacon_fast: ms(100),
        beacon_fast_for: secs(600),
        beacon_slow: ms(400),
        beacon_redial: secs(2),
        allied_refresh: ms(500),
        rotation_jitter: ms(300),
        stale_gap: ms(150),
        contact_fallback: ms(300),
        review_interval: secs(2),
        tick: ms(100),
        request_timeout: secs(10),
        // The adoption gap is tested on its own (rules.rs); here keys
        // rise as fast as the tests hand them on.
        adopt_gap: std::time::Duration::ZERO,
        ..DiscoveryParams::default()
    }
}

/// A [`Lan`] over the acceptance run's simulated segment, losing a share
/// of the datagrams it carries.
pub struct SegLan {
    port: LanPort,
    rx: tokio::sync::Mutex<LanRx>,
    loss_permille: u64,
    counter: AtomicU64,
}

impl SegLan {
    pub fn attach(port: LanPort, ctx: &NodeCtx, loss_permille: u64) -> Arc<Self> {
        let rx = port.attach(ctx);
        Arc::new(Self {
            port,
            rx: tokio::sync::Mutex::new(rx),
            loss_permille,
            counter: AtomicU64::new(0),
        })
    }

    fn lost(&self) -> bool {
        // A fixed, spread-out pattern: deterministic for a given count.
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        (n.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 54) % 1000 < self.loss_permille
    }
}

impl Lan for SegLan {
    fn broadcast(&self, build: &dyn Fn(SocketAddr) -> Vec<u8>) -> usize {
        if self.lost() {
            return 0;
        }
        self.port.broadcast(build)
    }

    fn recv(&self) -> BoxFuture<'_, Option<(SocketAddr, Vec<u8>)>> {
        Box::pin(async move {
            loop {
                let f = self.rx.lock().await.recv().await?;
                if !self.lost() {
                    return Some(f);
                }
            }
        })
    }
}

/// One running node.
#[derive(Clone)]
pub struct Running {
    pub handle: NodeHandle,
    pub disc: Arc<Discovery>,
    pub auth: Arc<AlliedAuthenticator>,
    pub id: Kid,
}

/// How to run one node.
#[derive(Clone)]
pub struct Opts {
    pub params: DiscoveryParams,
    /// On the LAN segment, losing this many datagrams in a thousand.
    pub lan: Option<u64>,
    /// Kit contacts' addresses resolve to the harness relays. False: they
    /// are stale, and resolve to nothing.
    pub resolve: bool,
    /// Start as a joiner (stale-key attempts allowed until first contact).
    pub joining: bool,
    /// Start with this key instead of the kit's.
    pub key: Option<Option<DiscKey>>,
    /// Keep a trust store (mm-node's `NodeTrust`): sessions sync the trust
    /// set and become Ready (§8.6, §9.4), and the authenticator and
    /// discovery share the store's set. False: a plain shared set.
    pub store: bool,
    /// The node's own parameters.
    pub node: NodeParams,
}

impl Opts {
    pub fn genesis() -> Self {
        Self {
            params: fast_params(),
            lan: None,
            resolve: true,
            joining: false,
            key: None,
            store: false,
            node: NodeParams::for_tests(),
        }
    }

    pub fn joiner() -> Self {
        Self {
            lan: Some(0),
            resolve: false,
            joining: true,
            ..Self::genesis()
        }
    }

    pub fn on_lan(mut self) -> Self {
        self.lan = Some(0);
        self
    }

    /// With a trust store (see [`Opts::store`]).
    pub fn with_store(mut self) -> Self {
        self.store = true;
        self
    }
}

type Registry = Arc<Mutex<HashMap<String, Running>>>;

/// A founded test mesh of real nodes.
pub struct Net {
    pub mesh: Mesh,
    pub lan: Arc<LanSegment>,
    pub founding: Founding,
    /// The operators' keys and chains, to mint what they sign later.
    pub ops: Operators,
    /// Harness name per node id, the rogues' included.
    pub names: Arc<BTreeMap<Kid, String>>,
    dir: tempfile::TempDir,
    reg: Registry,
}

impl Net {
    pub fn new(seed: u64, profile: LinkProfile) -> Self {
        let (founding, ops) = found_with_operators(&plan(seed), now_ms()).expect("founding");
        let mut names = BTreeMap::new();
        for (name, bytes) in &founding.nodes {
            let boot = NodeBootstrap::decode(bytes).unwrap();
            names.insert(boot.identity().kid(), name.clone());
        }
        Self {
            mesh: Mesh::builder()
                .seed(Seed::from_env_or(seed))
                .default_profile(profile)
                .build(),
            lan: LanSegment::new("lan1"),
            founding,
            ops,
            names: Arc::new(names),
            dir: tempdir(),
            reg: Arc::default(),
        }
    }

    pub fn boot(&self, name: &str) -> NodeBootstrap {
        NodeBootstrap::decode(&self.founding.nodes[name]).unwrap()
    }

    pub fn id(&self, name: &str) -> Kid {
        self.boot(name).identity().kid()
    }

    pub fn data_dir(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Adds and starts a node from its bootstrap.
    pub fn add(&self, name: &str, boot: NodeBootstrap, opts: Opts) {
        let bytes = Arc::new(boot.encode().to_vec());
        let dir = self.data_dir(name);
        let reg = self.reg.clone();
        let names = self.names.clone();
        let lan = opts.lan.map(|loss| (self.lan.port(name), loss));
        self.mesh
            .add_task(name, move |ctx| {
                run_node(
                    ctx,
                    bytes.clone(),
                    dir.clone(),
                    reg.clone(),
                    names.clone(),
                    lan.clone(),
                    opts.clone(),
                )
            })
            .unwrap();
    }

    /// Adds a founded node (N1 to N4).
    pub fn add_founded(&self, name: &str, opts: Opts) {
        self.add(name, self.boot(name), opts);
    }

    /// A bootstrap for a rogue: its own identity and handshake keys with
    /// what its variant stole.
    pub fn rogue_boot(&self, v: RogueVariant) -> NodeBootstrap {
        let creds = RogueCreds::decode(&self.founding.rogues[&v]).unwrap();
        let n4 = self.boot("N4");
        let mut kit = creds.kit.clone().unwrap_or_else(|| n4.kit.clone());
        kit.disc_key = creds.disc_key.clone();
        if creds.kit.is_none() {
            // (a), (b): no kit at all; carry the joiner's facts so the node
            // can start, with the rogue's own bundle and no contacts.
            kit.contacts.clear();
        }
        let mut seed = [0u8; 32];
        mm_admission::rng::Rng::fill(&mut OsRng, &mut seed);
        NodeBootstrap {
            name: v.node_name().to_lowercase(),
            identity_seed: Zeroizing::new(creds.identity_seed),
            handshake_epoch: 1,
            handshake_seed: Zeroizing::new(seed),
            kit,
            node_keys: n4.node_keys,
        }
    }

    /// Sets the link profile between `a` and `b`, both ways.
    pub fn net_profile(&self, a: &str, b: &str, p: LinkProfile) {
        self.mesh.net().set_profile_both(a, b, p);
    }

    pub fn running(&self, name: &str) -> Option<Running> {
        self.reg.lock().unwrap().get(name).cloned()
    }

    pub async fn started(&self, name: &str) -> Running {
        let reg = self.reg.clone();
        let n = name.to_owned();
        self.mesh
            .wait_for(secs(10), &format!("{name} to start"), || {
                let r = reg.lock().unwrap().get(&n).cloned();
                std::future::ready(r.filter(|r| r.handle.is_running()))
            })
            .await
            .unwrap()
    }

    pub fn connected(&self, a: &str, b: &str) -> bool {
        let b = PeerId(self.id(b).0);
        self.running(a)
            .and_then(|r| r.handle.connected().ok())
            .is_some_and(|c| c.contains(&b))
    }

    /// `a` holds a session with `b` and its discovery has seen it come up.
    /// The node registers a session before it tells the hooks (with a
    /// trust store, only once the session is Ready), so `connected` alone
    /// can run ahead of `first_contact`.
    pub fn joined(&self, a: &str, b: &str) -> bool {
        self.connected(a, b)
            && self
                .running(a)
                .is_some_and(|r| r.disc.first_contact().is_some())
    }

    pub async fn wait(&self, timeout: Duration, what: &str, mut cond: impl FnMut() -> bool) {
        if let Err(e) = self.mesh.wait_until(timeout, what, &mut cond).await {
            let mut report = String::new();
            for (name, r) in self.reg.lock().unwrap().iter() {
                report += &format!(
                    "{name}: epoch {} {:?} first {:?} node {:?}\n",
                    r.disc.epoch(),
                    r.disc.stats(),
                    r.disc.first_contact(),
                    r.handle.stats().ok()
                );
            }
            panic!("{e}\n{report}");
        }
    }

    pub async fn shutdown(self) {
        self.mesh.shutdown().await;
    }
}

async fn run_node(
    ctx: NodeCtx,
    boot: Arc<Vec<u8>>,
    dir: PathBuf,
    reg: Registry,
    names: Arc<BTreeMap<Kid, String>>,
    lan: Option<(LanPort, u64)>,
    opts: Opts,
) {
    let name = ctx.name().to_owned();
    let boot = NodeBootstrap::decode(&boot).unwrap();
    let me = boot.identity().kid();
    let mut trust = boot.kit.trust_set().unwrap();
    // A rogue's stolen NodeKeys are not its own; only a real node's count.
    let _ = trust.insert(boot.node_keys.clone());
    let (trust, store) = if opts.store {
        let nt = mm_node::trust::NodeTrust::open(&dir, trust).unwrap();
        nt.set_clock(system_clock());
        (nt.set(), Some(nt))
    } else {
        (Arc::new(std::sync::RwLock::new(trust)), None)
    };
    let auth = Arc::new(AlliedAuthenticator::new(
        boot.identity(),
        vec![HandshakeKey::from_seed(
            boot.handshake_epoch,
            &boot.handshake_seed,
        )],
        boot.kit.bundle(),
        trust.clone(),
        system_clock(),
    ));
    let mut dc = DiscoveryConfig::new(me);
    dc.params = opts.params.clone();
    dc.contacts = mm_discovery::joiner::kit_contacts(&boot.kit);
    dc.joining = opts.joining;
    let key = opts
        .key
        .clone()
        .unwrap_or_else(|| boot.kit.disc_key.clone());
    // Kept in the node's data directory, as a node keeps it (§18.1).
    std::fs::create_dir_all(&dir).unwrap();
    let disc = Discovery::open(dc, key, trust.clone(), system_clock(), &dir).unwrap();
    auth.set_hello(hello_source(&disc));

    let socket = ctx.bind_udp_std().unwrap();
    let mut config = NodeConfig::new(name.clone(), PeerId(me.0), dir);
    config.mesh_id = *trust.read().unwrap().mesh_id().as_bytes();
    config.params = opts.node.clone();
    config.seed = ctx.seed();
    config.hooks = vec![NodeHook::new(disc.clone())];
    config.trust = store;
    let spawn_ctx = ctx.clone();
    let spawner: Spawner = Arc::new(move |f| spawn_ctx.spawn(f));
    let handle = Node::start(
        config,
        socket,
        auth.clone(),
        Arc::new(TestCodec),
        Arc::new(SystemClock),
        spawner.clone(),
    )
    .unwrap();

    let resolver: Resolver = if opts.resolve {
        let rctx = ctx.clone();
        Arc::new(move |id: &Kid| names.get(id).and_then(|n| rctx.peer(n, Proto::Udp)))
    } else {
        Arc::new(|_: &Kid| None)
    };
    let lan: Option<Arc<dyn Lan>> = lan.map(|(port, loss)| {
        let l: Arc<dyn Lan> = SegLan::attach(port, &ctx, loss);
        l
    });
    disc.start(Arc::new(handle.clone()), lan, Some(resolver), spawner);
    reg.lock().unwrap().insert(
        name,
        Running {
            handle,
            disc,
            auth,
            id: me,
        },
    );
    std::future::pending::<()>().await;
}

/// A temporary folder for a test's stores: in `/dev/shm` (memory) where
/// it exists, else the system's. The stores sync every write to disk
/// (`synchronous = FULL`), and on a CI disk those syncs took most of the
/// time of the tests that write thousands of rows; no test here checks
/// that a write survives a power cut, so memory serves them alike.
pub fn tempdir() -> tempfile::TempDir {
    let shm = std::path::Path::new("/dev/shm");
    if shm.is_dir()
        && let Ok(dir) = tempfile::tempdir_in(shm)
    {
        return dir;
    }
    tempfile::tempdir().unwrap()
}

/// An operator's Revocation of a node, and what gives it rule K's power
/// (§6.8), minted apart so a test can hand them over in either order.
pub struct LatePower {
    /// op1's NodeCert of the node, earlier in op1's chain than
    /// `revocation`. The node's own NodeCert is its own operator's.
    pub cert: mm_admission::object::SignedObject,
    /// op2's and op4's endorsements of `cert` (the plan's quorum of two),
    /// dated before `revocation`. Until both are held, `revocation` is
    /// stored but does not count, and the node stays allied by its own
    /// operator's NodeCert; once they are, it is revoked.
    pub endorsements: Vec<mm_admission::object::SignedObject>,
    /// op1's Revocation of the node.
    pub revocation: mm_admission::object::SignedObject,
}

impl Net {
    /// op1 revokes `who` (a node of another operator), with the power to
    /// that kept apart ([`LatePower`]).
    pub fn late_power(&mut self, who: &str) -> LatePower {
        use mm_admission::mint;
        use mm_admission::object::{Revocation, revoke};
        const MIN: u64 = 60_000;
        let node = self.boot(who).identity();
        let mesh = self.ops.mesh;
        let now = now_ms();
        let (op1, chain1) = self.ops.keys.get_mut("op1").unwrap();
        let req = mint::join_request(
            &node,
            &mesh,
            &op1.kid(),
            &who.to_lowercase(),
            &mut mm_admission::rng::SeededRng::new(9),
        );
        let cert = mint::node_cert(
            &*op1,
            chain1,
            mesh,
            &req,
            "op1",
            3,
            (now - 60 * MIN, now + 10 * 24 * 60 * MIN),
            None,
            mint::hlc(now - 3 * MIN),
        )
        .unwrap();
        let revocation = mint::revoke_chained(
            &*op1,
            chain1,
            mesh,
            Revocation {
                subject: node.kid(),
                subject_kind: revoke::NODE,
                reason: revoke::COMPROMISE,
                effective: now - MIN,
                last_good: None,
                evidence: Vec::new(),
            },
            mint::hlc(now - MIN),
        )
        .unwrap();
        let endorsements = ["op2", "op4"]
            .into_iter()
            .map(|op| {
                let (k, c) = self.ops.keys.get_mut(op).unwrap();
                mint::endorse(&*k, c, mesh, &cert, 3, mint::hlc(now - 2 * MIN)).unwrap()
            })
            .collect();
        LatePower {
            cert,
            endorsements,
            revocation,
        }
    }
}
