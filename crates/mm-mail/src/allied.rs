//! A mail node in an allied mesh: it admits only allied nodes, keeps the
//! mesh's trust state, and finds its peers on its own (design §6.7, §7,
//! §8.3, §9).
//!
//! [`start_allied_node`] puts together, from the node's bootstrap (its keys
//! and join kit):
//!
//! - the node's trust store ([`NodeTrust`], `trust.db`), founded on the
//!   kit's trust set on first start; every session first syncs it, so
//!   certificates, endorsements, revocations and PeerRecords spread through
//!   the mesh (§9.4);
//! - `mm-admission`'s [`AlliedAuthenticator`] judging every session against
//!   that store (§8.3): a node without a valid admission is refused before
//!   it sees any byte of mesh state or mail;
//! - [`TrustSetMesh`], the allied nodes the mail service routes and seals
//!   for, read from the same live set;
//! - discovery ([`Discovery`]): kit contacts dialled at start, LAN beacons
//!   sent and read, the allied nodes it learns of dialled, and the
//!   discovery key handed only to allied peers inside authenticated
//!   sessions (op 13, through the node's [`NodeHook`]);
//! - when the operator gives addresses, the node's own signed PeerRecord
//!   (§7.1), stored in the trust store and so gossiped with mesh state.

use std::sync::{Arc, PoisonError, RwLock};

use mm_admission::kit::NodeBootstrap;
use mm_admission::mint;
use mm_admission::net::{AlliedAuthenticator, Clock as AdmissionClock};
use mm_admission::object::{PeerAddr, PeerRecord};
use mm_admission::sig::Signer as _;
use mm_admission::{Kid, Oid, TrustSet};
use mm_crypto::Signer as _;
use mm_crypto::sig::PublicKey;
use mm_discovery::{Discovery, DiscoveryConfig, DiscoveryParams, Lan, NodeHook, Resolver};
use mm_node::{Clock, MeshTime, NodeParams, NodeTrust, Spawner};

use crate::node::{Account, MeshTrust, NodeIdentity};
use crate::proto::NodeEntry;
use crate::wiring::{self, MailNode, NodeSetup};

/// The allied nodes, read from the node's live trust set and judged at the
/// node's own time (`mm-admission`'s judgement: certified, endorsed by a
/// quorum, not revoked or suspended).
pub struct TrustSetMesh {
    set: Arc<RwLock<TrustSet>>,
    clock: AdmissionClock,
    me: NodeEntry,
}

impl std::fmt::Debug for TrustSetMesh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustSetMesh")
            .field("me", &self.me.name)
            .finish_non_exhaustive()
    }
}

impl TrustSetMesh {
    /// `me` is always listed, so a node serves its own users before its
    /// own NodeCert is judged.
    pub fn new(set: Arc<RwLock<TrustSet>>, clock: AdmissionClock, me: NodeEntry) -> Self {
        Self { set, clock, me }
    }
}

impl MeshTrust for TrustSetMesh {
    fn node_key(&self, id: &mm_core::ids::NodeId) -> Option<PublicKey> {
        self.nodes()
            .into_iter()
            .find(|n| n.id == id.0)
            .and_then(|n| PublicKey::from_bytes(&n.key).ok())
    }

    fn nodes(&self) -> Vec<NodeEntry> {
        let (now, clock) = (self.clock)();
        let set = self.set.read().unwrap_or_else(PoisonError::into_inner);
        let judge = set.judge(now, clock);
        let mut out: Vec<NodeEntry> = judge
            .allied_nodes()
            .into_iter()
            .filter_map(|p| {
                judge.allied_cert(&p.node).map(|c| NodeEntry {
                    id: p.node.0,
                    key: c.node_pk,
                    name: p.name.clone(),
                })
            })
            .collect();
        if !out.iter().any(|n| n.id == self.me.id) {
            out.push(self.me.clone());
        }
        out
    }
}

/// What an allied mail node needs besides its bootstrap and identity.
#[allow(missing_debug_implementations)]
pub struct AlliedSetup {
    pub accounts: Vec<Account>,
    pub params: NodeParams,
    pub discovery: DiscoveryParams,
    pub seed: u64,
    /// The time admission judges at, with the clock's state (§13.3).
    pub clock: AdmissionClock,
    /// Where beacons go and come from: an [`mm_discovery::UdpLan`] on a
    /// real server, a simulated segment in tests; `None` sends none.
    pub lan: Option<Arc<dyn Lan>>,
    /// Outside tests `None`: the addresses signed in PeerRecords are
    /// dialled. See [`Resolver`]. Discovery calls it while holding its own
    /// locks, so it must not call back into the node's discovery.
    pub resolver: Option<Resolver>,
    /// The node starts as a joiner: no session with the mesh yet, so a
    /// stale discovery key may try its kit contacts at an unverified
    /// beacon's address (§7.6).
    pub joining: bool,
    /// Addresses the node signs into its own PeerRecord (§7.1). Empty: it
    /// originates none (in the acceptance harness every peer sits behind a
    /// per-viewer relay, so no address is worth signing).
    pub advertise: Vec<PeerAddr>,
}

/// A running allied mail node and its parts.
#[derive(Clone)]
#[allow(missing_debug_implementations)]
pub struct AlliedNode {
    pub mail: MailNode,
    pub auth: Arc<AlliedAuthenticator>,
    pub discovery: Arc<Discovery>,
    pub trust: NodeTrust,
    pub mesh: Arc<TrustSetMesh>,
    stop: Arc<tokio::sync::watch::Sender<bool>>,
}

impl AlliedNode {
    /// Stops the node and its discovery: no more beacons, dials or key
    /// hand-ons.
    pub fn shutdown(&self) {
        let _ = self.stop.send(true);
        self.mail.handle.shutdown();
    }

    /// Whether [`Self::shutdown`] was called.
    pub fn is_stopped(&self) -> bool {
        *self.stop.borrow()
    }
}

/// Addresses a PeerRecord lists at most (§7.1).
pub const MAX_RECORD_ADDRS: usize = 16;

/// The software version a node states in its PeerRecord (`sw`, §7.1).
pub const SOFTWARE: &str = concat!("mesh-mail/", env!("CARGO_PKG_VERSION"));

/// Starts a mail node that admits allied nodes and runs discovery. `me`
/// must carry the bootstrap's identity key. Call inside a Tokio runtime.
/// `clock` is the system clock: the node keeps mesh time over it (see
/// [`start_allied_node_with_time`]).
pub fn start_allied_node(
    boot: &NodeBootstrap,
    me: NodeIdentity,
    setup: AlliedSetup,
    data_dir: &std::path::Path,
    socket: std::net::UdpSocket,
    clock: Arc<dyn Clock>,
    spawn: Spawner,
) -> Result<AlliedNode, String> {
    let time = Arc::new(MeshTime::new(clock));
    start_allied_node_with_time(boot, me, setup, data_dir, socket, time, spawn)
}

/// As [`start_allied_node`], with mesh time built by the caller, who may
/// already read it: give its [`MeshTime::admission_clock`] as
/// `setup.clock`, so admission, the trust store and discovery judge by mesh
/// time and its state (design §13.3).
pub fn start_allied_node_with_time(
    boot: &NodeBootstrap,
    me: NodeIdentity,
    setup: AlliedSetup,
    data_dir: &std::path::Path,
    socket: std::net::UdpSocket,
    time: Arc<MeshTime>,
    spawn: Spawner,
) -> Result<AlliedNode, String> {
    let identity = boot.identity();
    let my_id: Kid = identity.kid();
    if me.signing.public_key().to_bytes() != identity.public_key().to_bytes() {
        return Err("the node identity is not the bootstrap's".into());
    }
    let mut initial = boot.kit.trust_set().map_err(|e| format!("kit: {e}"))?;
    initial
        .insert(boot.node_keys.clone())
        .map_err(|e| format!("own NodeKeys: {e}"))?;
    let store = NodeTrust::open(data_dir, initial).map_err(|e| format!("trust store: {e}"))?;
    store.set_clock(setup.clock.clone());
    let set = store.set();
    let auth = Arc::new(AlliedAuthenticator::new(
        boot.identity(),
        vec![boot.handshake()],
        boot.kit.bundle(),
        set.clone(),
        setup.clock.clone(),
    ));
    let mesh = Arc::new(TrustSetMesh::new(
        set.clone(),
        setup.clock.clone(),
        NodeEntry {
            id: my_id.0,
            key: identity.public_key().to_bytes(),
            name: me.name.clone(),
        },
    ));

    let mut dc = DiscoveryConfig::new(my_id);
    dc.params = setup.discovery;
    dc.contacts = mm_discovery::joiner::kit_contacts(&boot.kit);
    dc.joining = setup.joining;
    // The kit's key on every start, for now: once discovery keeps its key
    // ring and planned rotation on disk (`Discovery::open` with
    // `data_dir`), this call switches to it so a restart drops no key
    // change.
    let disc = Discovery::new(dc, boot.kit.disc_key.clone(), set, setup.clock.clone());
    auth.set_hello(mm_discovery::hello_source(&disc));

    let mesh_id = me.mesh;
    let node = wiring::start_node_with_time(
        me,
        NodeSetup {
            accounts: setup.accounts,
            trust: mesh.clone(),
            node_auth: auth.clone(),
            params: setup.params,
            seed: setup.seed,
            hooks: vec![NodeHook::new(disc.clone(), auth.clone())],
            trust_store: Some(store.clone()),
        },
        data_dir,
        socket,
        time,
        spawn.clone(),
    )?;

    if !setup.advertise.is_empty() {
        let now = (setup.clock)().0;
        // Wall-clock milliseconds, so a restart needs nothing stored; above
        // the record the store holds, should the clock have gone back.
        let held = store.read().peer_record(&my_id).map_or(0, |r| r.seq);
        let mut addrs = setup.advertise;
        addrs.truncate(MAX_RECORD_ADDRS);
        let record = mint::peer_record(
            &identity,
            Oid(mesh_id.0),
            PeerRecord {
                seq: now.max(held + 1),
                addrs,
                links: Vec::new(),
                queue: None,
                time: None,
                disc_epoch: u64::from(disc.epoch()),
                sw: SOFTWARE.into(),
                elog: None,
            },
            mint::hlc(now),
        )
        .map_err(|e| format!("PeerRecord: {e}"))?;
        node.handle
            .insert_trust(record)
            .map_err(|e| format!("storing own PeerRecord: {e}"))?;
    }

    // Discovery's loops have no stop of their own: they run under a
    // spawner that `AlliedNode::shutdown` ends.
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let disc_spawn: Spawner = Arc::new(move |f| {
        let mut stopped = stopped.clone();
        spawn(Box::pin(async move {
            tokio::select! {
                () = f => {}
                _ = stopped.wait_for(|s| *s) => {}
            }
        }));
    });
    disc.start(
        Arc::new(node.handle.clone()),
        setup.lan,
        setup.resolver,
        disc_spawn,
    );
    Ok(AlliedNode {
        mail: node,
        auth,
        discovery: disc,
        trust: store,
        mesh,
        stop: Arc::new(stop),
    })
}
