//! The running node: QUIC links to its neighbours and store-and-forward
//! over them (design §8.6, §8.7, §10.3–§10.5, §11.6, §14.4).
//!
//! Per neighbour, a dialer keeps a session up, waiting with jittered,
//! growing backoff after failures. Per session, three loops run: one serves
//! the neighbour's requests, one sends it custody notices and queued items
//! (Offer, then Transfer), and one pulls the chunks of items it handed
//! over. A housekeeping loop expires items, re-sends origin copies not
//! accepted in time, and re-offers items whose custody never came.
//!
//! Every step is idempotent or resumes from the store, so a cut link, a
//! dead session or a restarted node loses at most the piece in flight.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use mm_net::backoff::{Backoff, TokenBucket};
use mm_net::cbor::Value;
use mm_net::rng::Rng;
use mm_net::rpc::{close, op, prio, status};
use mm_net::session::{AdmitError, CallError, TransportError};
use mm_net::{
    Authenticator, EndpointSettings, Hold, IncomingRequest, LinkClass, LinkSettings, NodeId,
    PeerId, Redial, Request, Response, Session, Transport,
};
use tokio::sync::Notify;

use crate::chunks::{self, ChunkRef, MAX_CHUNK_SIZE, Root};
use crate::item::{ItemCodec, ItemError, ItemId, ItemKind, ItemMeta, MailboxId};
use crate::params::NodeParams;
use crate::router::StaticRouter;
use crate::store::{self, FiledEntry, Filing, Held, ItemView, Store, StoreError};

/// Runs a future in the background. The node spawns all its work through
/// this, so a test harness can stop every task of a node at once.
pub type Spawner = Arc<dyn Fn(Pin<Box<dyn Future<Output = ()> + Send>>) + Send + Sync>;

/// A spawner over `tokio::spawn`.
pub fn tokio_spawner() -> Spawner {
    Arc::new(|f| {
        tokio::spawn(f);
    })
}

/// Wall-clock time for TTLs and deadlines (design §19.1: passed in, never
/// read directly, so tests can control it).
pub trait Clock: Send + Sync + fmt::Debug + 'static {
    /// Milliseconds since the Unix epoch.
    fn now_ms(&self) -> u64;
}

/// The system clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64)
    }
}

/// A neighbour and where to reach it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerAddr {
    pub id: NodeId,
    pub name: String,
    pub addr: SocketAddr,
    /// The link's rate when the operator knows it (`link_rate_kbps`,
    /// design §16.2); it informs the link class.
    pub link_rate_kbps: Option<u64>,
}

/// How a node is set up.
#[derive(Clone, Debug)]
pub struct NodeConfig {
    /// The node's name, the part after `@` in its users' addresses.
    pub name: String,
    pub id: NodeId,
    pub mesh_id: [u8; 32],
    /// Holds `node.db`.
    pub data_dir: PathBuf,
    pub params: NodeParams,
    /// Neighbours to keep sessions with.
    pub peers: Vec<PeerAddr>,
    /// Static next hops per destination.
    pub routes: Vec<(NodeId, Vec<NodeId>)>,
    /// Seed for jitter and backoff.
    pub seed: u64,
}

impl NodeConfig {
    pub fn new(name: impl Into<String>, id: NodeId, data_dir: impl Into<PathBuf>) -> Self {
        Self {
            name: name.into(),
            id,
            mesh_id: [0; 32],
            data_dir: data_dir.into(),
            params: NodeParams::default(),
            peers: Vec::new(),
            routes: Vec::new(),
            seed: Rng::from_entropy().next_u64(),
        }
    }
}

/// Why a node operation failed.
#[derive(Debug)]
pub enum NodeError {
    /// The node is not running (stopped, or its tasks were aborted).
    Stopped,
    Store(StoreError),
    Item(ItemError),
    Transport(TransportError),
    Io(std::io::Error),
    /// `NodeConfig::id` is not the id the authenticator proves.
    IdMismatch,
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped => f.write_str("node is not running"),
            Self::Store(e) => write!(f, "{e}"),
            Self::Item(e) => write!(f, "{e}"),
            Self::Transport(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "{e}"),
            Self::IdMismatch => {
                f.write_str("the configured node id is not the one the authenticator proves")
            }
        }
    }
}

impl std::error::Error for NodeError {}

impl From<StoreError> for NodeError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<ItemError> for NodeError {
    fn from(e: ItemError) -> Self {
        Self::Item(e)
    }
}

/// Counters, for tests and operators.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NodeStats {
    pub sessions_opened: u64,
    pub sessions_closed: u64,
    pub dial_failures: u64,
    pub auth_refusals: u64,
    pub offers_sent: u64,
    pub items_transferred: u64,
    pub items_received: u64,
    pub duplicates_received: u64,
    pub items_filed: u64,
    pub custody_sent: u64,
    pub custody_received: u64,
    pub accepted: u64,
    pub resends: u64,
    pub expired: u64,
    pub manifest_pages: u64,
    pub chunk_pieces_received: u64,
    /// Items whose chunks were completed from a holder other than the
    /// neighbour that sent the item.
    pub chunk_fallbacks: u64,
    /// TTL Bounces filed for local senders (design §10.5).
    pub bounced: u64,
    pub chunk_bytes_received: u64,
    pub chunks_served_bytes: u64,
}

#[derive(Default)]
struct Stats {
    sessions_opened: AtomicU64,
    sessions_closed: AtomicU64,
    dial_failures: AtomicU64,
    auth_refusals: AtomicU64,
    offers_sent: AtomicU64,
    items_transferred: AtomicU64,
    items_received: AtomicU64,
    duplicates_received: AtomicU64,
    items_filed: AtomicU64,
    custody_sent: AtomicU64,
    custody_received: AtomicU64,
    accepted: AtomicU64,
    resends: AtomicU64,
    expired: AtomicU64,
    manifest_pages: AtomicU64,
    chunk_pieces_received: AtomicU64,
    chunk_fallbacks: AtomicU64,
    bounced: AtomicU64,
    chunk_bytes_received: AtomicU64,
    chunks_served_bytes: AtomicU64,
}

fn add(c: &AtomicU64, n: u64) {
    c.fetch_add(n, Ordering::Relaxed);
}

impl Stats {
    fn snapshot(&self) -> NodeStats {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        NodeStats {
            sessions_opened: g(&self.sessions_opened),
            sessions_closed: g(&self.sessions_closed),
            dial_failures: g(&self.dial_failures),
            auth_refusals: g(&self.auth_refusals),
            offers_sent: g(&self.offers_sent),
            items_transferred: g(&self.items_transferred),
            items_received: g(&self.items_received),
            duplicates_received: g(&self.duplicates_received),
            items_filed: g(&self.items_filed),
            custody_sent: g(&self.custody_sent),
            custody_received: g(&self.custody_received),
            accepted: g(&self.accepted),
            resends: g(&self.resends),
            expired: g(&self.expired),
            manifest_pages: g(&self.manifest_pages),
            chunk_pieces_received: g(&self.chunk_pieces_received),
            chunk_fallbacks: g(&self.chunk_fallbacks),
            bounced: g(&self.bounced),
            chunk_bytes_received: g(&self.chunk_bytes_received),
            chunks_served_bytes: g(&self.chunks_served_bytes),
        }
    }
}

struct Peer {
    name: String,
    addr: Option<SocketAddr>,
    link_rate_kbps: Option<u64>,
    sessions: Vec<Session>,
    /// New sessions that arrived while one with the other dialler was
    /// held, and wait: for the peer's decision when the peer has the lower
    /// id, or for this node's probe of the held one (see
    /// [`Inner::judge`]).
    pending: Vec<Session>,
    backoff: Backoff,
    /// Failures counted before the current session came up: restored, plus
    /// one, if it does not last (see [`Peer::session_ended`]).
    failures_at_up: u32,
    credit: u64,
    dial_wake: Arc<Notify>,
    pull_wake: Arc<Notify>,
    /// Recent contact windows: when each ended and how long it lasted.
    contacts: VecDeque<(Instant, Duration)>,
    dialer: bool,
    /// How long the QUIC handshake took on the last session with the
    /// peer, whichever end dialled: what a dial expects (see
    /// [`Inner::dial_plan`]).
    handshake: Option<Duration>,
    /// How long one connection attempt keeps the link to the peer busy,
    /// as the last session with it showed (see [`Peer::learn_airtime`]),
    /// with that session's id.
    airtime: Option<(u64, Duration)>,
}

impl Peer {
    fn new(name: String, params: &NodeParams) -> Self {
        Self {
            name,
            addr: None,
            link_rate_kbps: None,
            sessions: Vec::new(),
            pending: Vec::new(),
            backoff: Backoff::new(params.backoff_base, params.backoff_cap),
            failures_at_up: 0,
            credit: params.max_queue_bytes,
            dial_wake: Arc::new(Notify::new()),
            pull_wake: Arc::new(Notify::new()),
            contacts: VecDeque::new(),
            dialer: false,
            handshake: None,
            airtime: None,
        }
    }

    fn live(&self) -> Option<&Session> {
        self.sessions.iter().rev().find(|s| !s.is_closed())
    }

    /// A session came up: successful contact starts the backoff over
    /// (design §8.7), provisionally.
    fn session_up(&mut self) {
        if self.live().is_none() {
            self.failures_at_up = self.backoff.failures();
        }
        self.backoff.reset();
    }

    /// A session that lived `lived` closed. A contact that did not last
    /// `stable` with no other session left is no successful contact: the
    /// failures counted before it come back, plus one, so a peer that
    /// authenticates and then drops each time is not redialled at once.
    /// A session waiting to replace it counts as one left: the node
    /// closed the old one for it. True if the backoff changed.
    fn session_ended(&mut self, lived: Duration, stable: Duration) -> bool {
        if lived >= stable || self.busy() {
            return false;
        }
        self.backoff
            .set_failures(self.failures_at_up.saturating_add(1));
        self.failures_at_up = self.backoff.failures();
        true
    }

    /// Learns from session `id`, whose handshake took `handshake` and
    /// whose round trip is now `rtt`, how long one connection attempt
    /// keeps the link busy: the difference. Both include the link's
    /// delay, but the handshake also carries a full-size datagram each
    /// way, while the round trips of a quiet session are of small
    /// packets. On a link whose bandwidth is the bottleneck the
    /// difference is about the airtime of the two datagrams; elsewhere it
    /// is about nothing. The round trip only falls as a session settles,
    /// so the largest value a session gives is kept, until a newer
    /// session's replaces it. A handshake that `lost` packets also took
    /// the wait for their resending: it tells nothing of the link's
    /// bandwidth, and teaches nothing.
    fn learn_airtime(&mut self, id: u64, handshake: Duration, rtt: Duration, lost: bool) {
        if lost {
            return;
        }
        let est = handshake.saturating_sub(rtt);
        self.airtime = Some(match self.airtime {
            Some((old, a)) if old == id => (id, a.max(est)),
            // An older session, closing after a newer one came up.
            Some((old, a)) if old > id => (old, a),
            _ => (id, est),
        });
    }

    /// A session is up, or one waits for a decision: no dial.
    fn busy(&self) -> bool {
        self.live().is_some() || self.pending.iter().any(|s| !s.is_closed())
    }

    /// Half the shortest contact window of the last 7 days (design §8.7).
    fn cap_hint(&self) -> Option<Duration> {
        let week = Duration::from_secs(7 * 24 * 3600);
        self.contacts
            .iter()
            .filter(|(end, _)| end.elapsed() < week)
            .map(|(_, d)| *d / 2)
            .min()
    }
}

struct Inner {
    id: NodeId,
    name: String,
    params: NodeParams,
    transport: Transport,
    store: Mutex<Store>,
    codec: Arc<dyn ItemCodec>,
    clock: Arc<dyn Clock>,
    router: Mutex<StaticRouter>,
    peers: Mutex<HashMap<NodeId, Peer>>,
    rng: Mutex<Rng>,
    bucket: Mutex<TokenBucket>,
    stats: Stats,
    spawn: Spawner,
    /// Wakes every sending loop: something was queued or changed state.
    queue_changed: Notify,
}

/// How long one connection attempt keeps a link of `rate_kbps` busy: a
/// full-size datagram each way (a QUIC Initial and the peer's answer),
/// nothing if the rate is not known.
fn attempt_airtime(rate_kbps: Option<u64>) -> Duration {
    const BITS: u64 = 2 * 1200 * 8;
    rate_kbps
        .filter(|&r| r > 0)
        .map_or(Duration::ZERO, |r| Duration::from_millis(BITS / r))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A handle on a running node. It holds the node weakly: aborting the
/// node's tasks stops it, and the handle then answers
/// [`NodeError::Stopped`].
#[derive(Clone)]
pub struct NodeHandle {
    inner: Weak<Inner>,
    id: NodeId,
    name: String,
}

impl fmt::Debug for NodeHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeHandle")
            .field("name", &self.name)
            .field("id", &self.id)
            .finish()
    }
}

/// Starts nodes.
#[derive(Debug)]
pub struct Node;

impl Node {
    /// Opens the store in `config.data_dir` and starts the node on
    /// `socket`. Every task goes through `spawn`. Needs a Tokio runtime.
    pub fn start(
        config: NodeConfig,
        socket: std::net::UdpSocket,
        auth: Arc<dyn Authenticator>,
        codec: Arc<dyn ItemCodec>,
        clock: Arc<dyn Clock>,
        spawn: Spawner,
    ) -> Result<NodeHandle, NodeError> {
        // The session tie-break compares this id with the peer's proven
        // one, and the peer compares the id this node proves: were they
        // different, the two ends would judge by different orders.
        if config.id != auth.local_id() {
            return Err(NodeError::IdMismatch);
        }
        std::fs::create_dir_all(&config.data_dir).map_err(NodeError::Io)?;
        let store = Store::open(&config.data_dir.join("node.db"))?;
        let p = &config.params;
        let mut endpoint = EndpointSettings::new(mm_net::ALPN);
        endpoint.server_link.initial_rtt = p.server_initial_rtt;
        endpoint.server_link.idle_timeout = p.server_idle_timeout;
        if let Some(k) = p.link.keep_alive {
            endpoint.server_link.keep_alive = k;
        }
        endpoint.max_streams = p.max_streams;
        endpoint.auth_timeout_min = p.auth_timeout_min;
        let mut rng = Rng::new(config.seed);
        let transport =
            Transport::new(socket, endpoint, auth, rng.next_u64()).map_err(NodeError::Transport)?;
        let mut router = StaticRouter::new();
        for (dest, via) in &config.routes {
            router.set_route(*dest, via.clone());
        }
        let inner = Arc::new(Inner {
            id: config.id,
            name: config.name.clone(),
            params: config.params.clone(),
            transport,
            store: Mutex::new(store),
            codec,
            clock,
            router: Mutex::new(router),
            peers: Mutex::new(HashMap::new()),
            rng: Mutex::new(rng),
            bucket: Mutex::new(TokenBucket::new(p.retry_rate, p.retry_burst)),
            stats: Stats::default(),
            spawn,
            queue_changed: Notify::new(),
        });
        let handle = NodeHandle {
            inner: Arc::downgrade(&inner),
            id: config.id,
            name: config.name.clone(),
        };
        inner.go(accept_loop(inner.clone()));
        inner.go(housekeeping_loop(inner.clone()));
        for peer in config.peers {
            inner.add_peer(peer);
        }
        Ok(handle)
    }
}

impl NodeHandle {
    fn get(&self) -> Result<Arc<Inner>, NodeError> {
        self.inner.upgrade().ok_or(NodeError::Stopped)
    }

    pub fn id(&self) -> NodeId {
        self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn is_running(&self) -> bool {
        self.inner.strong_count() > 0
    }

    /// The node's UDP address.
    pub fn local_addr(&self) -> Result<SocketAddr, NodeError> {
        self.get()?.transport.local_addr().map_err(NodeError::Io)
    }

    /// Takes an item from a local sender (this node becomes its origin)
    /// and returns its id. Submitting the same bytes again is harmless.
    pub fn submit(&self, bytes: &[u8]) -> Result<ItemId, NodeError> {
        self.get()?.submit_local(bytes)
    }

    /// Stores a chunked object (an attachment) locally and returns the
    /// reference an item carries for it.
    pub fn put_blob(&self, data: &[u8]) -> Result<ChunkRef, NodeError> {
        let inner = self.get()?;
        let size = inner.params.chunk_size;
        let (chunks, ids, object) = chunks::split_ref(data, size);
        lock(&inner.store).put_blob(&object.root, size as u64, &ids, &chunks)?;
        Ok(object)
    }

    /// The object, if every chunk of it is held here.
    pub fn blob(&self, root: &Root) -> Result<Option<Vec<u8>>, NodeError> {
        Ok(lock(&self.get()?.store).read_blob(root)?)
    }

    /// Bytes held so far of an object being fetched.
    pub fn blob_progress(&self, root: &Root) -> Result<u64, NodeError> {
        let inner = self.get()?;
        let store = lock(&inner.store);
        let Some(m) = store.manifest(root)? else {
            return Ok(0);
        };
        let missing = store.missing_chunks(root)?;
        let partial: u64 = missing.iter().map(|c| c.have).sum();
        let whole = m.have.saturating_sub(missing.len() as u64);
        Ok(whole * m.chunk_size + partial)
    }

    pub fn mailbox(&self, mailbox: &MailboxId) -> Result<Vec<FiledEntry>, NodeError> {
        Ok(lock(&self.get()?.store).mailbox(mailbox)?)
    }

    /// How many mailbox entries hold `eid` here.
    pub fn filed_count(&self, eid: &ItemId) -> Result<u64, NodeError> {
        Ok(lock(&self.get()?.store).filed_count(eid)?)
    }

    pub fn lookup(&self, eid: &ItemId) -> Result<Held, NodeError> {
        Ok(lock(&self.get()?.store).lookup(eid)?)
    }

    pub fn item_view(&self, eid: &ItemId) -> Result<Option<ItemView>, NodeError> {
        Ok(lock(&self.get()?.store).item_view(eid)?)
    }

    /// Items held and their bytes.
    pub fn queue_size(&self) -> Result<(u64, u64), NodeError> {
        Ok(lock(&self.get()?.store).queue_size()?)
    }

    pub fn stats(&self) -> Result<NodeStats, NodeError> {
        Ok(self.get()?.stats.snapshot())
    }

    /// Neighbours with a live session.
    pub fn connected(&self) -> Result<Vec<NodeId>, NodeError> {
        let inner = self.get()?;
        let peers = lock(&inner.peers);
        Ok(peers
            .iter()
            .filter(|(_, p)| p.live().is_some())
            .map(|(id, _)| *id)
            .collect())
    }

    /// Adds a neighbour, or updates its address.
    pub fn add_peer(&self, peer: PeerAddr) -> Result<(), NodeError> {
        self.get()?.add_peer(peer);
        Ok(())
    }

    pub fn set_route(&self, dest: NodeId, via: Vec<NodeId>) -> Result<(), NodeError> {
        let inner = self.get()?;
        lock(&inner.router).set_route(dest, via);
        inner.queue_changed.notify_waiters();
        Ok(())
    }

    /// Closes every connection.
    pub fn shutdown(&self) {
        if let Ok(inner) = self.get() {
            inner.transport.shutdown();
        }
    }
}

impl Inner {
    fn go<F: Future<Output = ()> + Send + 'static>(&self, f: F) {
        (self.spawn)(Box::pin(f));
    }

    fn now(&self) -> u64 {
        self.clock.now_ms()
    }

    fn store(&self) -> MutexGuard<'_, Store> {
        lock(&self.store)
    }

    fn add_peer(self: &Arc<Self>, peer: PeerAddr) {
        if peer.id == self.id {
            return;
        }
        let remembered = self.store().peer(peer.id).unwrap_or_default();
        let start_dialer = {
            let mut peers = lock(&self.peers);
            let p = peers.entry(peer.id).or_insert_with(|| {
                let mut p = Peer::new(peer.name.clone(), &self.params);
                p.backoff.set_failures(remembered.backoff);
                p
            });
            p.name = peer.name;
            p.addr = Some(peer.addr);
            p.link_rate_kbps = peer.link_rate_kbps;
            p.dial_wake.notify_one();
            !std::mem::replace(&mut p.dialer, true)
        };
        if start_dialer {
            self.go(dial_loop(self.clone(), peer.id));
        }
    }

    fn ready_set(&self) -> HashSet<NodeId> {
        lock(&self.peers)
            .iter()
            .filter(|(_, p)| p.live().is_some())
            .map(|(id, _)| *id)
            .collect()
    }

    fn is_current(&self, s: &Session) -> bool {
        lock(&self.peers)
            .get(&s.peer())
            .and_then(|p| p.live())
            .is_some_and(|l| l.id() == s.id())
    }

    /// How to dial a peer: the link settings (its class from what is
    /// remembered, the node's overrides, and its remembered RTT), and when
    /// to start fresh attempts.
    ///
    /// A handshake is expected to take what the last one with the peer
    /// took, whichever end dialled (see [`Transport::dial_with`] for how a
    /// dial times its fresh attempts by it). On an intermittent link an
    /// attempt then gets through within about one and a half handshakes
    /// of the link coming back, where QUIC's own retransmission would wait
    /// three round trips and then double. Without one (first contact) the
    /// dial goes by the first handshake it measures itself: a remembered
    /// round trip alone says nothing of the link's bandwidth.
    ///
    /// On a slow link fresh attempts at that pace would crowd each other
    /// out, and the round trips a handshake measures do not show it, as
    /// each packet's time on the wire is in them. So attempts keep to an
    /// eighth of the link's rate where the operator gave it, and else to
    /// an eighth of what the last session showed one attempt to take (see
    /// [`Peer::learn_airtime`]); and no fresh attempt joins an
    /// authentication that still hears from the peer.
    ///
    /// Nor does a fresh attempt start while a session with the peer is up
    /// or waits for a decision, as when the peer's own dial came through
    /// first: the two crossed sessions are settled by the tie-break, and
    /// on a slow link a spare attempt delays that until both time out.
    fn dial_plan(self: &Arc<Self>, peer: NodeId) -> (LinkSettings, Redial) {
        let row = self.store().peer(peer).unwrap_or_default();
        let (rate, handshake, learned) =
            lock(&self.peers)
                .get(&peer)
                .map_or((None, None, Duration::ZERO), |p| {
                    let learned = p.airtime.map_or(Duration::ZERO, |(_, a)| a);
                    (p.link_rate_kbps, p.handshake, learned)
                });
        let srtt = row.srtt_ms.map(Duration::from_millis);
        let class = LinkClass::classify(&mm_net::LinkEstimate {
            srtt,
            bw_kbps: rate,
            loss: None,
        });
        let link = class.settings().adjusted(&self.params.link, srtt);
        let expected = handshake.map(|h| h.max(link.initial_rtt));
        let redial = Redial {
            handshake: expected,
            min_wait: self
                .params
                .redial_min_wait
                .max(attempt_airtime(rate).max(learned) * 8),
            max_wait: self.params.redial_max_wait,
            give_up: self.dial_limit(&link),
            hold: Some(Hold::new({
                let inner = Arc::downgrade(self);
                move || {
                    inner
                        .upgrade()
                        .is_some_and(|i| lock(&i.peers).get(&peer).is_some_and(Peer::busy))
                }
            })),
        };
        (link, redial)
    }

    /// How long one dial may take before it counts as failed: the idle
    /// timeout plus the authentication timeout.
    fn dial_limit(&self, link: &LinkSettings) -> Duration {
        link.idle_timeout
            + mm_net::auth::auth_timeout(self.params.auth_timeout_min, link.initial_rtt)
    }

    /// See [`Peer::learn_airtime`].
    fn learn_airtime(&self, s: &Session) {
        if let Some(p) = lock(&self.peers).get_mut(&s.peer()) {
            p.learn_airtime(s.id(), s.handshake_time(), s.rtt(), s.handshake_lost());
        }
    }

    /// Re-classifies a session from live measurements (design §14.1) and
    /// remembers the RTT for the next dial.
    fn reclassify(&self, s: &Session) {
        self.learn_airtime(s);
        let mut est = s.estimate();
        let (rate, backoff) = lock(&self.peers)
            .get(&s.peer())
            .map_or((None, 0), |p| (p.link_rate_kbps, p.backoff.failures()));
        // The congestion window says little about a capped link's rate;
        // trust only what the operator configured.
        est.bw_kbps = rate;
        let class = LinkClass::classify(&est);
        s.set_link(class.settings().adjusted(&self.params.link, None));
        let srtt_ms = est.srtt.map(|d| d.as_millis() as u64);
        let _ = self
            .store()
            .save_peer(s.peer(), store::PeerRow { srtt_ms, backoff });
    }

    /// Who dialled a session.
    fn initiator(&self, s: &Session) -> NodeId {
        if s.initiated_by_us() {
            self.id
        } else {
            s.peer()
        }
    }

    /// What to do with `new` while `old`, a live session with the same
    /// peer, is held (design §7.4).
    ///
    /// Between two sessions dialled by the same node the newer wins at
    /// both ends: that node redialled because it lost the old one (or
    /// restarted).
    ///
    /// Between two dialled by different nodes the lower dialler's session
    /// wins, but where it is the held one it is first probed (a restarted
    /// higher-id peer dials in the losing direction while our old session
    /// to it is dead but not yet timed out). A probe's result is local, so
    /// only the end with the lower node id probes, and the other follows
    /// what it closes. Each end probing alone was not enough: on a slow or
    /// lossy link one end's probe could time out while the other's passed,
    /// and each end then closed the session the other kept.
    ///
    /// - A new session dialled by the lower id replaces the higher id's at
    ///   both ends, at once: the lower end does the same, so the two agree
    ///   without waiting, and a restarted lower-id peer, whose old session
    ///   is dead, gets through as fast as any redial.
    /// - A new session dialled by the higher id, while the lower id's is
    ///   held: the lower end probes its held session; the higher end
    ///   waits, not serving the new one, until the lower end closes one of
    ///   the two, and keeps the other. If neither closes in time it keeps
    ///   the lower dialler's session, as a passed probe would.
    fn judge(&self, new: &Session, old: &Session) -> Verdict {
        let (n, o) = (self.initiator(new), self.initiator(old));
        if n <= o {
            Verdict::Replace
        } else if self.id > new.peer() {
            Verdict::Defer
        } else {
            Verdict::Probe
        }
    }

    /// How long a held session gets to answer a probe before it is taken
    /// for dead.
    fn probe_timeout(&self, s: &Session) -> Duration {
        if let Some(t) = self.params.probe_timeout {
            return t;
        }
        let cap = self.params.request_timeout.max(self.params.dup_window);
        (self.params.dup_window + s.rtt() * 4).min(cap)
    }

    fn register_session(self: &Arc<Self>, s: Session) {
        self.register_session_after(s, false);
    }

    /// `probed`: the session held when `s` arrived has failed a probe
    /// already; do not probe again for `s`.
    fn register_session_after(self: &Arc<Self>, s: Session, probed: bool) {
        let peer = s.peer();
        if peer == self.id {
            s.close(close::REFUSED, b"");
            return;
        }
        if s.is_closed() {
            return;
        }
        let dialler = self.initiator(&s);
        let (losers, dial_wake) = {
            let mut peers = lock(&self.peers);
            let p = peers
                .entry(peer)
                .or_insert_with(|| Peer::new(peer.to_string(), &self.params));
            p.sessions.retain(|e| !e.is_closed());
            p.pending.retain(|e| !e.is_closed());
            // Between sessions of one dialler the newer wins, also over
            // one still waiting for a decision: otherwise two waiting
            // sessions of one dialler could be decided in either order,
            // and this end could keep the one the dialler gave up.
            let superseded: Vec<Session> = p
                .pending
                .extract_if(.., |e| e.id() < s.id() && self.initiator(e) == dialler)
                .collect();
            let held = p.sessions.iter().find_map(|e| match self.judge(&s, e) {
                Verdict::Replace => None,
                v => Some((v, e.clone())),
            });
            if let Some((verdict, old)) = held {
                if probed {
                    drop(peers);
                    tracing::debug!(node = %self.name, %peer, "duplicate session refused");
                    s.close(close::DUPLICATE_SESSION, b"");
                } else {
                    if !p.pending.iter().any(|e| e.id() == s.id()) {
                        p.pending.push(s.clone());
                    }
                    drop(peers);
                    tracing::debug!(node = %self.name, %peer, ?verdict, "session waits");
                    if verdict == Verdict::Defer {
                        self.go(defer_to_peer(self.clone(), s, old));
                    } else {
                        self.go(probe_then_register(self.clone(), s, old));
                    }
                }
                for l in superseded {
                    l.close(close::DUPLICATE_SESSION, b"");
                }
                return;
            }
            p.session_up();
            p.handshake = Some(s.handshake_time());
            let mut losers = std::mem::take(&mut p.sessions);
            losers.extend(superseded);
            p.sessions.push(s.clone());
            p.credit = self.params.max_queue_bytes;
            (losers, p.dial_wake.clone())
        };
        for l in losers {
            l.close(close::DUPLICATE_SESSION, b"");
        }
        add(&self.stats.sessions_opened, 1);
        tracing::debug!(
            node = %self.name,
            %peer,
            outbound = s.initiated_by_us(),
            handshake = ?s.handshake_time(),
            rtt = ?s.rtt(),
            "session up"
        );
        self.reclassify(&s);
        let _ = self.store().requeue_handed_to(peer);
        self.go(serve_loop(self.clone(), s.clone()));
        self.go(watch_close(self.clone(), s.clone()));
        self.go(send_loop(self.clone(), s.clone()));
        self.go(pull_loop(self.clone(), s));
        dial_wake.notify_one();
        self.queue_changed.notify_waiters();
    }

    /// Design §11.6: chunk sizes are powers of two from `min_chunk_size`
    /// to 1 MiB, and an object holds at most `max_message_bytes`. These
    /// bound what a fetch may store for an item before its root is checked.
    fn chunks_ok(&self, meta: &ItemMeta) -> bool {
        meta.chunks.iter().all(|c| {
            c.chunk_size.is_power_of_two()
                && (self.params.min_chunk_size..=MAX_CHUNK_SIZE).contains(&c.chunk_size)
                && c.count >= 1
                && c.count <= self.params.max_message_bytes / c.chunk_size + 1
        })
    }

    /// The chunked objects a held item references.
    fn chunk_refs(&self, eid: &ItemId) -> Vec<ChunkRef> {
        let bytes = self.store().item(eid).ok().flatten().map(|c| c.0);
        bytes
            .and_then(|b| self.codec.parse(&b).ok())
            .map(|m| m.chunks)
            .unwrap_or_default()
    }

    fn submit_local(&self, bytes: &[u8]) -> Result<ItemId, NodeError> {
        if bytes.len() > self.params.max_envelope_bytes {
            return Err(ItemError::TooLarge.into());
        }
        let meta = self.codec.parse(bytes)?;
        if !self.chunks_ok(&meta) {
            return Err(ItemError::Malformed("chunked object out of bounds".into()).into());
        }
        let eid = self.codec.id(bytes);
        let now = self.now();
        if meta.dest == self.id {
            let filing = self.store().file(&eid, bytes, &meta, None, now)?;
            self.on_filed(eid, &meta, filing);
        } else {
            let deadline = (meta.kind == ItemKind::Mail)
                .then(|| now + self.params.e2e_timeout.as_millis() as u64);
            self.store().insert_origin(
                &eid,
                bytes,
                &meta,
                self.params.spray_budget,
                deadline,
                now,
            )?;
            self.queue_changed.notify_waiters();
        }
        Ok(eid)
    }

    /// After filing an item here: acknowledge mail to its origin. A
    /// receipt's acceptances were applied by the filing itself, in its
    /// transaction (see [`Store::file`]); here they are only counted.
    fn on_filed(&self, eid: ItemId, meta: &ItemMeta, filing: Filing) {
        if filing.newly {
            add(&self.stats.items_filed, 1);
        }
        add(&self.stats.accepted, filing.accepted as u64);
        if meta.kind == ItemKind::Mail
            && meta.origin != self.id
            && let Some(receipt) = self.codec.accept_receipt(eid, meta, self.id)
            && let Err(e) = self.submit_local(&receipt)
        {
            // Not lost: the origin re-sends, and on_offer re-issues the
            // acceptance for mail filed here.
            tracing::warn!(node = %self.name, "cannot queue acceptance: {e}");
        }
    }

    fn timeout_for(&self, bytes: usize) -> Duration {
        self.params.timeout_for(bytes, None)
    }

    // ----- sending to a neighbour -----

    /// Sends custody owed to the session's peer once the batch delay has
    /// passed. True if it sent any.
    async fn send_custody(&self, s: &Session) -> Result<bool, CallError> {
        let peer = s.peer();
        let (eids, oldest) = self.store().owed_custody(peer, 64).unwrap_or_default();
        let Some(oldest) = oldest else {
            return Ok(false);
        };
        let delay = self.params.custody_batch_delay.as_millis() as u64;
        if self.now().saturating_sub(oldest) < delay {
            return Ok(false);
        }
        let req = Request::new(
            op::CUSTODY,
            Value::map([
                (
                    0,
                    Value::Array(eids.iter().map(|e| Value::bytes(e.0)).collect()),
                ),
                (1, Value::bytes(self.id.0)),
            ]),
        );
        let resp = s
            .call(&req, prio::RECEIPTS, self.timeout_for(eids.len() * 40))
            .await?;
        if resp.is_ok() {
            let _ = self.store().clear_owed(peer, &eids, self.now());
            add(&self.stats.custody_sent, eids.len() as u64);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Offers queued items whose next hop is the session's peer and
    /// transfers the ones it wants. True if it offered any.
    async fn offer_items(&self, s: &Session) -> Result<bool, CallError> {
        let peer = s.peer();
        let link = s.link();
        let now = self.now();
        let ready = self.ready_set();
        let queued = self.store().queued(now, 3_600_000).unwrap_or_default();
        let credit = lock(&self.peers).get(&peer).map_or(0, |p| p.credit);
        let mut picked = Vec::new();
        let mut bytes = 0u64;
        {
            let router = lock(&self.router);
            for q in queued {
                if picked.len() >= link.offer_batch {
                    break;
                }
                if router.next_hop(self.id, q.dest, &q.path, |n| ready.contains(&n)) != Some(peer) {
                    continue;
                }
                if bytes + q.size as u64 > credit && !picked.is_empty() {
                    break;
                }
                bytes += q.size as u64;
                picked.push(q);
            }
        }
        if picked.is_empty() {
            return Ok(false);
        }
        let ids: Vec<ItemId> = picked.iter().map(|q| q.eid).collect();
        let claimed: HashSet<ItemId> = self
            .store()
            .claim(&ids, peer, now)
            .unwrap_or_default()
            .into_iter()
            .collect();
        picked.retain(|q| claimed.contains(&q.eid));
        if picked.is_empty() {
            return Ok(false);
        }
        let stream_prio = if picked.iter().any(|q| q.kind == ItemKind::Receipt) {
            prio::RECEIPTS
        } else if picked.iter().any(|q| q.prio == 0) {
            prio::MAIL_URGENT
        } else {
            prio::MAIL
        };
        let offer = Request::new(
            op::OFFER,
            Value::map([(
                0,
                Value::Array(
                    picked
                        .iter()
                        .map(|q| {
                            Value::map([
                                (0, Value::bytes(q.eid.0)),
                                (1, Value::Uint(q.size as u64)),
                                (2, Value::Uint(u64::from(q.prio))),
                                (3, Value::bytes(q.dest.0)),
                                (4, Value::Uint(u64::from(q.budget))),
                                // Lets the receiver keep room for receipts.
                                (5, Value::Uint(q.kind as u64)),
                            ])
                        })
                        .collect(),
                ),
            )]),
        );
        add(&self.stats.offers_sent, 1);
        let all: Vec<ItemId> = picked.iter().map(|q| q.eid).collect();
        let resp = match s
            .call(&offer, stream_prio, self.timeout_for(all.len() * 80))
            .await
        {
            Ok(r) => r,
            Err(e) => {
                let _ = self.store().release(&all, peer, 0);
                return Err(e);
            }
        };
        if !resp.is_ok() {
            let retry = resp
                .retry_after_ms
                .unwrap_or(self.params.tick.as_millis() as u64 * 10);
            let _ = self.store().release(&all, peer, self.now() + retry);
            return Ok(false);
        }
        let b = &resp.body;
        let ids_of = |key: u64| -> Vec<ItemId> {
            b.opt_array(key)
                .unwrap_or(&[])
                .iter()
                .filter_map(|v| v.as_bytes().and_then(|x| <[u8; 32]>::try_from(x).ok()))
                .map(ItemId)
                .collect()
        };
        let want = ids_of(0);
        let have = ids_of(1);
        let refused = refusals(b);
        if let Some(c) = b.get(3).and_then(Value::as_u64)
            && let Some(p) = lock(&self.peers).get_mut(&peer)
        {
            p.credit = c;
        }
        // Answered neither way: try again later.
        let answered: HashSet<ItemId> = want
            .iter()
            .chain(&have)
            .chain(refused.iter().map(|r| &r.0))
            .copied()
            .collect();
        let unanswered: Vec<ItemId> = all
            .iter()
            .filter(|e| !answered.contains(e))
            .copied()
            .collect();
        let _ = self.store().release(&unanswered, peer, 0);
        self.release_refused(peer, &refused);
        // "have": it holds them already; its custody follows, and the
        // items stay handed until it does.
        let want: Vec<ItemId> = want.into_iter().filter(|e| claimed.contains(e)).collect();
        self.transfer(s, &link, &want, stream_prio).await?;
        Ok(true)
    }

    fn release_refused(&self, peer: NodeId, refused: &[(ItemId, u64)]) {
        let now = self.now();
        for (eid, st) in refused {
            let later = match *st {
                // A loop or policy: another neighbour may take it later.
                status::POLICY_REFUSED => self.params.custody_wait.as_millis() as u64,
                _ => self.params.tick.as_millis() as u64 * 20,
            };
            let _ = self.store().release(&[*eid], peer, now + later);
        }
    }

    /// Transfers items, as many per request as fit in the link's frame.
    async fn transfer(
        &self,
        s: &Session,
        link: &LinkSettings,
        eids: &[ItemId],
        stream_prio: i32,
    ) -> Result<(), CallError> {
        let limit = link
            .max_frame
            .saturating_sub(1024)
            .max(self.params.max_envelope_bytes + 512);
        let mut batch: Vec<(ItemId, Value)> = Vec::new();
        let mut batch_bytes = 0usize;
        let mut pending: VecDeque<ItemId> = eids.iter().copied().collect();
        while let Some(eid) = pending.pop_front() {
            let Some((bytes, mut path, budget, _)) = self.store().item(&eid).unwrap_or(None) else {
                continue;
            };
            path.push(self.id);
            let entry = Value::map([
                (0, Value::bytes(bytes)),
                (
                    1,
                    Value::map([
                        (
                            0,
                            Value::Array(path.iter().map(|n| Value::bytes(n.0)).collect()),
                        ),
                        (1, Value::Uint(u64::from(budget))),
                    ]),
                ),
            ]);
            let size = entry.encode().len();
            if !batch.is_empty() && batch_bytes + size > limit {
                pending.push_front(eid);
                self.send_transfer(s, std::mem::take(&mut batch), stream_prio, &pending)
                    .await?;
                batch_bytes = 0;
                continue;
            }
            batch_bytes += size;
            batch.push((eid, entry));
        }
        if !batch.is_empty() {
            self.send_transfer(s, batch, stream_prio, &pending).await?;
        }
        Ok(())
    }

    async fn send_transfer(
        &self,
        s: &Session,
        batch: Vec<(ItemId, Value)>,
        stream_prio: i32,
        rest: &VecDeque<ItemId>,
    ) -> Result<(), CallError> {
        let ids: Vec<ItemId> = batch.iter().map(|b| b.0).collect();
        let body = Value::map([(0, Value::Array(batch.into_iter().map(|b| b.1).collect()))]);
        let size = body.encode().len();
        let req = Request::new(op::TRANSFER, body);
        let resp = match s.call(&req, stream_prio, self.timeout_for(size)).await {
            Ok(r) => r,
            Err(e) => {
                let mut back = ids.clone();
                back.extend(rest.iter().copied());
                let _ = self.store().release(&back, s.peer(), 0);
                return Err(e);
            }
        };
        if !resp.is_ok() {
            let _ = self.store().release(
                &ids,
                s.peer(),
                self.now() + self.params.tick.as_millis() as u64 * 20,
            );
            return Ok(());
        }
        let refused = refusals(&resp.body);
        self.release_refused(s.peer(), &refused);
        add(
            &self.stats.items_transferred,
            ids.len().saturating_sub(refused.len()) as u64,
        );
        Ok(())
    }

    // ----- pulling chunks -----

    /// Fetches whatever is missing of `object` from the session's peer,
    /// resuming at the byte where an earlier attempt stopped. Its count
    /// and chunk size come from the item; a manifest served with others is
    /// refused. `Ok(true)` once the whole object is held; `Ok(false)`: no
    /// progress for now (try later, or from another holder).
    async fn fetch_root(&self, s: &Session, object: &ChunkRef) -> Result<bool, FetchError> {
        let root = object.root;
        loop {
            let info = self.store().manifest(&root)?;
            if info.is_some_and(|m| m.complete) {
                // Verified for an earlier item, perhaps with a smaller
                // chunk size than this one's: the root does not fix it.
                self.store().widen_chunk_size(object)?;
                break;
            }
            // A partial manifest begun for another count or size is
            // started over by the first page stored.
            let start = info
                .filter(|m| (m.chunk_size, m.total) == (object.chunk_size, object.count))
                .map_or(0, |m| m.have);
            let req = Request::new(
                op::MANIFEST_GET,
                Value::map([(0, Value::bytes(root)), (1, Value::Uint(start))]),
            );
            let resp = s
                .call(&req, prio::CHUNKS, self.timeout_for(s.link().max_frame))
                .await?;
            if !resp.is_ok() {
                return Ok(false);
            }
            let b = &resp.body;
            let bad = |e: mm_net::cbor::CborError| FetchError::Bad(e.to_string());
            let ids: Vec<[u8; 32]> = b
                .opt_array(0)
                .map_err(bad)?
                .iter()
                .filter_map(|v| v.as_bytes().and_then(|x| <[u8; 32]>::try_from(x).ok()))
                .collect();
            // The served chunk size is the holder's own cap (another item
            // may have widened it, or understated it): only the count is
            // the object's, fixed by the root. Ours comes from our item.
            let total = b.req_u64(2).map_err(bad)?;
            if total != object.count {
                return Err(FetchError::Bad(format!(
                    "manifest of {total} chunks; the item says {}",
                    object.count
                )));
            }
            if ids.is_empty() && total > start {
                return Ok(false);
            }
            add(&self.stats.manifest_pages, 1);
            let after = self
                .store()
                .put_manifest_page(object, start, &ids)
                .map_err(|e| FetchError::Bad(e.to_string()))?;
            // A page that added nothing (out of order, or past the end):
            // asking again at once would get the same.
            if !after.complete && after.have <= start {
                return Ok(false);
            }
        }
        loop {
            let missing = self.store().missing_chunks(&root)?;
            if missing.is_empty() {
                return Ok(true);
            }
            let want: Vec<Value> = missing
                .iter()
                .take(8)
                .map(|m| Value::map([(0, Value::Uint(m.index)), (1, Value::Uint(m.have))]))
                .collect();
            let req = Request::new(
                op::CHUNK_GET,
                Value::map([(0, Value::bytes(root)), (1, Value::Array(want))]),
            );
            let piece_time = self.timeout_for(s.link().max_frame);
            let mut progressed = false;
            s.call_frames(&req, prio::CHUNKS, piece_time, piece_time, |resp| {
                if !resp.is_ok() {
                    return Ok(true);
                }
                let b = &resp.body;
                let (Ok(index), Ok(offset), Ok(data)) =
                    (b.req_u64(0), b.req_u64(1), b.req_bytes(2))
                else {
                    return Ok(true);
                };
                let last = b.get(3).and_then(Value::as_bool).unwrap_or(false);
                let stored = self
                    .store()
                    .put_piece(&root, index, offset, data, last)
                    .map_err(|e| CallError::Stream(e.to_string()))?;
                if stored.is_some() {
                    progressed = true;
                    add(&self.stats.chunk_pieces_received, 1);
                    add(&self.stats.chunk_bytes_received, data.len() as u64);
                }
                Ok(true)
            })
            .await?;
            if !progressed {
                return Ok(false);
            }
        }
    }

    /// Fetches every chunked object of a waiting item over `s`. With
    /// `lacks`, `s` is not the item's chunk source: each object is first
    /// asked about with ChunkHave, and one the peer does not hold is
    /// remembered there and skipped for a while. Ok(true): all held now;
    /// Err: the session is lost.
    async fn fetch_item_chunks(
        &self,
        s: &Session,
        eid: ItemId,
        mut lacks: Option<&mut HashMap<Root, Instant>>,
    ) -> Result<bool, ()> {
        let peer = s.peer();
        let mut complete = true;
        for object in self.chunk_refs(&eid) {
            if self.store().blob_complete(&object.root).unwrap_or(false) {
                continue;
            }
            if let Some(lacks) = lacks.as_deref_mut() {
                let again = self.params.tick * 50;
                lacks.retain(|_, at| at.elapsed() < again);
                if lacks.contains_key(&object.root) {
                    complete = false;
                    continue;
                }
                let req =
                    Request::new(op::CHUNK_HAVE, Value::map([(0, Value::bytes(object.root))]));
                let held = match s
                    .call(&req, prio::CHUNKS, self.params.request_timeout)
                    .await
                {
                    Ok(r) if r.is_ok() => r.body.get(0).and_then(Value::as_u64).unwrap_or(0),
                    Ok(_) => 0,
                    Err(e) if e.is_connection_lost() => return Err(()),
                    Err(_) => 0,
                };
                if held == 0 {
                    lacks.insert(object.root, Instant::now());
                    complete = false;
                    continue;
                }
            }
            match self.fetch_root(s, &object).await {
                Ok(done) => complete &= done,
                Err(FetchError::Call(e)) if e.is_connection_lost() => return Err(()),
                Err(e) => {
                    tracing::debug!(node = %self.name, %peer, "chunk fetch failed: {e}");
                    complete = false;
                    // Not the source: do not ask it again at once.
                    if let Some(lacks) = lacks.as_deref_mut() {
                        lacks.insert(object.root, Instant::now());
                    }
                }
            }
        }
        Ok(complete)
    }

    /// All chunks of a waiting item are here: file it or queue it, and owe
    /// custody to the neighbour that sent it.
    fn chunks_complete(&self, eid: ItemId) {
        let now = self.now();
        let Some((bytes, _, _, _)) = self.store().item(&eid).unwrap_or(None) else {
            return;
        };
        let Ok(meta) = self.codec.parse(&bytes) else {
            return;
        };
        if meta.dest == self.id {
            // Filing takes the item out of the queue and owes custody in one
            // transaction, so a crash leaves it either waiting or filed.
            // Bound first, so the store lock is released before on_filed.
            let filed = {
                let mut store = self.store();
                match store.chunk_source(&eid) {
                    Ok(Some(from)) => Some(store.file(&eid, &bytes, &meta, Some(from), now)),
                    // Not waiting any more: another call filed it.
                    Ok(None) => None,
                    Err(e) => Some(Err(e)),
                }
            };
            match filed {
                Some(Ok(filing)) => self.on_filed(eid, &meta, filing),
                Some(Err(e)) => tracing::warn!(node = %self.name, "filing failed: {e}"),
                None => {}
            }
        } else {
            let _ = self.store().chunks_arrived(&eid, now);
        }
        self.queue_changed.notify_waiters();
    }

    // ----- serving a neighbour's requests -----

    fn dispatch(&self, peer: NodeId, s: &Session, req: &Request) -> Response {
        let result = match req.op {
            op::TIME_SAMPLE => Ok(Response::ok(Value::map([
                (0, req.body.get(0).cloned().unwrap_or(Value::Null)),
                (1, Value::Uint(self.now())),
            ]))),
            op::OFFER => self.on_offer(peer, &req.body),
            op::TRANSFER => self.on_transfer(peer, &req.body),
            op::CUSTODY => self.on_custody(peer, &req.body),
            op::MANIFEST_GET => self.on_manifest_get(s, &req.body),
            op::CHUNK_HAVE => self.on_chunk_have(&req.body),
            op::STATUS => self.on_status(&req.body),
            _ => return Response::error(status::UNKNOWN_OP),
        };
        result.unwrap_or_else(|e| match e {
            ServeError::Bad => Response::error(status::BAD_REQUEST),
            ServeError::Internal(why) => {
                tracing::warn!(node = %self.name, "request failed: {why}");
                Response::error(status::INTERNAL)
            }
        })
    }

    fn on_offer(&self, peer: NodeId, body: &Value) -> Result<Response, ServeError> {
        let now = self.now();
        let (_, mut queued_bytes) = self.store().queue_size()?;
        let mut want = Vec::new();
        let mut have = Vec::new();
        let mut refuse = Vec::new();
        let mut reissue = Vec::new();
        let mut requeued = false;
        for it in body.req_array(0).map_err(|_| ServeError::Bad)? {
            let eid = ItemId(it.req_array_n(0).map_err(|_| ServeError::Bad)?);
            let size = it.req_u64(1).map_err(|_| ServeError::Bad)?;
            // Optional: an offer without it is held to mail's room.
            let kind = it
                .get(5)
                .and_then(Value::as_u64)
                .and_then(ItemKind::from_u64);
            if size > self.params.max_envelope_bytes as u64 {
                refuse.push((eid, status::TOO_LARGE));
                continue;
            }
            let mut held = self.store().lookup(&eid)?;
            if held == Held::Delivered {
                // Design v1.4 §10.7: "have" from the delivered set only on
                // an acceptance issued by the offered item's destination;
                // that acceptance then goes back toward the origin.
                let dest = it
                    .get(3)
                    .and_then(Value::as_bytes)
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .map(PeerId);
                // Bound first: a guard in the match head would be held
                // through the arms, which lock the store again.
                let kept = self.store().delivered_acceptance(&eid)?;
                match kept {
                    // A receipt's own id: receipts are not acknowledged.
                    None => {}
                    Some(acc) => match self.codec.parse(&acc) {
                        Ok(m) if Some(m.origin) == dest => {
                            // The acceptance was lost beyond us: queue it
                            // again, within the receipts' room. With no
                            // room, refuse the offer rather than answer
                            // "have" with no acceptance on its way.
                            if m.dest != self.id {
                                let r_id = self.codec.id(&acc);
                                // Bound first, as above: no guard in the head.
                                let requeue = self.store().requeue_acceptance(
                                    &r_id,
                                    &acc,
                                    &m,
                                    self.params.spray_budget,
                                    now,
                                    self.params.room_limit(Some(ItemKind::Receipt)),
                                )?;
                                match requeue {
                                    Some(new) => requeued |= new,
                                    None => {
                                        refuse.push((eid, status::QUOTA_EXCEEDED));
                                        continue;
                                    }
                                }
                            }
                        }
                        _ => held = Held::Unknown,
                    },
                }
            }
            match held {
                Held::Filed => {
                    have.push(eid);
                    reissue.push(eid);
                }
                Held::Delivered => have.push(eid),
                Held::Item {
                    state: store::state::NEED_CHUNKS,
                    ..
                } => want.push(eid),
                Held::Item { .. } => have.push(eid),
                Held::Unknown => {
                    if queued_bytes + size > self.params.room_limit(kind) {
                        refuse.push((eid, status::QUOTA_EXCEEDED));
                    } else {
                        queued_bytes += size;
                        want.push(eid);
                    }
                }
            }
        }
        // An origin re-sending mail filed here lost our acceptance: send
        // it again (the same bytes, so a duplicate wherever it survived).
        for eid in reissue {
            let body = self.store().filed_body(&eid)?;
            if let Some(body) = body
                && let Ok(meta) = self.codec.parse(&body)
            {
                self.on_filed(eid, &meta, Filing::default());
            }
        }
        if requeued {
            self.queue_changed.notify_waiters();
        }
        // Custody last: once owed, the origin waits for the acceptance
        // queued above.
        if !have.is_empty() {
            self.store().owe_custody(peer, &have, now)?;
        }
        let ids = |v: &[ItemId]| Value::Array(v.iter().map(|e| Value::bytes(e.0)).collect());
        Ok(Response::ok(Value::map([
            (0, ids(&want)),
            (1, ids(&have)),
            (2, refusal_list(&refuse)),
            (
                3,
                // Mail's room: the receipts' reserve is not offered as credit.
                Value::Uint(self.params.room_limit(None).saturating_sub(queued_bytes)),
            ),
        ])))
    }

    fn on_transfer(&self, peer: NodeId, body: &Value) -> Result<Response, ServeError> {
        let now = self.now();
        let mut accepted = Vec::new();
        let mut needs = Vec::new();
        let mut refused = Vec::new();
        for entry in body.req_array(0).map_err(|_| ServeError::Bad)? {
            let bytes = entry.req_bytes(0).map_err(|_| ServeError::Bad)?;
            let tm = entry.get(1).ok_or(ServeError::Bad)?;
            let path: Vec<NodeId> = tm
                .req_array(0)
                .map_err(|_| ServeError::Bad)?
                .iter()
                .filter_map(|v| v.as_bytes().and_then(|b| <[u8; 32]>::try_from(b).ok()))
                .map(PeerId)
                .collect();
            // TransferMeta is unsigned: cap the budget (design §10.3).
            let budget = tm
                .req_u64(1)
                .unwrap_or(1)
                .min(u64::from(self.params.spray_budget)) as u32;
            let eid = self.codec.id(bytes);
            if bytes.len() > self.params.max_envelope_bytes {
                refused.push((eid, status::TOO_LARGE));
                continue;
            }
            let Ok(meta) = self.codec.parse(bytes) else {
                refused.push((eid, status::INVALID_OBJECT));
                continue;
            };
            if path.len() > self.params.max_hops || path.contains(&self.id) {
                refused.push((eid, status::POLICY_REFUSED));
                continue;
            }
            if meta.ttl_ms <= now {
                refused.push((eid, status::EXPIRED));
                continue;
            }
            if !self.chunks_ok(&meta) {
                refused.push((eid, status::INVALID_OBJECT));
                continue;
            }
            let missing: Vec<Root> = {
                let store = self.store();
                meta.chunks
                    .iter()
                    .map(|c| c.root)
                    .filter(|r| !store.blob_complete(r).unwrap_or(false))
                    .collect()
            };
            if meta.kind == ItemKind::Receipt && meta.dest != self.id {
                // Relaying an acceptance: remember the delivery and drop
                // stray copies (design §10.7).
                self.store().accepted(bytes, &meta)?;
            }
            if meta.dest == self.id && missing.is_empty() {
                // An error here fails the whole transfer: the sender keeps
                // its copy and tries again, so nothing is half applied.
                let filing = self.store().file(&eid, bytes, &meta, Some(peer), now)?;
                if filing.newly {
                    add(&self.stats.items_received, 1);
                } else {
                    add(&self.stats.duplicates_received, 1);
                }
                self.on_filed(eid, &meta, filing);
                accepted.push(eid);
                continue;
            }
            // Offers reserve nothing, so check the room again here, under
            // the same lock as the insert.
            let new = {
                let mut store = self.store();
                // Delivered too: on_offer wants such an item when the
                // acceptance kept for it came from another node.
                let unknown = matches!(store.lookup(&eid)?, Held::Unknown | Held::Delivered);
                if unknown
                    && store.queue_size()?.1 + bytes.len() as u64
                        > self.params.room_limit(Some(meta.kind))
                {
                    None
                } else {
                    Some(store.insert_received(
                        &eid,
                        bytes,
                        &meta,
                        &path,
                        budget,
                        peer,
                        !missing.is_empty(),
                        now,
                    )?)
                }
            };
            let Some(new) = new else {
                refused.push((eid, status::QUOTA_EXCEEDED));
                continue;
            };
            if new {
                add(&self.stats.items_received, 1);
            } else {
                add(&self.stats.duplicates_received, 1);
            }
            if missing.is_empty() {
                accepted.push(eid);
            } else {
                for r in missing {
                    needs.push(Value::map([(0, Value::bytes(eid.0)), (1, Value::bytes(r))]));
                }
            }
        }
        if !needs.is_empty()
            && let Some(p) = lock(&self.peers).get(&peer)
        {
            p.pull_wake.notify_one();
        }
        self.queue_changed.notify_waiters();
        Ok(Response::ok(Value::map([
            (
                0,
                Value::Array(accepted.iter().map(|e| Value::bytes(e.0)).collect()),
            ),
            (1, Value::Array(needs)),
            (2, refusal_list(&refused)),
        ])))
    }

    fn on_custody(&self, peer: NodeId, body: &Value) -> Result<Response, ServeError> {
        let eids: Vec<ItemId> = body
            .req_array(0)
            .map_err(|_| ServeError::Bad)?
            .iter()
            .filter_map(|v| v.as_bytes().and_then(|b| <[u8; 32]>::try_from(b).ok()))
            .map(ItemId)
            .collect();
        let out = self.store().custody_received(
            &eids,
            peer,
            self.now(),
            self.params.e2e_timeout.as_millis() as u64,
        )?;
        add(
            &self.stats.custody_received,
            (out.dropped + out.awaiting) as u64,
        );
        self.queue_changed.notify_waiters();
        Ok(Response::ok(Value::map([])))
    }

    fn on_manifest_get(&self, s: &Session, body: &Value) -> Result<Response, ServeError> {
        let root: Root = body.req_array_n(0).map_err(|_| ServeError::Bad)?;
        let start = body.get(1).and_then(Value::as_u64).unwrap_or(0);
        let store = self.store();
        let Some(m) = store.manifest(&root)? else {
            return Ok(Response::error(status::NOT_FOUND));
        };
        if !m.complete {
            return Ok(Response::error(status::NOT_FOUND));
        }
        // Each id costs 34 bytes of CBOR; leave 1 KiB for the rest.
        let per_page = (s.link().max_frame.saturating_sub(1024) / 35).max(1);
        let ids = store.manifest_ids(&root, start, per_page)?;
        let more = start + (ids.len() as u64) < m.total;
        Ok(Response::ok(Value::map([
            (
                0,
                Value::Array(ids.iter().map(|i| Value::bytes(*i)).collect()),
            ),
            (1, Value::Uint(m.chunk_size)),
            (2, Value::Uint(m.total)),
            (3, Value::Bool(more)),
        ])))
    }

    fn on_chunk_have(&self, body: &Value) -> Result<Response, ServeError> {
        let root: Root = body.req_array_n(0).map_err(|_| ServeError::Bad)?;
        let store = self.store();
        let Some(m) = store.manifest(&root)? else {
            return Ok(Response::ok(Value::map([
                (0, Value::Uint(0)),
                (1, Value::bytes(Vec::new())),
            ])));
        };
        let missing: HashSet<u64> = store
            .missing_chunks(&root)?
            .iter()
            .map(|c| c.index)
            .collect();
        let mut bitmap = vec![0u8; m.have.div_ceil(8) as usize];
        for i in 0..m.have {
            if !missing.contains(&i) {
                bitmap[(i / 8) as usize] |= 0x80 >> (i % 8);
            }
        }
        Ok(Response::ok(Value::map([
            (0, Value::Uint(m.total)),
            (1, Value::bytes(bitmap)),
        ])))
    }

    fn on_status(&self, body: &Value) -> Result<Response, ServeError> {
        let mut entries = Vec::new();
        for v in body.req_array(0).map_err(|_| ServeError::Bad)? {
            let Some(eid) = v.as_bytes().and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
                return Err(ServeError::Bad);
            };
            let eid = ItemId(eid);
            let held = self.store().lookup(&eid)?;
            let state = match held {
                Held::Unknown => 0,
                Held::Item {
                    state: store::state::HANDED,
                    ..
                } => 2,
                Held::Item { .. } => 1,
                Held::Filed | Held::Delivered => 3,
            };
            entries.push(Value::map([
                (0, Value::bytes(eid.0)),
                (1, Value::Uint(state)),
                (2, Value::Null),
            ]));
        }
        Ok(Response::ok(Value::map([(0, Value::Array(entries))])))
    }

    /// ChunkGet streams pieces of at most `max_frame` − 1 KiB, each its own
    /// frame, so a cut loses at most one piece (design §8.5, §14.4).
    async fn serve_chunk_get(&self, s: &Session, mut req: IncomingRequest) {
        let body = req.request.body.clone();
        let (Ok(root), Ok(want)) = (body.req_array_n::<32>(0), body.req_array(1)) else {
            let _ = req.respond(&Response::error(status::BAD_REQUEST)).await;
            return;
        };
        req.set_priority(prio::CHUNKS);
        let piece = s.link().piece_size().max(1024) as u64;
        for w in want {
            let Ok(index) = w.req_u64(0) else {
                continue;
            };
            let offset = w.get(1).and_then(Value::as_u64).unwrap_or(0);
            let data = self.store().chunk_at(&root, index).unwrap_or(None);
            let Some(data) = data else {
                let missing = Response {
                    status: status::NOT_FOUND,
                    body: Value::map([(0, Value::Uint(index))]),
                    retry_after_ms: None,
                };
                if req.send_frame(&missing).await.is_err() {
                    return;
                }
                continue;
            };
            let len = data.len() as u64;
            let mut off = offset.min(len);
            loop {
                let end = (off + piece).min(len);
                let frame = Response::ok(Value::map([
                    (0, Value::Uint(index)),
                    (1, Value::Uint(off)),
                    (2, Value::bytes(data[off as usize..end as usize].to_vec())),
                    (3, Value::Bool(end == len)),
                ]));
                if req.send_frame(&frame).await.is_err() {
                    return;
                }
                add(&self.stats.chunks_served_bytes, end - off);
                off = end;
                if off >= len {
                    break;
                }
            }
        }
        req.finish();
    }

    /// `s` has been decided, registered or closed: it no longer waits.
    /// Only now: until then, no redial, and a close of the session it
    /// replaces is no failed contact.
    fn done_waiting(&self, s: &Session) {
        let wake = {
            let mut peers = lock(&self.peers);
            peers.get_mut(&s.peer()).map(|p| {
                p.pending.retain(|e| e.id() != s.id());
                p.dial_wake.clone()
            })
        };
        if let Some(w) = wake {
            w.notify_one();
        }
    }

    fn dial_failed(&self, peer: NodeId) {
        add(&self.stats.dial_failures, 1);
        let failures = {
            let mut peers = lock(&self.peers);
            let Some(p) = peers.get_mut(&peer) else {
                return;
            };
            p.backoff.record_failure();
            p.backoff.failures()
        };
        let _ = self.store().save_peer(
            peer,
            store::PeerRow {
                srtt_ms: None,
                backoff: failures,
            },
        );
    }
}

fn refusals(body: &Value) -> Vec<(ItemId, u64)> {
    body.opt_array(2)
        .unwrap_or(&[])
        .iter()
        .filter_map(|v| Some((ItemId(v.req_array_n::<32>(0).ok()?), v.req_u64(1).ok()?)))
        .collect()
}

fn refusal_list(refused: &[(ItemId, u64)]) -> Value {
    Value::Array(
        refused
            .iter()
            .map(|(e, st)| Value::map([(0, Value::bytes(e.0)), (1, Value::Uint(*st))]))
            .collect(),
    )
}

#[derive(Debug)]
enum ServeError {
    Bad,
    Internal(String),
}

impl From<StoreError> for ServeError {
    fn from(e: StoreError) -> Self {
        Self::Internal(e.to_string())
    }
}

#[derive(Debug)]
enum FetchError {
    Call(CallError),
    Bad(String),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Call(e) => write!(f, "{e}"),
            Self::Bad(why) => f.write_str(why),
        }
    }
}

impl From<CallError> for FetchError {
    fn from(e: CallError) -> Self {
        Self::Call(e)
    }
}

impl From<StoreError> for FetchError {
    fn from(e: StoreError) -> Self {
        Self::Bad(e.to_string())
    }
}

// ----- tasks -----

async fn accept_loop(inner: Arc<Inner>) {
    while let Some(incoming) = inner.transport.incoming().await {
        let me = inner.clone();
        inner.go(async move {
            match me.transport.admit(incoming).await {
                Ok(s) => me.register_session(s),
                Err(AdmitError::Auth(e)) => {
                    add(&me.stats.auth_refusals, 1);
                    tracing::info!(node = %me.name, "refused a connection: {e}");
                }
                Err(e) => tracing::debug!(node = %me.name, "incoming connection failed: {e}"),
            }
        });
    }
}

async fn housekeeping_loop(inner: Arc<Inner>) {
    let mut last_rotation = Instant::now();
    loop {
        tokio::time::sleep(inner.params.tick).await;
        let now = inner.now();
        let mut changed = false;
        {
            let mut store = inner.store();
            let codec = inner.codec.clone();
            let stats = &inner.stats;
            let bounce = move |eid: &ItemId, bytes: &[u8]| {
                let b = codec
                    .parse(bytes)
                    .ok()
                    .and_then(|m| codec.ttl_bounce(*eid, bytes, &m));
                if b.is_some() {
                    add(&stats.bounced, 1);
                }
                b
            };
            if let Ok(expired) = store.expire(now, 3_600_000, &bounce) {
                add(&inner.stats.expired, expired.len() as u64);
                changed |= !expired.is_empty();
            }
            if let Ok(resent) = store.resend_overdue(
                now,
                inner.params.e2e_timeout.as_millis() as u64,
                inner.params.spray_budget,
            ) {
                add(&inner.stats.resends, resent.len() as u64);
                changed |= !resent.is_empty();
            }
            let stale = now.saturating_sub(inner.params.custody_wait.as_millis() as u64);
            if let Ok(n) = store.requeue_stale_handed(stale) {
                changed |= n > 0;
            }
        }
        if changed {
            inner.queue_changed.notify_waiters();
        }
        if last_rotation.elapsed() >= inner.params.cert_rotation {
            last_rotation = Instant::now();
            if let Err(e) = inner.transport.rotate_certificate() {
                tracing::warn!(node = %inner.name, "certificate rotation failed: {e}");
            }
        }
    }
}

async fn dial_loop(inner: Arc<Inner>, peer: NodeId) {
    let mut first = true;
    loop {
        let (addr, wake, live, backoff, cap_hint) = {
            let peers = lock(&inner.peers);
            let Some(p) = peers.get(&peer) else {
                return;
            };
            (
                p.addr,
                p.dial_wake.clone(),
                p.busy(),
                p.backoff.clone(),
                p.cap_hint(),
            )
        };
        if live {
            tokio::select! {
                _ = wake.notified() => {}
                _ = tokio::time::sleep(inner.params.tick * 10) => {}
            }
            continue;
        }
        let Some(addr) = addr else {
            wake.notified().await;
            continue;
        };
        if !first {
            let delay = backoff.delay(&mut lock(&inner.rng), cap_hint);
            tracing::debug!(node = %inner.name, %peer, ?delay, "redial after backoff");
            tokio::select! {
                _ = tokio::time::sleep(delay) => {}
                _ = wake.notified() => {}
            }
            if lock(&inner.peers).get(&peer).is_some_and(Peer::busy) {
                continue;
            }
        }
        first = false;
        loop {
            let wait = lock(&inner.bucket).take(Instant::now());
            match wait {
                Ok(()) => break,
                Err(w) => tokio::time::sleep(w).await,
            }
        }
        let (link, redial) = inner.dial_plan(peer);
        // The dial gives up by itself once the peer has been silent for
        // the limit, and starts no attempt after three times it. The outer
        // limit only guards against a dial that never returns.
        let limit = inner.dial_limit(&link) * 5;
        let dial = inner.transport.dial_with(addr, peer, link, Some(redial));
        match tokio::time::timeout(limit, dial).await {
            Ok(Ok(s)) => inner.register_session(s),
            Ok(Err(e)) => {
                tracing::debug!(node = %inner.name, %peer, "dial failed: {e}");
                inner.dial_failed(peer);
            }
            Err(_) => {
                tracing::debug!(node = %inner.name, %peer, "dial timed out");
                inner.dial_failed(peer);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    /// The new session replaces the held one.
    Replace,
    /// The held one wins if it is alive: probe it first.
    Probe,
    /// The peer has the lower id and decides: wait for it.
    Defer,
}

/// `new` lost to `old` by the tie-break; keep `old` only if it answers. A
/// dead `old` (its peer restarted) is closed and `new` takes its place.
async fn probe_then_register(inner: Arc<Inner>, new: Session, old: Session) {
    let req = Request::new(op::STATUS, Value::map([(0, Value::Array(Vec::new()))]));
    let timeout = inner.probe_timeout(&old);
    let alive = tokio::select! {
        r = old.call(&req, prio::AUTH, timeout) => Some(r.is_ok()),
        // Closed by the peer meanwhile: nothing to decide.
        _ = new.closed() => None,
    };
    match alive {
        Some(true) if !old.is_closed() => {
            tracing::debug!(node = %inner.name, peer = %new.peer(), "duplicate session refused");
            new.close(close::DUPLICATE_SESSION, b"");
        }
        Some(_) => {
            tracing::debug!(node = %inner.name, peer = %new.peer(), "held session did not answer; replacing it");
            old.close(close::DUPLICATE_SESSION, b"");
            inner.register_session_after(new.clone(), true);
        }
        None => {}
    }
    inner.done_waiting(&new);
}

/// `new`, our own dial, arrived while `old`, dialled by the peer, is held.
/// The peer has the lower id and decides between them by probing `old`
/// (see [`Inner::judge`]): it closes the one it does not keep. `old` stays
/// in use meanwhile; `new` is not served.
async fn defer_to_peer(inner: Arc<Inner>, new: Session, old: Session) {
    // The peer decides after one probe: allow two.
    let wait = inner.probe_timeout(&old) * 2;
    let promote = tokio::select! {
        _ = old.closed() => true,
        _ = new.closed() => false,
        _ = tokio::time::sleep(wait) => {
            // No word from the peer: keep its session, the lower dialler's,
            // as a passed probe would.
            tracing::debug!(node = %inner.name, peer = %new.peer(), "no decision from the peer");
            false
        }
    };
    if promote {
        inner.register_session_after(new.clone(), true);
    } else {
        new.close(close::DUPLICATE_SESSION, b"");
    }
    inner.done_waiting(&new);
}

async fn watch_close(inner: Arc<Inner>, s: Session) {
    let reason = s.closed().await;
    add(&inner.stats.sessions_closed, 1);
    inner.learn_airtime(&s);
    tracing::debug!(node = %inner.name, peer = %s.peer(), "session closed: {reason}");
    let (wake, failures) = {
        let mut peers = lock(&inner.peers);
        let Some(p) = peers.get_mut(&s.peer()) else {
            return;
        };
        p.sessions.retain(|e| e.id() != s.id());
        let lived = s.established().elapsed();
        p.contacts.push_back((Instant::now(), lived));
        while p.contacts.len() > 64 {
            p.contacts.pop_front();
        }
        let failures = p
            .session_ended(lived, inner.params.stable_session)
            .then(|| p.backoff.failures());
        (p.dial_wake.clone(), failures)
    };
    if let Some(backoff) = failures {
        // No RTT: the one remembered stays.
        let row = store::PeerRow {
            srtt_ms: None,
            backoff,
        };
        let _ = inner.store().save_peer(s.peer(), row);
    }
    wake.notify_one();
    inner.queue_changed.notify_waiters();
}

async fn serve_loop(inner: Arc<Inner>, s: Session) {
    let peer = s.peer();
    while let Ok(stream) = s.accept_stream().await {
        let me = inner.clone();
        let session = s.clone();
        inner.go(async move {
            let Ok(req) = stream.read(me.params.request_timeout).await else {
                return;
            };
            if req.request.op == op::CHUNK_GET {
                me.serve_chunk_get(&session, req).await;
            } else {
                if req.request.op == op::STATUS {
                    // Status calls are small and also serve as the
                    // duplicate-session probe: answer ahead of bulk sends,
                    // or a busy live session could be taken for dead.
                    req.set_priority(prio::AUTH);
                    if !me.params.status_answer_delay.is_zero() {
                        tokio::time::sleep(me.params.status_answer_delay).await;
                    }
                }
                let resp = me.dispatch(peer, &session, &req.request);
                let _ = req.respond(&resp).await;
            }
        });
    }
}

async fn send_loop(inner: Arc<Inner>, s: Session) {
    let mut last_reclass = Instant::now();
    loop {
        if s.is_closed() || !inner.is_current(&s) {
            return;
        }
        if last_reclass.elapsed() >= inner.params.reclassify_interval {
            inner.reclassify(&s);
            last_reclass = Instant::now();
        }
        let notified = inner.queue_changed.notified();
        let mut worked = false;
        match inner.send_custody(&s).await {
            Ok(w) => worked |= w,
            Err(e) if e.is_connection_lost() => return,
            Err(e) => {
                tracing::debug!(node = %inner.name, peer = %s.peer(), "custody notice failed: {e}");
            }
        }
        match inner.offer_items(&s).await {
            Ok(w) => worked |= w,
            Err(e) if e.is_connection_lost() => return,
            Err(e) => {
                tracing::debug!(node = %inner.name, peer = %s.peer(), "offer failed: {e}");
                tokio::time::sleep(inner.params.tick * 5).await;
            }
        }
        if !worked {
            tokio::select! {
                _ = notified => {}
                _ = tokio::time::sleep(inner.params.tick) => {}
                _ = s.closed() => return,
            }
        }
    }
}

async fn pull_loop(inner: Arc<Inner>, s: Session) {
    let peer = s.peer();
    let Some(wake) = lock(&inner.peers).get(&peer).map(|p| p.pull_wake.clone()) else {
        return;
    };
    // Objects this peer said it does not hold, and when: not asked again
    // for a while.
    let mut lacks: HashMap<Root, Instant> = HashMap::new();
    loop {
        if s.is_closed() || !inner.is_current(&s) {
            return;
        }
        let notified = wake.notified();
        let work = inner.store().need_chunks_from(peer).unwrap_or_default();
        let mut stalled = work.is_empty();
        for (eid, _) in work {
            match inner.fetch_item_chunks(&s, eid, None).await {
                Ok(true) => inner.chunks_complete(eid),
                Ok(false) => stalled = true,
                Err(()) => return,
            }
        }
        if stalled {
            // Items whose chunk source has no session now: this peer may
            // hold the same objects (design §8.5 ChunkHave). Chunks are
            // checked against the manifest and the manifest against the
            // root, so any holder will do.
            let absent: Vec<ItemId> = {
                let waiting = inner
                    .store()
                    .need_chunks_elsewhere(peer)
                    .unwrap_or_default();
                let peers = lock(&inner.peers);
                waiting
                    .into_iter()
                    .filter(|(_, src)| {
                        src.is_none_or(|src| peers.get(&src).is_none_or(|p| p.live().is_none()))
                    })
                    .map(|(eid, _)| eid)
                    .collect()
            };
            for eid in absent {
                match inner.fetch_item_chunks(&s, eid, Some(&mut lacks)).await {
                    Ok(true) => {
                        add(&inner.stats.chunk_fallbacks, 1);
                        inner.chunks_complete(eid);
                    }
                    Ok(false) => {}
                    Err(()) => return,
                }
            }
        }
        if stalled {
            tokio::select! {
                _ = notified => {}
                _ = tokio::time::sleep(inner.params.tick * 5) => {}
                _ = s.closed() => return,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review F5: a peer that authenticates and then drops at once used to
    /// start its backoff over each time, so it was redialled in a tight
    /// loop. A session that does not last counts as a failure now.
    #[test]
    fn a_session_that_does_not_last_is_no_successful_contact() {
        let params = NodeParams::for_tests();
        let stable = Duration::from_secs(30);
        let mut p = Peer::new("p".into(), &params);
        for _ in 0..3 {
            p.backoff.record_failure();
        }
        // Up, then dropped after a second, three times over.
        for n in 4..=6 {
            p.session_up();
            assert_eq!(p.backoff.failures(), 0, "contact resets at once");
            assert!(p.session_ended(Duration::from_secs(1), stable));
            assert_eq!(p.backoff.failures(), n);
        }
        // A session that lasts starts the count over for good.
        p.session_up();
        assert!(!p.session_ended(Duration::from_secs(31), stable));
        assert_eq!(p.backoff.failures(), 0);
        p.session_up();
        assert!(p.session_ended(Duration::from_secs(1), stable));
        assert_eq!(p.backoff.failures(), 1);
    }

    fn loopback(name: &str) -> (std::net::UdpSocket, Arc<mm_net::SharedSecretTrust>) {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let me = PeerId::for_test_name(name);
        (
            socket,
            Arc::new(mm_net::SharedSecretTrust::new(me, [1; 32], [2; 32])),
        )
    }

    /// A session dialled over loopback, and the other end's.
    async fn session_pair() -> (Session, Session) {
        let (sa, auth_a) = loopback("a");
        let (sb, auth_b) = loopback("b");
        let addr_b = sb.local_addr().unwrap();
        let ta = Transport::new(sa, EndpointSettings::new(mm_net::ALPN), auth_a, 1).unwrap();
        let tb =
            Arc::new(Transport::new(sb, EndpointSettings::new(mm_net::ALPN), auth_b, 2).unwrap());
        let accept = tokio::spawn({
            let tb = tb.clone();
            async move { tb.admit(tb.incoming().await.unwrap()).await.unwrap() }
        });
        let dialled = ta
            .dial(
                addr_b,
                PeerId::for_test_name("b"),
                LinkClass::Lan.settings(),
            )
            .await
            .unwrap();
        (dialled, accept.await.unwrap())
    }

    /// Tester's note on #21: the old session's close, while the session
    /// that replaces it waited on the peer's decision or this node's
    /// probe, raced that session's registration, and could count a failed
    /// contact the node had caused itself.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_close_while_a_session_waits_to_replace_it_is_no_failure() {
        let (waiting, _other_end) = session_pair().await;
        let params = NodeParams::for_tests();
        let mut p = Peer::new("p".into(), &params);
        p.backoff.record_failure();
        p.session_up();
        p.pending.push(waiting.clone());
        assert!(!p.session_ended(Duration::from_secs(1), Duration::from_secs(30)));
        assert_eq!(p.backoff.failures(), 0);
        // Once it no longer waits, a short contact counts again.
        waiting.close(close::NORMAL, b"");
        assert!(p.session_ended(Duration::from_secs(1), Duration::from_secs(30)));
        assert_eq!(p.backoff.failures(), 2);
    }

    /// Tester's note on #21: the node's id must be the one its
    /// authenticator proves, or the two ends judge sessions by different
    /// orders.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_whose_id_is_not_the_proven_one_does_not_start() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, auth_b) = loopback("b");
        let config = NodeConfig::new("a", PeerId::for_test_name("a"), dir.path());
        let r = Node::start(
            config,
            socket,
            auth_b,
            Arc::new(crate::item::TestCodec),
            Arc::new(SystemClock),
            tokio_spawner(),
        );
        assert!(matches!(r, Err(NodeError::IdMismatch)), "{r:?}");
    }

    /// Tester's second look at #35: two crossed dials on a slow lossy
    /// link, where this node's dial kept starting fresh attempts after
    /// the peer's dial had come through, until both sessions closed. A
    /// dial holds its fresh attempts while a session with the peer is up.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dial_holds_fresh_attempts_while_a_session_with_the_peer_is_up() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, auth) = loopback("b");
        let config = NodeConfig::new("b", PeerId::for_test_name("b"), dir.path());
        let node = Node::start(
            config,
            socket,
            auth,
            Arc::new(crate::item::TestCodec),
            Arc::new(SystemClock),
            tokio_spawner(),
        )
        .unwrap();
        let inner = node.inner.upgrade().unwrap();
        let a = PeerId::for_test_name("a");
        let hold = inner.dial_plan(a).1.hold.expect("a hold");
        assert!(!hold.held());
        // `a` dialled; this is `b`'s end of it.
        let (_dialled, accepted) = session_pair().await;
        inner.register_session(accepted.clone());
        assert!(hold.held());
        accepted.close(close::NORMAL, b"");
        assert!(!hold.held());
        node.shutdown();
    }

    /// A session the peer dialled measures the handshake too, and the
    /// next dial expects it: on a slow link the first session is often
    /// the peer's, and without it every dial would start blind.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_session_the_peer_dialled_gives_the_next_dial_its_handshake() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, auth) = loopback("b");
        let config = NodeConfig::new("b", PeerId::for_test_name("b"), dir.path());
        let node = Node::start(
            config,
            socket,
            auth,
            Arc::new(crate::item::TestCodec),
            Arc::new(SystemClock),
            tokio_spawner(),
        )
        .unwrap();
        let inner = node.inner.upgrade().unwrap();
        let a = PeerId::for_test_name("a");
        assert_eq!(inner.dial_plan(a).1.handshake, None);
        // `a` dialled; this is `b`'s end of it.
        let (_dialled, accepted) = session_pair().await;
        assert!(!accepted.initiated_by_us());
        inner.register_session(accepted.clone());
        let stored = lock(&inner.peers).get(&a).and_then(|p| p.handshake);
        assert_eq!(stored, Some(accepted.handshake_time()));
        assert!(inner.dial_plan(a).1.handshake.is_some());
        node.shutdown();
    }

    /// Fresh attempts (see [`Inner::dial_plan`]) need a measured
    /// handshake, not a remembered round trip, and keep to an eighth of a
    /// link whose rate is known, or else of what the last session showed
    /// an attempt to take.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fresh_attempts_need_a_measured_handshake_and_keep_to_the_rate() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, auth) = loopback("a");
        let config = NodeConfig::new("a", PeerId::for_test_name("a"), dir.path());
        let node = Node::start(
            config,
            socket,
            auth,
            Arc::new(crate::item::TestCodec),
            Arc::new(SystemClock),
            tokio_spawner(),
        )
        .unwrap();
        let inner = node.inner.upgrade().unwrap();
        let b = PeerId::for_test_name("b");
        let params = inner.params.clone();
        lock(&inner.peers).insert(b, Peer::new("b".into(), &params));
        let row = store::PeerRow {
            srtt_ms: Some(3000),
            backoff: 0,
        };
        inner.store().save_peer(b, row).unwrap();
        let (_, r) = inner.dial_plan(b);
        assert_eq!(r.handshake, None, "a round trip alone starts none");
        assert_eq!(r.min_wait, params.redial_min_wait);

        let h = Duration::from_millis(3100);
        lock(&inner.peers).get_mut(&b).unwrap().handshake = Some(h);
        let (_, r) = inner.dial_plan(b);
        assert_eq!(r.handshake, Some(h));
        assert_eq!(r.min_wait, params.redial_min_wait);

        // 9 kbit/s: an attempt's two datagrams take 2.1 s.
        lock(&inner.peers).get_mut(&b).unwrap().link_rate_kbps = Some(9);
        let (_, r) = inner.dial_plan(b);
        assert_eq!(r.min_wait, Duration::from_millis(8 * 2133));

        // No rate: a session whose handshake took 2.6 s, and whose round
        // trip came down to 0.7 s as it settled, showed 1.9 s.
        let ms = Duration::from_millis;
        {
            let mut peers = lock(&inner.peers);
            let p = peers.get_mut(&b).unwrap();
            p.link_rate_kbps = None;
            for rtt in [2500, 700, 900] {
                p.learn_airtime(7, ms(2600), ms(rtt), false);
            }
        }
        let (_, r) = inner.dial_plan(b);
        assert_eq!(r.min_wait, ms(8 * 1900));
        // A rate known as well: the longer of the two.
        lock(&inner.peers).get_mut(&b).unwrap().link_rate_kbps = Some(9);
        let (_, r) = inner.dial_plan(b);
        assert_eq!(r.min_wait, ms(8 * 2133));
        // The next session's measure replaces it, smaller or not; the
        // older one, closing after it, does not come back.
        {
            let mut peers = lock(&inner.peers);
            let p = peers.get_mut(&b).unwrap();
            p.link_rate_kbps = None;
            p.learn_airtime(8, ms(300), ms(280), false);
            p.learn_airtime(7, ms(2600), ms(700), false);
        }
        let (_, r) = inner.dial_plan(b);
        assert_eq!(r.min_wait, params.redial_min_wait);
        // A handshake that lost packets teaches nothing: its time holds
        // the wait for their resending.
        lock(&inner.peers)
            .get_mut(&b)
            .unwrap()
            .learn_airtime(9, ms(5000), ms(300), true);
        let (_, r) = inner.dial_plan(b);
        assert_eq!(r.min_wait, params.redial_min_wait);
        node.shutdown();
    }
}
