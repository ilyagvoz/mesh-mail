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
    Authenticator, EndpointSettings, IncomingRequest, LinkClass, LinkSettings, NodeId, PeerId,
    Request, Response, Session, Transport,
};
use tokio::sync::Notify;

use crate::chunks::{self, Root};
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

/// A boxed future, as [`Service`] returns.
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// What the node serves beyond store-and-forward: the device operations
/// of design §8.5 (Pull, Submit, Release, ...) and any node operation the
/// node itself does not know (mesh-state sync). The node routes every
/// session of a device here, and every request it has no handler for.
pub trait Service: Send + Sync + 'static {
    /// Whether an authenticated peer is a device rather than a neighbour
    /// node. Device sessions are served by [`handle`](Self::handle) alone
    /// and never take part in routing.
    fn is_device(&self, peer: &PeerId) -> bool;

    /// Answers one request.
    fn handle(&self, peer: PeerId, request: Request) -> BoxFuture<Response>;

    /// A neighbour node's session came up (for mesh-state sync).
    fn node_session(&self, session: &Session) {
        let _ = session;
    }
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
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped => f.write_str("node is not running"),
            Self::Store(e) => write!(f, "{e}"),
            Self::Item(e) => write!(f, "{e}"),
            Self::Transport(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "{e}"),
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
    backoff: Backoff,
    credit: u64,
    dial_wake: Arc<Notify>,
    pull_wake: Arc<Notify>,
    /// Recent contact windows: when each ended and how long it lasted.
    contacts: VecDeque<(Instant, Duration)>,
    dialer: bool,
}

impl Peer {
    fn new(name: String, params: &NodeParams) -> Self {
        Self {
            name,
            addr: None,
            link_rate_kbps: None,
            sessions: Vec::new(),
            backoff: Backoff::new(params.backoff_base, params.backoff_cap),
            credit: params.max_queue_bytes,
            dial_wake: Arc::new(Notify::new()),
            pull_wake: Arc::new(Notify::new()),
            contacts: VecDeque::new(),
            dialer: false,
        }
    }

    fn live(&self) -> Option<&Session> {
        self.sessions.iter().rev().find(|s| !s.is_closed())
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
    service: Option<Arc<dyn Service>>,
    /// Wakes every sending loop: something was queued or changed state.
    queue_changed: Notify,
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
        Self::start_with(config, socket, auth, codec, clock, spawn, None)
    }

    /// As [`start`](Self::start), with a [`Service`] for device sessions
    /// and the requests the node does not serve itself.
    pub fn start_with(
        config: NodeConfig,
        socket: std::net::UdpSocket,
        auth: Arc<dyn Authenticator>,
        codec: Arc<dyn ItemCodec>,
        clock: Arc<dyn Clock>,
        spawn: Spawner,
        service: Option<Arc<dyn Service>>,
    ) -> Result<NodeHandle, NodeError> {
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
        if service.is_some() {
            // Devices reach a node that serves them on the same socket.
            endpoint.extra_alpns.push(mm_net::DEVICE_ALPN.to_vec());
        }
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
            service,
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

    /// Stores a chunked object (an attachment) locally and returns its
    /// root, for an item to reference.
    pub fn put_blob(&self, data: &[u8]) -> Result<Root, NodeError> {
        let inner = self.get()?;
        let size = inner.params.chunk_size;
        let (chunks, ids, root) = chunks::split(data, size);
        lock(&inner.store).put_blob(&root, size as u64, &ids, &chunks)?;
        Ok(root)
    }

    /// The chunk size `put_blob` splits with (Charter 27).
    pub fn chunk_size(&self) -> Result<usize, NodeError> {
        Ok(self.get()?.params.chunk_size)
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
    /// Mail this node still holds as origin, awaiting its acceptance.
    pub fn origin_copies(&self) -> Result<u64, NodeError> {
        Ok(self.get()?.store().origin_mail_count()?)
    }

    /// Queues an item this node originates (a receipt, say) as if it
    /// were submitted: filed here if addressed here, else routed.
    pub fn submit_local(&self, bytes: &[u8]) -> Result<ItemId, NodeError> {
        self.get()?.submit_local(bytes)
    }

    /// The receipts this node holds now (see [`Store::held_receipts`]).
    pub fn held_receipts(&self) -> Result<Vec<Vec<u8>>, NodeError> {
        Ok(lock(&self.get()?.store).held_receipts()?)
    }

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

    /// The link settings to dial a peer with: its class from what is
    /// remembered, the node's overrides, and its remembered RTT.
    fn dial_link(&self, peer: NodeId) -> LinkSettings {
        let row = self.store().peer(peer).unwrap_or_default();
        let rate = lock(&self.peers).get(&peer).and_then(|p| p.link_rate_kbps);
        let srtt = row.srtt_ms.map(Duration::from_millis);
        let class = LinkClass::classify(&mm_net::LinkEstimate {
            srtt,
            bw_kbps: rate,
            loss: None,
        });
        class.settings().adjusted(&self.params.link, srtt)
    }

    /// Re-classifies a session from live measurements (design §14.1) and
    /// remembers the RTT for the next dial.
    fn reclassify(&self, s: &Session) {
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
    /// The decision rests only on facts both ends share, so both make the
    /// same one however late each sees either session: of two sessions
    /// dialled by different nodes, the one dialled by the lower node id
    /// survives. Between two dialled by the same node the newer wins: that
    /// node redialled because it lost the old one (or restarted).
    ///
    /// A restarted peer with the higher id dials in the losing direction
    /// while our old session to it is dead but not yet timed out. So a new
    /// session is refused only once the old one has answered a probe.
    fn judge(&self, new: &Session, old: &Session) -> Verdict {
        let (n, o) = (self.initiator(new), self.initiator(old));
        // Same dialler: the newer wins. Different: the lower dialler wins.
        if n <= o {
            Verdict::Replace
        } else {
            Verdict::Probe
        }
    }

    /// How long a held session gets to answer a probe before it is taken
    /// for dead.
    fn probe_timeout(&self, s: &Session) -> Duration {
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
        if let Some(service) = &self.service
            && service.is_device(&peer)
        {
            self.go(device_loop(self.clone(), service.clone(), s));
            return;
        }
        let (losers, dial_wake) = {
            let mut peers = lock(&self.peers);
            let p = peers
                .entry(peer)
                .or_insert_with(|| Peer::new(peer.to_string(), &self.params));
            p.sessions.retain(|e| !e.is_closed());
            let held = p
                .sessions
                .iter()
                .find(|e| self.judge(&s, e) == Verdict::Probe)
                .cloned();
            if let Some(old) = held {
                drop(peers);
                if probed {
                    tracing::debug!(node = %self.name, %peer, "duplicate session refused");
                    s.close(close::DUPLICATE_SESSION, b"");
                } else {
                    self.go(probe_then_register(self.clone(), s, old));
                }
                return;
            }
            let losers = std::mem::take(&mut p.sessions);
            p.sessions.push(s.clone());
            p.backoff.reset();
            p.credit = self.params.max_queue_bytes;
            (losers, p.dial_wake.clone())
        };
        for l in losers {
            l.close(close::DUPLICATE_SESSION, b"");
        }
        add(&self.stats.sessions_opened, 1);
        tracing::debug!(node = %self.name, %peer, outbound = s.initiated_by_us(), "session up");
        self.reclassify(&s);
        let _ = self.store().requeue_handed_to(peer);
        self.go(serve_loop(self.clone(), s.clone()));
        self.go(watch_close(self.clone(), s.clone()));
        self.go(send_loop(self.clone(), s.clone()));
        if let Some(service) = &self.service {
            service.node_session(&s);
        }
        self.go(pull_loop(self.clone(), s));
        dial_wake.notify_one();
        self.queue_changed.notify_waiters();
    }

    fn submit_local(&self, bytes: &[u8]) -> Result<ItemId, NodeError> {
        if bytes.len() > self.params.max_envelope_bytes {
            return Err(ItemError::TooLarge.into());
        }
        let meta = self.codec.parse(bytes)?;
        let eid = self.codec.id(bytes);
        let now = self.now();
        if meta.dest == self.id {
            let filing = self.store().file(&eid, bytes, &meta, None, now)?;
            self.on_filed(eid, bytes, &meta, filing);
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

    /// After filing an item here: hand it to the codec, which files its
    /// content and returns the acceptance to route to its origin. A
    /// receipt's acceptances were applied by the filing itself, in its
    /// transaction (see [`Store::file`]); here they are only counted.
    fn on_filed(&self, eid: ItemId, bytes: &[u8], meta: &ItemMeta, filing: Filing) {
        if filing.newly {
            add(&self.stats.items_filed, 1);
        }
        add(&self.stats.accepted, filing.accepted as u64);
        if let Some(back) = self.codec.filed(eid, bytes, meta, self.id, filing.newly)
            && let Err(e) = self.submit_local(&back)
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
                let _ = self.store().release(&all, 0);
                return Err(e);
            }
        };
        if !resp.is_ok() {
            let retry = resp
                .retry_after_ms
                .unwrap_or(self.params.tick.as_millis() as u64 * 10);
            let _ = self.store().release(&all, self.now() + retry);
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
        let _ = self.store().release(&unanswered, 0);
        self.release_refused(&refused);
        // "have": it holds them already; its custody follows, and the
        // items stay handed until it does.
        let want: Vec<ItemId> = want.into_iter().filter(|e| claimed.contains(e)).collect();
        self.transfer(s, &link, &want, stream_prio).await?;
        Ok(true)
    }

    fn release_refused(&self, refused: &[(ItemId, u64)]) {
        let now = self.now();
        for (eid, st) in refused {
            let later = match *st {
                // A loop or policy: another neighbour may take it later.
                status::POLICY_REFUSED => self.params.custody_wait.as_millis() as u64,
                _ => self.params.tick.as_millis() as u64 * 20,
            };
            let _ = self.store().release(&[*eid], now + later);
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
                let _ = self.store().release(&back, 0);
                return Err(e);
            }
        };
        if !resp.is_ok() {
            let _ = self
                .store()
                .release(&ids, self.now() + self.params.tick.as_millis() as u64 * 20);
            return Ok(());
        }
        let refused = refusals(&resp.body);
        self.release_refused(&refused);
        add(
            &self.stats.items_transferred,
            ids.len().saturating_sub(refused.len()) as u64,
        );
        Ok(())
    }

    // ----- pulling chunks -----

    /// Fetches whatever is missing of `root` from the session's peer,
    /// resuming at the byte where an earlier attempt stopped. `Ok(true)`
    /// once the whole object is held.
    async fn fetch_root(&self, s: &Session, root: Root) -> Result<bool, FetchError> {
        loop {
            let info = self.store().manifest(&root)?;
            if info.is_some_and(|m| m.complete) {
                break;
            }
            let start = info.map_or(0, |m| m.have);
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
            let chunk_size = b.req_u64(1).map_err(bad)?;
            let total = b.req_u64(2).map_err(bad)?;
            if ids.is_empty() && total > start {
                return Ok(false);
            }
            add(&self.stats.manifest_pages, 1);
            self.store()
                .put_manifest_page(&root, chunk_size, total, start, &ids)
                .map_err(|e| FetchError::Bad(e.to_string()))?;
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
                Some(Ok(filing)) => self.on_filed(eid, &bytes, &meta, filing),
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
                                match self.store().requeue_acceptance(
                                    &r_id,
                                    &acc,
                                    &m,
                                    self.params.spray_budget,
                                    now,
                                    self.params.room_limit(Some(ItemKind::Receipt)),
                                )? {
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
                self.on_filed(eid, &body, &meta, Filing::default());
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
            let missing: Vec<Root> = {
                let store = self.store();
                meta.chunk_roots
                    .iter()
                    .filter(|r| !store.blob_complete(r).unwrap_or(false))
                    .copied()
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
                self.on_filed(eid, bytes, &meta, filing);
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
            let state = match self.store().lookup(&eid)? {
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
            if let Ok(expired) = store.expire(now, 3_600_000) {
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
                p.live().is_some(),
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
            tokio::select! {
                _ = tokio::time::sleep(delay) => {}
                _ = wake.notified() => {}
            }
            if lock(&inner.peers)
                .get(&peer)
                .is_some_and(|p| p.live().is_some())
            {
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
        let link = inner.dial_link(peer);
        let limit = link.idle_timeout + inner.params.auth_timeout_min.max(link.initial_rtt * 4);
        match tokio::time::timeout(limit, inner.transport.dial(addr, peer, link)).await {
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
}

/// `new` lost to `old` by the tie-break; keep `old` only if it answers. A
/// dead `old` (its peer restarted) is closed and `new` takes its place.
async fn probe_then_register(inner: Arc<Inner>, new: Session, old: Session) {
    let req = Request::new(op::STATUS, Value::map([(0, Value::Array(Vec::new()))]));
    let timeout = inner.probe_timeout(&old);
    let alive = tokio::select! {
        r = old.call(&req, prio::AUTH, timeout) => r.is_ok(),
        // Closed by the peer meanwhile: nothing to decide.
        _ = new.closed() => return,
    };
    if alive && !old.is_closed() {
        tracing::debug!(node = %inner.name, peer = %new.peer(), "duplicate session refused");
        new.close(close::DUPLICATE_SESSION, b"");
    } else {
        tracing::debug!(node = %inner.name, peer = %new.peer(), "held session did not answer; replacing it");
        old.close(close::DUPLICATE_SESSION, b"");
        inner.register_session_after(new, true);
    }
}

async fn watch_close(inner: Arc<Inner>, s: Session) {
    let reason = s.closed().await;
    add(&inner.stats.sessions_closed, 1);
    tracing::debug!(node = %inner.name, peer = %s.peer(), "session closed: {reason}");
    let wake = {
        let mut peers = lock(&inner.peers);
        let Some(p) = peers.get_mut(&s.peer()) else {
            return;
        };
        p.sessions.retain(|e| e.id() != s.id());
        p.contacts
            .push_back((Instant::now(), s.established().elapsed()));
        while p.contacts.len() > 64 {
            p.contacts.pop_front();
        }
        p.dial_wake.clone()
    };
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
            } else if !is_node_op(req.request.op)
                && let Some(service) = me.service.clone()
            {
                let resp = service.handle(peer, req.request.clone()).await;
                let _ = req.respond(&resp).await;
            } else {
                if req.request.op == op::STATUS {
                    // Status calls are small and also serve as the
                    // duplicate-session probe: answer ahead of bulk sends,
                    // or a busy live session could be taken for dead.
                    req.set_priority(prio::AUTH);
                }
                let resp = me.dispatch(peer, &session, &req.request);
                let _ = req.respond(&resp).await;
            }
        });
    }
}

/// The operations the node serves itself.
fn is_node_op(code: u64) -> bool {
    matches!(
        code,
        op::TIME_SAMPLE
            | op::OFFER
            | op::TRANSFER
            | op::CUSTODY
            | op::MANIFEST_GET
            | op::CHUNK_HAVE
            | op::CHUNK_GET
            | op::STATUS
    )
}

/// Serves one device session: every request goes to the service.
async fn device_loop(inner: Arc<Inner>, service: Arc<dyn Service>, s: Session) {
    let peer = s.peer();
    while let Ok(stream) = s.accept_stream().await {
        let service = service.clone();
        let timeout = inner.params.request_timeout;
        inner.go(async move {
            let Ok(req) = stream.read(timeout).await else {
                return;
            };
            let resp = service.handle(peer, req.request.clone()).await;
            let _ = req.respond(&resp).await;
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
    loop {
        if s.is_closed() || !inner.is_current(&s) {
            return;
        }
        let notified = wake.notified();
        let work = inner.store().need_chunks_from(peer).unwrap_or_default();
        let mut stalled = work.is_empty();
        for (eid, roots) in work {
            let mut complete = true;
            for root in roots {
                match inner.fetch_root(&s, root).await {
                    Ok(done) => complete &= done,
                    Err(FetchError::Call(e)) if e.is_connection_lost() => return,
                    Err(e) => {
                        tracing::debug!(node = %inner.name, %peer, "chunk fetch failed: {e}");
                        complete = false;
                    }
                }
            }
            if complete {
                inner.chunks_complete(eid);
            } else {
                stalled = true;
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
