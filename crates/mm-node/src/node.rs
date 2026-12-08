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

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
#[cfg(feature = "fault-hooks")]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use mm_net::auth::AuthError;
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
use crate::hook::SessionHook;
use crate::item::{ItemCodec, ItemError, ItemId, ItemKind, ItemMeta, MailboxId};
use crate::meshtime::{self, MeshTime, NONCE_LEN, TimeResponse};
use crate::params::NodeParams;
use crate::rate::{self, PeerRate};
use crate::router::StaticRouter;
use crate::store::{self, FiledEntry, Filing, Held, ItemView, Store, StoreError};
use crate::trust::{self, NodeTrust, TrustAlerts, TrustError};
use mm_admission::ids::{Kid, Oid};
use mm_admission::kit::JoinKit;
use mm_admission::object::{ObjectType, SignedObject};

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

    /// Whether the time read now may date what the node signs, sends or
    /// files (design §13.1, v1.4 row 48). Always, for a plain clock; mesh
    /// time ([`crate::MeshTime`]) only once settled, so a node whose own
    /// clock is far off never dates a statement by it before its
    /// neighbours could tell it so. While not, the node answers Offers and
    /// Transfers with BUSY, and the sender keeps the items for later.
    fn settled(&self) -> bool {
        true
    }
}

/// A boxed future, as [`Service`] returns.
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// What the node serves beyond store-and-forward: the device operations
/// of design §8.5 (Pull, Submit, Release, ...) and any node operation the
/// node itself does not know (mesh-state sync). The node routes every
/// session of a device here, and every neighbour request that neither the
/// node nor one of its [`SessionHook`]s serves.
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

    /// The node's time has settled (design v1.4 row 48): what the service
    /// held back until then may be signed and sent now. Called once, from
    /// housekeeping, the first tick the clock reports it settled.
    fn time_settled(&self) {}

    /// Whether the device `peer` may read the chunked object `root` with
    /// ChunkHave, ManifestGet and ChunkGet (ops 8, 14 and 9, design §8.5).
    /// The node serves those reads itself; one this refuses is answered
    /// "not found", as for an object the node does not hold. Asked only on
    /// a session [`Self::is_device`] accepted as a device's.
    fn may_read_blob(&self, peer: &PeerId, root: &Root) -> bool {
        let _ = (peer, root);
        false
    }
}

/// What a node holds of a chunked object a device is uploading (ChunkPut,
/// op 22): how much of the manifest, which chunks, and the bytes held of
/// each chunk still incomplete.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlobState {
    /// Chunk ids held, from index 0.
    pub manifest_have: u64,
    /// The manifest is whole and checked against the root.
    pub manifest_complete: bool,
    /// The chunk count and chunk size the manifest was begun with.
    pub count: u64,
    pub chunk_size: u64,
    /// Indexes of chunks held whole.
    pub held: Vec<u64>,
    /// Chunks still missing, with the bytes already held of each.
    pub partial: Vec<(u64, u64)>,
}

impl BlobState {
    /// Every chunk is held and checked.
    pub fn complete(&self) -> bool {
        self.manifest_complete && self.partial.is_empty()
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
    /// Features that serve their own operations on every neighbour
    /// session (discovery's op 13, say): see [`SessionHook`].
    pub hooks: Vec<Arc<dyn SessionHook>>,
    /// Static next hops per destination.
    pub routes: Vec<(NodeId, Vec<NodeId>)>,
    /// Seed for jitter and backoff.
    pub seed: u64,
    /// The node's trust store, when it admits allied nodes (`mm-admission`):
    /// open it with [`NodeTrust::open`], give its [`NodeTrust::set`] to the
    /// node's `AlliedAuthenticator`, and that authenticator's clock to
    /// [`NodeTrust::set_clock`]. With one, every session first
    /// syncs the trust set (design §9.4) and only then moves items; the
    /// node fetches missing operator chain links, alerts on what it cannot
    /// settle, and prunes what the store does not keep (rows 23 and 33).
    pub trust: Option<NodeTrust>,
    /// The node's mesh time (design §13.2). With one, the node dates
    /// everything by it in place of the clock it is started with, answers
    /// TimeSample (op 1) with it, signed when it has a signer, and samples
    /// every neighbour at session start and every
    /// [`NodeParams::time_sample_interval`]. Build it over that clock and
    /// give the same one to whatever else of the node needs the time; its
    /// [`MeshTime::admission_clock`] to the authenticator and the trust
    /// store, so certificates are judged by mesh time and its state.
    pub mesh_time: Option<Arc<MeshTime>>,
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
            hooks: Vec::new(),
            routes: Vec::new(),
            seed: Rng::from_entropy().next_u64(),
            trust: None,
            mesh_time: None,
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
    Trust(TrustError),
    /// The node runs without a trust store.
    NoTrust,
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
            Self::Trust(e) => write!(f, "{e}"),
            Self::NoTrust => f.write_str("the node has no trust store"),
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

impl From<TrustError> for NodeError {
    fn from(e: TrustError) -> Self {
        Self::Trust(e)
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
    /// Sessions whose trust sync finished and that were found allied:
    /// Ready (design §8.6).
    pub sessions_ready: u64,
    /// PutObjects batches pushed to Ready peers (design §9.4 "Eager
    /// push"), one per peer and batch.
    pub trust_pushes: u64,
    /// Times the per-host refusal bound blocked a whole host
    /// ([`NodeParams::refusals_per_minute_per_host`]).
    pub hosts_blocked: u64,
    /// Times this node answered `have` to an Offer from its delivered set
    /// and sent the acceptance it kept back toward the item's origin
    /// (design v1.4 §10.7). See [`NodeHandle::acceptances_resent`].
    pub acceptances_resent: u64,
    /// Times a session's peer went silent and mail was routed around it
    /// (see [`SILENT_KEEP_ALIVES`]).
    pub sessions_silent: u64,
    /// Times a session's peer stopped acknowledging what this node sends
    /// and mail was routed around it (see [`SILENT_KEEP_ALIVES`]). A link
    /// dead one way, toward the peer, counts here only; one dead both ways
    /// usually counts here and in `sessions_silent`.
    pub sessions_deaf: u64,
    /// Times this node answered a neighbour "busy" because a write to its
    /// store found the disk full (it kept nothing of the item; the sender
    /// offers it again).
    pub busy_disk_full: u64,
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
    sessions_ready: AtomicU64,
    trust_pushes: AtomicU64,
    acceptances_resent: AtomicU64,
    sessions_silent: AtomicU64,
    sessions_deaf: AtomicU64,
    busy_disk_full: AtomicU64,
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
            sessions_ready: g(&self.sessions_ready),
            trust_pushes: g(&self.trust_pushes),
            hosts_blocked: 0,
            acceptances_resent: g(&self.acceptances_resent),
            sessions_silent: g(&self.sessions_silent),
            sessions_deaf: g(&self.sessions_deaf),
            busy_disk_full: g(&self.busy_disk_full),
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

    /// A session the peer has confirmed is up, or waits for a decision: a
    /// running dial starts no fresh attempt (see [`Inner::dial_plan`]).
    /// One the peer dialled counts only once the peer has acknowledged
    /// this node's last sign-in frame (see [`Session::peer_confirmed`]):
    /// on a flapping link the peer may never have finished signing in on
    /// it, and gives it up only after its own sign-in times out.
    fn held(&self) -> bool {
        self.sessions
            .iter()
            .chain(&self.pending)
            .any(|s| !s.is_closed() && s.peer_confirmed())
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
    hooks: Vec<Arc<dyn SessionHook>>,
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
    trust: Option<NodeTrust>,
    /// Sessions whose trust sync is done (Ready, design §8.6), by id.
    trust_ready: Mutex<HashMap<u64, Session>>,
    /// Wakes the trust loop: ask for missing links, refresh alerts.
    trust_wake: Notify,
    /// Signalled when a session becomes Ready (its trust sync done).
    trust_ready_changed: Notify,
    /// Close codes of the latest refusals, oldest first (§8.3 logs every
    /// refusal; this keeps the last [`REFUSAL_LOG`]).
    refusal_log: Mutex<RefusalLog>,
    /// PeerRecords held back by `peer_record_pace` (§7.1, row 35 (c)):
    /// per Ready peer, the origins whose newest record it is still owed.
    record_backlog: Mutex<HashMap<NodeId, BTreeSet<Kid>>>,
    /// The relay's report (design v1.4 §10.7): the offered items it
    /// answered `have` for from its delivered set, sending the kept
    /// acceptance back toward their origin, newest last, at most
    /// [`RESENT_LOG`].
    acceptances_resent: Mutex<VecDeque<ItemId>>,
    /// Sessions mail is routed around (see [`silence_watch`]): open, but
    /// not Ready for routing while their peer is silent or deaf.
    routed_around: Mutex<HashSet<u64>>,
    /// Revocations by keys other than root keys held back by their pace
    /// (row 40 (a)): per Ready peer, the (signer, subject) groups whose
    /// deciding Revocations it is still owed.
    revocation_backlog: Mutex<HashMap<NodeId, BTreeSet<trust::RevocationGroup>>>,
    /// Trust objects an eager push did not get through to a Ready peer,
    /// other than PeerRecords and paced Revocations, which their own
    /// backlogs owe again (§9.4): per peer, in the order they were pushed.
    trust_backlog: Mutex<HashMap<NodeId, Vec<Oid>>>,
    /// Mesh time, when the node keeps it (§13.2); then also `clock`.
    time: Option<Arc<MeshTime>>,
    /// The catch-up pulls of each Ready session, by id (see
    /// [`Inner::catch_up_trust`]).
    catch_ups: Mutex<HashMap<u64, CatchUp>>,
    /// Signalled when a catch-up pull ends.
    catch_up_ended: Notify,
    #[cfg(feature = "fault-hooks")]
    faults: Faults,
    /// Each peer link's rate estimate (§14.6), loaded from the store on
    /// first use and saved on each change. A leaf lock: nothing else is
    /// locked while it is held, as the authenticator reads it while the
    /// trust set is locked.
    rates: Mutex<HashMap<NodeId, PeerRate>>,
    /// When each session last had a LinkProbe answered (op 15), by id.
    probe_answers: Mutex<HashMap<u64, Instant>>,
}

/// A peer link's rate as the dial rules see it (§8.7, §14.6).
#[derive(Clone, Copy, Debug, PartialEq)]
enum LinkRate {
    /// The operator's `link_rate_kbps`: it sets the whole link class.
    Configured(u64),
    /// R, from this node's estimate: it sets only the traffic settings.
    Estimated(f64),
    Unknown,
}

impl LinkRate {
    fn kbps(self) -> Option<f64> {
        match self {
            Self::Configured(k) => Some(k as f64),
            Self::Estimated(r) => Some(r),
            Self::Unknown => None,
        }
    }
}

/// The idle timeout a dial that knows nothing of its link gets at least,
/// whatever the node sets: the least QUIC lets the server side wait for a
/// dialler's first packets, as it knows no more of the link and starts
/// from `server_initial_rtt`. QUIC gives a handshake at least three probe
/// timeouts of silence, and its first probe timeout is three initial RTTs
/// (RFC 9002 §6.2: the RTT variation starts at half the RTT).
///
/// Only an idle timeout set shorter, as in tests, is raised: first
/// contact's class (Wan) sets 120 s, longer while `server_initial_rtt` is
/// under 13 s. Before any answer a dead link and a slow one look alike,
/// and on a 9.6 kbit/s link with 1 s each way the first answer took 5 s
/// where both ends dialled at once (each end's own Initial and its resends
/// ahead of its answer to the other): a 5 s idle timeout gave up on every
/// dial just before it. The raised value is what this end offers for the
/// whole connection: once the peer's own comes with its handshake, the
/// smaller of the two applies, which QUIC stretches to three probe
/// timeouts of the round trip it has measured.
fn first_contact_wait(server_initial_rtt: Duration) -> Duration {
    server_initial_rtt * 9
}

/// The settings for a link with smoothed RTT `srtt`, loss `loss` and rate
/// `rate` (§14.1, §8.7 (c)). A configured rate sets the whole class. An
/// estimated R below "fast" sets only what sizes traffic (windows, frames,
/// batching); the initial RTT, keep-alive and idle timeout, and so the
/// authentication and dial limits, come from the class by RTT and loss
/// alone, so nothing that ends a dial or a session reads an estimate.
fn link_settings(srtt: Option<Duration>, loss: Option<f64>, rate: LinkRate) -> LinkSettings {
    let by = |bw: Option<u64>| {
        LinkClass::classify(&mm_net::LinkEstimate {
            srtt,
            bw_kbps: bw,
            loss,
        })
    };
    match rate {
        LinkRate::Configured(k) => by(Some(k)).settings(),
        LinkRate::Estimated(r) if r < rate::FAST => {
            let timers = by(None).settings();
            let mut s = by(Some(r.floor() as u64)).settings();
            s.initial_rtt = timers.initial_rtt;
            s.keep_alive = timers.keep_alive;
            s.idle_timeout = timers.idle_timeout;
            s
        }
        _ => by(None).settings(),
    }
}

/// The catch-up pulls of one session (design §7.3, row 37): one runs at a
/// time, to its end, whoever waits for it.
#[derive(Debug, Default)]
struct CatchUp {
    /// Pulls started, the running one included.
    started: u64,
    /// The last pull that finished whole.
    done: u64,
    /// One runs now.
    running: bool,
    /// One more is wanted once it ends: a request came while it ran.
    again: bool,
}

/// How many re-sent acceptances a node remembers for its report.
const RESENT_LOG: usize = 1024;

/// At most this many owed acceptances, and as many unfiled receipts, are
/// tried in one housekeeping pass: a backlog of filings that keep failing
/// costs a bounded amount of work per tick.
const RETRY_BATCH: u32 = 64;

/// Picks the acceptance a [`NodeHandle::arm_lose_acceptance`] fault drops:
/// given a ReceiptEnvelope addressed to this node, whether it is the one.
#[cfg(feature = "fault-hooks")]
pub type LoseFilter = Arc<dyn Fn(&ItemMeta) -> bool + Send + Sync>;

/// The acceptance run's fault hooks (feature `fault-hooks`): a crash
/// between commit and receipt, and a full disk (`mm-faultdisk`, which
/// fails the stores' real writes).
#[cfg(feature = "fault-hooks")]
#[derive(Default)]
struct Faults {
    /// Crash once, after the next incoming mail item is committed and
    /// before its acceptance or custody goes out.
    crash_armed: AtomicBool,
    crash_reached: AtomicBool,
    /// The node's data directory: [`NodeHandle::set_disk_full`] makes
    /// every SQLite write under it fail with SQLITE_FULL (`mm-faultdisk`).
    data_dir: std::path::PathBuf,
    /// Lose the first acceptance addressed here that this picks, after
    /// signing custody for it, as a node whose disk was restored from an
    /// older copy would.
    lose_acceptance: Mutex<Option<LoseFilter>>,
    /// The items whose acceptance it lost (each one's `accepts`).
    acceptances_dropped: Mutex<Vec<ItemId>>,
}

/// How long one connection attempt keeps a link of `rate_kbps` busy: a
/// full-size datagram each way (a QUIC Initial and the peer's answer),
/// nothing if the rate is not known.
fn attempt_airtime(rate_kbps: Option<f64>) -> Duration {
    const BITS: f64 = 2.0 * 1200.0 * 8.0;
    rate_kbps.filter(|&r| r > 0.0).map_or(Duration::ZERO, |r| {
        Duration::from_secs_f64(BITS / r / 1000.0)
    })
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

/// Refusals [`NodeHandle::refusals`] keeps.
pub const REFUSAL_LOG: usize = 1024;

/// The close codes of a node's latest refusals, oldest first: 0x10 for a
/// peer that proved no allied identity, 0x11 to 0x13 for a known key whose
/// status forbids service (design §8.3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RefusalLog {
    /// Refusals since the node started that no longer fit: `codes[0]` is
    /// refusal number `dropped` (from 0), so a reader that saw `n` of them
    /// finds the new ones from `codes[n - dropped]`.
    pub dropped: u64,
    pub codes: VecDeque<u32>,
}

impl RefusalLog {
    fn push(&mut self, code: u32) {
        if self.codes.len() >= REFUSAL_LOG {
            self.codes.pop_front();
            self.dropped += 1;
        }
        self.codes.push_back(code);
    }

    /// Refusals since the node started.
    pub fn total(&self) -> u64 {
        self.dropped + self.codes.len() as u64
    }

    /// The codes of refusals number `from` onwards that are still kept,
    /// and how many of those asked for were dropped before.
    pub fn since(&self, from: u64) -> (u64, Vec<u32>) {
        let lost = self.dropped.saturating_sub(from);
        let skip = from.saturating_sub(self.dropped) as usize;
        (lost, self.codes.iter().skip(skip).copied().collect())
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
        // The session tie-break compares this id with the peer's proven
        // one, and the peer compares the id this node proves: were they
        // different, the two ends would judge by different orders.
        if config.id != auth.local_id() {
            return Err(NodeError::IdMismatch);
        }
        std::fs::create_dir_all(&config.data_dir).map_err(NodeError::Io)?;
        // The full-disk fault wraps SQLite's file layer: it must be in
        // place before the store opens its files.
        #[cfg(feature = "fault-hooks")]
        mm_faultdisk::install().map_err(|e| NodeError::Io(std::io::Error::other(e)))?;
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
        endpoint.refusals_per_minute = p.refusals_per_minute;
        endpoint.refusals_per_minute_per_host = p.refusals_per_minute_per_host;
        endpoint.refusal_block = p.refusal_block;
        endpoint.refusal_delay = p.refusal_delay;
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
        // With mesh time, `pt` is the system clock plus the mesh offset
        // (§13.1): the node reads that.
        let clock = match &config.mesh_time {
            Some(t) => {
                t.set_name(&config.name);
                t.set_settle_wait(config.params.time_settle_wait);
                t.clone() as Arc<dyn Clock>
            }
            None => clock,
        };
        let inner = Arc::new(Inner {
            id: config.id,
            name: config.name.clone(),
            params: config.params.clone(),
            transport,
            store: Mutex::new(store),
            codec,
            hooks: config.hooks.clone(),
            clock,
            router: Mutex::new(router),
            peers: Mutex::new(HashMap::new()),
            rng: Mutex::new(rng),
            bucket: Mutex::new(TokenBucket::new(p.retry_rate, p.retry_burst)),
            stats: Stats::default(),
            spawn,
            service,
            queue_changed: Notify::new(),
            trust: config.trust.clone(),
            trust_ready: Mutex::new(HashMap::new()),
            trust_wake: Notify::new(),
            trust_ready_changed: Notify::new(),
            refusal_log: Mutex::new(RefusalLog::default()),
            record_backlog: Mutex::new(HashMap::new()),
            acceptances_resent: Mutex::new(VecDeque::new()),
            routed_around: Mutex::new(HashSet::new()),
            revocation_backlog: Mutex::new(HashMap::new()),
            trust_backlog: Mutex::new(HashMap::new()),
            time: config.mesh_time.clone(),
            catch_ups: Mutex::new(HashMap::new()),
            catch_up_ended: Notify::new(),
            #[cfg(feature = "fault-hooks")]
            faults: Faults {
                data_dir: config.data_dir.clone(),
                ..Faults::default()
            },
            rates: Mutex::new(HashMap::new()),
            probe_answers: Mutex::new(HashMap::new()),
        });
        let handle = NodeHandle {
            inner: Arc::downgrade(&inner),
            id: config.id,
            name: config.name.clone(),
        };
        inner.go(accept_loop(inner.clone()));
        inner.go(housekeeping_loop(inner.clone()));
        if inner.trust.is_some() {
            inner.go(trust_loop(inner.clone()));
        }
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

    /// Adds a page of the manifest of `object`, which a device is
    /// uploading (ChunkPut, op 22). Its count and chunk size are the
    /// uploader's word until an item that names the root is checked
    /// against them. On a page that completes the manifest the ids are
    /// checked against the root; a mismatch discards it and is an error.
    /// Returns what is held of the manifest for `object`'s count: a page
    /// that does not start where those ids end is ignored, so `complete`
    /// says whether the ids were kept whole.
    pub fn put_manifest_page(
        &self,
        object: &ChunkRef,
        start: u64,
        ids: &[[u8; 32]],
    ) -> Result<store::ManifestInfo, NodeError> {
        self.check_chunking(object)?;
        Ok(lock(&self.get()?.store).put_manifest_page(object, start, ids)?)
    }

    /// Whether `object`'s chunking is one this node takes: a chunk size
    /// that is a power of two within its bounds, and a count within
    /// `max_message_bytes`.
    pub fn check_chunking(&self, object: &ChunkRef) -> Result<(), NodeError> {
        let params = &self.get()?.params;
        if !object.chunk_size.is_power_of_two()
            || !(params.min_chunk_size..=MAX_CHUNK_SIZE).contains(&object.chunk_size)
            || object.count == 0
            || object.count > params.max_message_bytes / object.chunk_size + 1
        {
            return Err(ItemError::Malformed("chunked object out of bounds".into()).into());
        }
        Ok(())
    }

    /// Adds a piece of chunk `index` of `root` at byte `offset` (see
    /// [`Store::put_piece`]). Returns the bytes now held of the chunk, or
    /// `None` if the piece was ignored.
    pub fn put_piece(
        &self,
        root: &Root,
        index: u64,
        offset: u64,
        data: &[u8],
        last: bool,
    ) -> Result<Option<u64>, NodeError> {
        Ok(lock(&self.get()?.store).put_piece(root, index, offset, data, last)?)
    }

    /// What is held of `root`, or `None` if nothing of it is.
    pub fn blob_state(&self, root: &Root) -> Result<Option<BlobState>, NodeError> {
        let inner = self.get()?;
        let store = lock(&inner.store);
        Ok(blob_state_in(&store, root)?)
    }

    /// What is held of `root`, whether `owner` pinned it, and whether
    /// `owner` is uploading it, read at one moment: no collection of a
    /// stale upload ([`Self::collect_stale_uploads`]) falls between the
    /// three, so a Submit that checks its attachments never sees an object
    /// still held but neither pinned nor uploaded by a mailbox whose upload
    /// was collected meanwhile.
    pub fn blob_view(
        &self,
        root: &Root,
        owner: &[u8],
    ) -> Result<(Option<BlobState>, bool, bool), NodeError> {
        let inner = self.get()?;
        let store = lock(&inner.store);
        Ok((
            blob_state_in(&store, root)?,
            store.blob_pinned(root, owner)?,
            store.uploading(root, owner)?,
        ))
    }

    /// Keeps `root` for `owner` (a mailbox), whatever items reference it:
    /// it is not garbage-collected, and the owner's devices may read it.
    pub fn pin_blob(&self, root: &Root, owner: &[u8]) -> Result<(), NodeError> {
        Ok(lock(&self.get()?.store).pin_blob(root, owner)?)
    }

    /// Whether `owner` pinned `root`.
    pub fn blob_pinned(&self, root: &Root, owner: &[u8]) -> Result<bool, NodeError> {
        Ok(lock(&self.get()?.store).blob_pinned(root, owner)?)
    }

    /// Records that the mailbox `owner` is uploading `object`, whose
    /// chunk list is whole and checked. The root is pinned for it only once
    /// it has sent the bytes of every chunk ([`Self::finish_upload`]). The
    /// upload is staged until a message names it ([`Self::claim_uploads`]):
    /// it takes room in `owner`'s `upload_quota`, all it may need held from
    /// now until it is whole, so an upload once begun can always finish;
    /// and it is collected once it has made no progress for
    /// `upload_grace`. Returns `false`, and records nothing, if a new
    /// upload does not fit in what is left of the quota
    /// ([`Self::upload_fits`]).
    pub fn begin_upload(&self, object: &ChunkRef, owner: &[u8]) -> Result<bool, NodeError> {
        let inner = self.get()?;
        let now = inner.now();
        Ok(lock(&inner.store).begin_upload(
            &object.root,
            owner,
            upload_reserve(object),
            upload_quota(&inner.params),
            now,
        )?)
    }

    /// Whether a new upload of `object` by `owner` fits in what is left of
    /// its `upload_quota` (see [`Self::begin_upload`]).
    pub fn upload_fits(&self, object: &ChunkRef, owner: &[u8]) -> Result<bool, NodeError> {
        let inner = self.get()?;
        let staged = lock(&inner.store).staged_bytes(owner)?;
        Ok(staged.saturating_add(upload_reserve(object)) <= upload_quota(&inner.params))
    }

    /// Bytes of `owner`'s `upload_quota` that its uploads no message names
    /// yet take here: what each holds, or, until it is whole, what it may
    /// need if that is more.
    pub fn staged_bytes(&self, owner: &[u8]) -> Result<u64, NodeError> {
        Ok(lock(&self.get()?.store).staged_bytes(owner)?)
    }

    /// Whether `root` is an upload of `owner`'s that no message names yet.
    pub fn upload_staged(&self, root: &Root, owner: &[u8]) -> Result<bool, NodeError> {
        Ok(lock(&self.get()?.store).upload_staged(root, owner)?)
    }

    /// A message of `owner`'s names `roots`: each must be pinned for
    /// `owner`, and from now on none is collected. Returns `false`, and
    /// changes nothing, if one is not (never uploaded whole, or collected).
    pub fn claim_uploads(&self, roots: &[Root], owner: &[u8]) -> Result<bool, NodeError> {
        Ok(lock(&self.get()?.store).claim_uploads(roots, owner)?)
    }

    /// Collects every upload that no message names and that no device of
    /// its mailbox has touched for `upload_grace`. The housekeeping loop
    /// runs this every `upload_sweep`. Returns how many were collected.
    pub fn collect_stale_uploads(&self) -> Result<usize, NodeError> {
        let inner = self.get()?;
        Ok(inner.collect_stale_uploads()?)
    }

    /// Whether `owner` is uploading `root` and has not finished.
    pub fn blob_uploading(&self, root: &Root, owner: &[u8]) -> Result<bool, NodeError> {
        Ok(lock(&self.get()?.store).uploading(root, owner)?)
    }

    /// As [`Self::put_piece`], for `owner`'s upload: a chunk counts as
    /// held for it only once its bytes came from it, even when the node
    /// holds the chunk already for another object.
    /// The bytes taken count toward `owner`'s `upload_quota`: a piece past
    /// it is refused ([`crate::store::OwnedPiece::OverQuota`]).
    pub fn put_owned_piece(
        &self,
        root: &Root,
        index: u64,
        offset: u64,
        data: &[u8],
        last: bool,
        owner: &[u8],
    ) -> Result<crate::store::OwnedPiece, NodeError> {
        let inner = self.get()?;
        let now = inner.now();
        Ok(lock(&inner.store).put_owned_piece(
            root,
            index,
            offset,
            data,
            last,
            owner,
            upload_quota(&inner.params),
            now,
        )?)
    }

    /// What `owner` has sent of `root` in its upload: as
    /// [`Self::blob_state`], but a chunk is held only if its bytes came
    /// from `owner`.
    pub fn owned_blob_state(
        &self,
        root: &Root,
        owner: &[u8],
    ) -> Result<Option<BlobState>, NodeError> {
        let inner = self.get()?;
        let store = lock(&inner.store);
        let Some(m) = store.manifest(root)? else {
            return Ok(None);
        };
        let crate::store::OwnedChunks { held, partial } = store.owned_chunks(root, owner)?;
        Ok(Some(BlobState {
            manifest_have: m.have,
            manifest_complete: m.complete,
            count: m.total,
            chunk_size: m.chunk_size,
            held,
            partial,
        }))
    }

    /// Pins `root` for `owner` once its upload is whole: the chunk list
    /// checked and every chunk's bytes sent by `owner`. Returns whether
    /// `root` is pinned for `owner` now.
    pub fn finish_upload(&self, root: &Root, owner: &[u8]) -> Result<bool, NodeError> {
        Ok(lock(&self.get()?.store).finish_upload(root, owner)?)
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

    /// The latest refusals of incoming sessions (design §8.3), at most
    /// [`REFUSAL_LOG`]: see [`RefusalLog`].
    pub fn refusals(&self) -> Result<RefusalLog, NodeError> {
        Ok(lock(&self.get()?.refusal_log).clone())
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

    /// Items in each state (see [`crate::store::Store::state_counts`]).
    pub fn state_counts(&self) -> Result<[u64; 5], NodeError> {
        Ok(lock(&self.get()?.store).state_counts()?)
    }

    pub fn queue_size(&self) -> Result<(u64, u64), NodeError> {
        Ok(lock(&self.get()?.store).queue_size()?)
    }

    /// Fault hook: crash once, after the next incoming mail item is
    /// committed here and before its acceptance or custody goes out
    /// (feature `fault-hooks`).
    #[cfg(feature = "fault-hooks")]
    pub fn arm_crash_after_commit(&self) -> Result<(), NodeError> {
        self.get()?.faults.crash_armed.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Fault hook: the armed crash point is taken back, so no later item
    /// stops the node (feature `fault-hooks`). Whether this took it back:
    /// `false` if the node had taken it already, so it has crashed or is
    /// crashing now. A crash already reached stays reached.
    #[cfg(feature = "fault-hooks")]
    pub fn disarm_crash_after_commit(&self) -> Result<bool, NodeError> {
        Ok(self.get()?.faults.crash_armed.swap(false, Ordering::SeqCst))
    }

    /// Whether the node crashed at its armed crash point.
    #[cfg(feature = "fault-hooks")]
    pub fn crash_point_reached(&self) -> Result<bool, NodeError> {
        Ok(self.get()?.faults.crash_reached.load(Ordering::SeqCst))
    }

    /// Fault hook: a full disk, or a freed one. While full, every SQLite
    /// write under the node's data directory fails with SQLITE_FULL, as
    /// on a real full disk: the node's store, and any other store kept
    /// there, such as the mail service's (feature `fault-hooks`).
    #[cfg(feature = "fault-hooks")]
    pub fn set_disk_full(&self, full: bool) -> Result<(), NodeError> {
        mm_faultdisk::set_full(&self.get()?.faults.data_dir, full)
            .map_err(|e| NodeError::Io(std::io::Error::other(e)))
    }

    /// Times the node answered busy because its store was full
    /// ([`NodeStats::busy_disk_full`]).
    #[cfg(feature = "fault-hooks")]
    pub fn busy_answers(&self) -> Result<u64, NodeError> {
        Ok(self.get()?.stats.busy_disk_full.load(Ordering::Relaxed))
    }

    /// Writes the full-disk fault refused under the node's data directory
    /// (feature `fault-hooks`).
    #[cfg(feature = "fault-hooks")]
    pub fn refused_writes(&self) -> Result<u64, NodeError> {
        Ok(mm_faultdisk::refused_writes(&self.get()?.faults.data_dir))
    }

    /// Runs SQLite's integrity check on the node's store: `Ok` if the
    /// database is sound.
    pub fn check_store(&self) -> Result<(), NodeError> {
        Ok(lock(&self.get()?.store).integrity_check()?)
    }

    /// Fault hook: the first acceptance (a ReceiptEnvelope addressed to
    /// this node) that `pick` chooses is lost on arrival: the node owes,
    /// and so signs, custody for it, and keeps nothing of it, as a node
    /// whose disk was restored from an older copy would (feature
    /// `fault-hooks`). The node otherwise stays honest: as origin it
    /// re-sends the Envelope whose acceptance it lost (design §10.5).
    #[cfg(feature = "fault-hooks")]
    pub fn arm_lose_acceptance(&self, pick: LoseFilter) -> Result<(), NodeError> {
        *lock(&self.get()?.faults.lose_acceptance) = Some(pick);
        Ok(())
    }

    /// The items whose acceptance the armed fault lost here.
    #[cfg(feature = "fault-hooks")]
    pub fn acceptances_dropped(&self) -> Result<Vec<ItemId>, NodeError> {
        Ok(lock(&self.get()?.faults.acceptances_dropped).clone())
    }

    /// The relay's report (design v1.4 §10.7): each offered item this node
    /// answered `have` for from its delivered set, sending the acceptance
    /// it kept back toward the item's origin, once per such answer, newest
    /// last (the latest 1024).
    pub fn acceptances_resent(&self) -> Result<Vec<ItemId>, NodeError> {
        Ok(lock(&self.get()?.acceptances_resent)
            .iter()
            .copied()
            .collect())
    }

    pub fn stats(&self) -> Result<NodeStats, NodeError> {
        let inner = self.get()?;
        let mut stats = inner.stats.snapshot();
        stats.hosts_blocked = inner.transport.hosts_blocked();
        Ok(stats)
    }

    /// Neighbours mail is routed through now (design §10.3): those with a
    /// live session whose peer has gone neither silent nor deaf.
    pub fn routable(&self) -> Result<Vec<NodeId>, NodeError> {
        Ok(self.get()?.ready_set().into_iter().collect())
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

    /// Dials `peer.addr` once, expecting `peer.id`, outside the
    /// neighbour's backoff: discovery's attempt at an address it is not
    /// sure of (design §7.6). On success the session is registered and
    /// `peer` becomes a neighbour at that address, as with
    /// [`Self::add_peer`]; on failure nothing is kept. True if a session
    /// with the peer is up afterwards.
    pub async fn dial_once(&self, peer: PeerAddr) -> Result<bool, NodeError> {
        let inner = self.get()?;
        if peer.id == inner.id {
            return Ok(false);
        }
        if lock(&inner.peers).get(&peer.id).is_some_and(Peer::busy) {
            return Ok(true);
        }
        let wait = lock(&inner.bucket).take(Instant::now());
        if let Err(w) = wait {
            tokio::time::sleep(w).await;
        }
        let link = inner.dial_plan(peer.id).0;
        let limit = inner.one_dial_limit(&link);
        match tokio::time::timeout(limit, inner.transport.dial(peer.addr, peer.id, link)).await {
            Ok(Ok(s)) => {
                inner.register_session(s);
                inner.add_peer(peer);
                Ok(true)
            }
            Ok(Err(e)) => {
                tracing::debug!(node = %inner.name, peer = %peer.id, "one-off dial failed: {e}");
                Ok(false)
            }
            Err(_) => Ok(false),
        }
    }

    pub fn set_route(&self, dest: NodeId, via: Vec<NodeId>) -> Result<(), NodeError> {
        let inner = self.get()?;
        lock(&inner.router).set_route(dest, via);
        inner.queue_changed.notify_waiters();
        Ok(())
    }

    /// The node's trust store.
    pub fn trust(&self) -> Result<NodeTrust, NodeError> {
        self.get()?.trust.clone().ok_or(NodeError::NoTrust)
    }

    /// What the node alerts its operators about (design v1.4 rows 23 and
    /// 33 (d)): chain links no Ready peer held, statements no fetch would
    /// settle, and kit key 9 subjects still held back.
    pub fn trust_alerts(&self) -> Result<TrustAlerts, NodeError> {
        Ok(self.trust()?.alerts())
    }

    /// Stores one of the operator's own statements (a Revocation, say):
    /// kept on disk, pushed to every Ready peer (design §9.4 "Eager
    /// push"), and acted on like one that arrived by sync. Returns the oids
    /// newly stored. An operator key's Revocation of itself is also kept
    /// aside for good, and stored and sent again whenever it would decide
    /// again after a sweep deleted it (design v1.4 row 40 (e),
    /// [`NodeTrust::insert_own`]). This is the only way in for that: no
    /// operator tool ships yet, and one that revokes its key must store the
    /// Revocation here, not through [`NodeTrust::insert`].
    pub fn insert_trust(&self, obj: SignedObject) -> Result<Vec<Oid>, NodeError> {
        let inner = self.get()?;
        let nt = inner.trust.clone().ok_or(NodeError::NoTrust)?;
        let stored = nt.insert_own(obj)?;
        inner.after_trust_store(stored.clone(), None);
        Ok(stored)
    }

    /// Fills kit keys 7 and 9 for a join kit this node exports (design
    /// §6.7, v1.4 row 33 (c)); see [`NodeTrust::export_kit`]. Fails with
    /// `mm_admission::Error::KitTooLarge` when the kit's own provenance
    /// needs more than key 7's bound.
    pub fn export_kit(&self, kit: &mut JoinKit) -> Result<(), NodeError> {
        self.trust()?
            .export_kit(kit)
            .map_err(|e| NodeError::Trust(TrustError::Admission(e)))
    }

    /// Asks for missing chain links and refreshes the alerts now, rather
    /// than at the next check.
    pub fn check_trust(&self) -> Result<(), NodeError> {
        let inner = self.get()?;
        if inner.trust.is_none() {
            return Err(NodeError::NoTrust);
        }
        inner.trust_wake.notify_one();
        Ok(())
    }

    /// Neighbours whose session finished its trust sync (Ready).
    pub fn trust_ready(&self) -> Result<Vec<NodeId>, NodeError> {
        let inner = self.get()?;
        let ready = lock(&inner.trust_ready);
        let mut v: Vec<NodeId> = ready
            .values()
            .filter(|s| !s.is_closed())
            .map(Session::peer)
            .collect();
        v.sort();
        v.dedup();
        Ok(v)
    }

    /// The rate this node states in its Hello to `peer` (§8.4 key 2,
    /// §14.6): its estimate of the rate at which it receives from the
    /// peer, if it has a current one. Takes only a leaf lock: safe to ask
    /// while the trust set is locked.
    pub fn rate_to_state(&self, peer: &NodeId) -> Option<u64> {
        self.get().ok()?.rate_to_state(peer)
    }

    /// The rate the dial rules use for `peer`, in kbit/s: the configured
    /// `link_rate_kbps`, else R of the estimate (§14.6), if any.
    pub fn link_rate(&self, peer: &NodeId) -> Result<Option<f64>, NodeError> {
        Ok(self.get()?.link_rate(*peer).kbps())
    }

    /// How long this node gives a peer to send it a whole request
    /// (`NodeParams::request_timeout`). The nodes of a mesh share their
    /// parameters, so it is the best guess of what a peer gives this one.
    pub fn request_timeout(&self) -> Result<Duration, NodeError> {
        Ok(self.get()?.params.request_timeout)
    }

    /// Closes every connection, and keeps the mesh offset in force with
    /// the system clock's reading now (design v1.4 row 48), so the next
    /// start can tell whether the clock was set back while stopped.
    pub fn shutdown(&self) {
        if let Ok(inner) = self.get() {
            inner.transport.shutdown();
            if let Some(time) = &inner.time {
                time.keep_now();
            }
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

    /// See [`NodeHandle::collect_stale_uploads`].
    fn collect_stale_uploads(&self) -> Result<usize, crate::store::StoreError> {
        let before = self
            .now()
            .saturating_sub(self.params.upload_grace.as_millis() as u64);
        let n = self.store().collect_uploads(before)?;
        if n > 0 {
            tracing::info!(node = %self.name, "collected {n} uploads no message names");
        }
        Ok(n)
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
        // Loaded now, so the first Hello to the peer states it.
        self.with_rate(peer.id, |_| ((), false));
        if start_dialer {
            self.go(dial_loop(self.clone(), peer.id));
        }
    }

    /// The peers to route through now (design §10.3): those with an open
    /// session whose peer has gone neither silent nor deaf.
    fn ready_set(&self) -> HashSet<NodeId> {
        let around = lock(&self.routed_around);
        lock(&self.peers)
            .iter()
            .filter(|(_, p)| p.live().is_some_and(|s| !around.contains(&s.id())))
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
    /// Only a session the peer has confirmed counts (see [`Peer::held`]):
    /// one whose sign-in the peer may still give up holds nothing back.
    ///
    /// A dial that knows nothing of its link (no remembered RTT, no
    /// configured rate) gets an idle timeout of at least
    /// [`first_contact_wait`], however short one is set: see there.
    fn dial_plan(self: &Arc<Self>, peer: NodeId) -> (LinkSettings, Redial) {
        let row = self.store().peer(peer).unwrap_or_default();
        let (handshake, learned) = lock(&self.peers)
            .get(&peer)
            .map_or((None, Duration::ZERO), |p| {
                (p.handshake, p.airtime.map_or(Duration::ZERO, |(_, a)| a))
            });
        let rate = self.link_rate(peer);
        // An estimate of "fast" changes nothing in §8.7 (§14.6): the dial
        // rules then stay as before row 44.
        let r = match rate {
            LinkRate::Estimated(r) if r >= rate::FAST => None,
            _ => rate.kbps(),
        };
        let srtt = row.srtt_ms.map(Duration::from_millis);
        let mut link = link_settings(srtt, None, rate).adjusted(&self.params.link, srtt);
        if srtt.is_none() && !matches!(rate, LinkRate::Configured(_)) {
            link.idle_timeout = link
                .idle_timeout
                .max(first_contact_wait(self.params.server_initial_rtt));
        }
        let expected = handshake.map(|h| h.max(link.initial_rtt));
        // §8.7 (b): the handshake expected is the last one measured with
        // the peer, else three remembered round trips.
        let h = handshake.or(srtt.map(|t| t * 3));
        let redial = Redial {
            handshake: expected,
            // §8.7 (a): an eighth of the link at most, but never further
            // apart than the longest wait between attempts.
            min_wait: self
                .params
                .redial_min_wait
                .max((attempt_airtime(r).max(learned) * 8).min(self.params.redial_max_wait)),
            max_wait: self.params.redial_max_wait,
            stuck_after: r
                .zip(h)
                .and_then(|(r, h)| rate::stuck_after(r, h, rate::SIGN_IN_BYTES)),
            give_up: self.dial_limit(&link),
            hold: Some(Hold::new({
                let inner = Arc::downgrade(self);
                move || {
                    inner
                        .upgrade()
                        .is_some_and(|i| lock(&i.peers).get(&peer).is_some_and(Peer::held))
                }
            })),
        };
        (link, redial)
    }

    /// How long a dial may go without an answer from the peer before it
    /// counts as failed: the idle timeout plus the authentication timeout.
    fn dial_limit(&self, link: &LinkSettings) -> Duration {
        link.idle_timeout
            + mm_net::auth::auth_timeout(self.params.auth_timeout_min, link.initial_rtt)
    }

    /// How long a dial without fresh attempts may take in all: its
    /// handshake within [`Self::dial_limit`]'s idle timeout, then a sign-in
    /// that waits the authentication timeout and a round trip on top, at
    /// most as long again (see [`mm_net::Transport::dial_with`]).
    fn one_dial_limit(&self, link: &LinkSettings) -> Duration {
        self.dial_limit(link)
            + mm_net::auth::auth_timeout(self.params.auth_timeout_min, link.initial_rtt)
    }

    /// See [`Peer::learn_airtime`].
    fn learn_airtime(&self, s: &Session) {
        if let Some(p) = lock(&self.peers).get_mut(&s.peer()) {
            p.learn_airtime(s.id(), s.handshake_time(), s.rtt(), s.handshake_lost());
        }
    }

    /// Re-classifies a session from live measurements (design §14.1) and
    /// remembers the RTT for the next dial. A settled session (Ready, and
    /// up two keep-alive intervals) also sets the path floor of the rate
    /// estimate, and shows whether the path changed (§14.6).
    fn reclassify(&self, s: &Session) {
        self.learn_airtime(s);
        let est = s.estimate();
        let backoff = lock(&self.peers)
            .get(&s.peer())
            .map_or(0, |p| p.backoff.failures());
        // The congestion window says little about a capped link's rate
        // (§14.6): the class takes the configured rate, else R.
        let link = link_settings(est.srtt, est.loss, self.link_rate(s.peer()))
            .adjusted(&self.params.link, None);
        s.set_link(link);
        if self.is_ready(s) && s.established().elapsed() >= link.keep_alive * 2 {
            let now = self.now();
            let t = self.params.rate_timers();
            let min_rtt = s.min_rtt();
            if self.with_rate(s.peer(), |r| (r.on_settled(s.id(), min_rtt, now, &t), true)) {
                tracing::debug!(node = %self.name, peer = %s.peer(), ?min_rtt, "path changed: rate estimate stale");
            }
        }
        let srtt_ms = est.srtt.map(|d| d.as_millis() as u64);
        let _ = self
            .store()
            .save_peer(s.peer(), store::PeerRow { srtt_ms, backoff });
    }

    /// Whether a session is Ready (§8.6): its trust sync done, or, with
    /// no trust store, registered.
    fn is_ready(&self, s: &Session) -> bool {
        if self.trust.is_some() {
            lock(&self.trust_ready).contains_key(&s.id())
        } else {
            self.is_current(s)
        }
    }

    /// Runs `f` on the peer's rate record, loaded from the store on first
    /// use; saves the record when `f` returns true with its result.
    fn with_rate<T>(&self, peer: NodeId, f: impl FnOnce(&mut PeerRate) -> (T, bool)) -> T {
        let loaded = (!lock(&self.rates).contains_key(&peer))
            .then(|| self.store().peer_rate(peer).unwrap_or_default());
        let (out, save) = {
            let mut rates = lock(&self.rates);
            let r = rates
                .entry(peer)
                .or_insert_with(|| loaded.unwrap_or_default());
            let (out, save) = f(r);
            (out, save.then(|| r.clone()))
        };
        if let Some(r) = save
            && let Err(e) = self.store().save_peer_rate(peer, &r)
        {
            tracing::warn!(node = %self.name, %peer, "saving the rate estimate: {e}");
        }
        out
    }

    /// The peer link's rate for the dial rules: the operator's, else R.
    fn link_rate(&self, peer: NodeId) -> LinkRate {
        let configured = lock(&self.peers).get(&peer).and_then(|p| p.link_rate_kbps);
        if let Some(k) = configured {
            return LinkRate::Configured(k);
        }
        let now = self.now();
        let t = self.params.rate_timers();
        self.with_rate(peer, |r| (r.r(now, &t), false))
            .map_or(LinkRate::Unknown, LinkRate::Estimated)
    }

    /// A session became the peer's current one: its answers are timed
    /// from now on, the rate the peer stated is kept, and a session this
    /// node dialled shows whether the peer's host changed (§14.6).
    fn watch_rate(self: &Arc<Self>, s: &Session) {
        let peer = s.peer();
        let now = self.now();
        let weak = Arc::downgrade(self);
        s.time_answers(Arc::new(move |s: &Session| {
            if let Some(inner) = weak.upgrade() {
                inner.on_rate_samples(s);
            }
        }));
        let stated = s.stated_kbps();
        let host = s
            .initiated_by_us()
            .then(|| mm_net::session::host_of(s.remote_address().ip()).to_string());
        let changed = self.with_rate(peer, |r| {
            r.on_stated(stated, now);
            (host.is_some_and(|h| r.on_dialled(h)), true)
        });
        if changed {
            tracing::debug!(node = %self.name, %peer, "peer reached at another host: rate estimate stale");
        }
    }

    fn on_rate_samples(&self, s: &Session) {
        let samples = s.rate_samples();
        let now = self.now();
        let t = self.params.rate_timers();
        let r = self.with_rate(s.peer(), |r| {
            r.on_samples(s.id(), &samples, now, &t);
            (r.r(now, &t), true)
        });
        tracing::debug!(node = %self.name, peer = %s.peer(), ?samples, ?r, "link rate");
    }

    /// The rate this node states in its Hello to `peer` (§8.4 key 2): its
    /// own estimate of the rate at which it receives from the peer. Reads
    /// only what is loaded, never the store.
    fn rate_to_state(&self, peer: &NodeId) -> Option<u64> {
        let now = self.now();
        let t = self.params.rate_timers();
        lock(&self.rates).get(peer)?.to_state(now, &t)
    }

    /// Serves a LinkProbe (op 15, §8.5): `size` zero bytes, at most one
    /// per session per `probe_answer_gap`.
    fn on_link_probe(&self, s: &Session, body: &Value) -> Result<Response, ServeError> {
        let size = body.get(0).and_then(Value::as_u64).ok_or(ServeError::Bad)?;
        if size > mm_net::rate::MAX_PROBE {
            return Ok(Response::error(status::TOO_LARGE));
        }
        let now = Instant::now();
        {
            let mut answered = lock(&self.probe_answers);
            if let Some(at) = answered.get(&s.id()) {
                let since = now.duration_since(*at);
                if since < self.params.probe_answer_gap {
                    let wait = self.params.probe_answer_gap - since;
                    return Ok(Response {
                        status: status::RATE_LIMITED,
                        body: Value::Null,
                        retry_after_ms: Some(wait.as_millis() as u64),
                    });
                }
            }
            answered.insert(s.id(), now);
        }
        Ok(Response::ok(Value::map([(
            0,
            Value::bytes(vec![0u8; size as usize]),
        )])))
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
        // Past its junk budget: refused for 10 min (§9.4, row 35 (f)).
        if self.trust.as_ref().is_some_and(|nt| nt.cut_off(&kid(peer))) {
            tracing::debug!(node = %self.name, %peer, "peer cut off for junk: refused");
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
        self.watch_rate(&s);
        self.reclassify(&s);
        let _ = self.store().requeue_handed_to(peer);
        if self.trust.is_none() {
            self.hooks_up(&s);
            self.time_up(&s);
        }
        self.go(serve_loop(self.clone(), s.clone()));
        self.go(watch_close(self.clone(), s.clone()));
        if self.trust.is_some() {
            // Syncing (design §8.6): no items move until the trust set is
            // exchanged, so a revocation always arrives before data. The
            // service's mesh-state push waits for it too.
            self.go(sync_then_flow(self.clone(), s));
        } else {
            self.start_flow(s);
        }
        dial_wake.notify_one();
        self.queue_changed.notify_waiters();
    }

    /// Tells the session hooks (discovery, §7.3) of a node session: with a
    /// trust store only once it is Ready, since a key offered before the
    /// trust sync could reach a node whose revocation the sync was about to
    /// bring; and before the session serves a hooked op, so a hook hears of
    /// a session before it answers on it.
    fn hooks_up(&self, s: &Session) {
        for h in &self.hooks {
            h.session_up(s);
        }
    }

    /// Starts sampling the neighbour's clock (§13.2), on a Ready session
    /// of a node that keeps mesh time.
    fn time_up(self: &Arc<Self>, s: &Session) {
        if let Some(t) = &self.time
            && self.params.time_sampling
        {
            self.go(time_loop(self.clone(), s.clone(), t.clone()));
        }
    }

    /// Starts what moves over a node session: the send and pull loops and
    /// the service's mesh-state push. With a trust store, only once the
    /// session is Ready.
    fn start_flow(self: &Arc<Self>, s: Session) {
        self.go(link_probe(self.clone(), s.clone()));
        self.go(silence_watch(self.clone(), s.clone()));
        self.go(send_loop(self.clone(), s.clone()));
        if let Some(service) = &self.service {
            service.node_session(&s);
        }
        self.go(pull_loop(self.clone(), s));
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
            self.on_filed(eid, bytes, &meta, filing);
        } else {
            let deadline = (meta.kind == ItemKind::Mail)
                .then(|| now + self.params.e2e_timeout.as_millis() as u64);
            let new = self.store().insert_origin(
                &eid,
                bytes,
                &meta,
                self.params.spray_budget,
                deadline,
                now,
            )?;
            if new {
                tracing::debug!(node = %self.name, item = %eid, kind = ?meta.kind, dest = %meta.dest, "queued as origin");
            }
            self.queue_changed.notify_waiters();
        }
        Ok(eid)
    }

    /// After filing an item here: hand it to the codec, which files its
    /// content and returns the acceptance to route to its origin. A
    /// receipt's acceptances were applied by the filing itself, in its
    /// transaction (see [`Store::file`]); here they are only counted.
    ///
    /// What is owed for the item (mail's acceptance, a receipt's filing in
    /// the codec) was noted by the filing in its transaction, and is
    /// cleared only once it is done: when the codec cannot file the content
    /// yet, the note stays and housekeeping hands the item over again.
    fn on_filed(&self, eid: ItemId, bytes: &[u8], meta: &ItemMeta, filing: Filing) {
        if filing.newly {
            add(&self.stats.items_filed, 1);
        }
        add(&self.stats.accepted, filing.accepted as u64);
        if filing.accepted > 0 {
            tracing::debug!(node = %self.name, item = %eid, accepts = ?meta.accepts, "acceptance filed: origin copy ended");
        }
        let back = match self.codec.filed(eid, bytes, meta, self.id, filing.newly) {
            Ok(Some(back)) => back,
            Ok(None) => return self.nothing_owed(&eid, meta.kind),
            // Not filed yet (a failed write, or mesh time not settled, row
            // 48): what is owed stays noted, and housekeeping files it
            // again, rather than the origin waiting out its e2e timeout
            // or a receipt being lost.
            Err(e) => {
                tracing::debug!(node = %self.name, item = %eid, kind = ?meta.kind, "{e}: kept to try again");
                return self.owed_tried(&eid);
            }
        };
        #[cfg(feature = "fault-hooks")]
        if filing.newly
            && meta.kind == ItemKind::Mail
            && meta.origin != self.id
            && self.faults.crash_armed.swap(false, Ordering::SeqCst)
        {
            // The crash point: both stores have committed the mail, and
            // nothing has queued or sent its acceptance or custody. The
            // node stops talking at once; the run restarts it, and the
            // restarted node sends the acceptance the filing noted unsent.
            self.faults.crash_reached.store(true, Ordering::SeqCst);
            self.transport.shutdown();
            tracing::warn!(node = %self.name, "crash point reached: stopping");
            return;
        }
        match self.submit_local(&back) {
            Ok(_) => self.nothing_owed(&eid, meta.kind),
            // Not lost: it stays noted unsent, so housekeeping tries again,
            // and on_offer re-issues it when the origin re-sends.
            Err(e) => {
                tracing::warn!(node = %self.name, "cannot queue acceptance: {e}");
                self.owed_tried(&eid);
            }
        }
    }

    /// What is owed for item `eid` was tried now and is still owed: the
    /// next try waits ten ticks, so an item whose filing keeps failing
    /// costs one try per ten ticks, not one per tick.
    fn owed_tried(&self, eid: &ItemId) {
        let now = self.now();
        let done = self.store().owed_tried(eid, now);
        if let Err(e) = done {
            tracing::warn!(node = %self.name, "cannot note a try: {e}");
        }
    }

    /// Nothing more is owed for item `eid` filed here: its acceptance is
    /// queued (or it has none), or the codec has filed the receipt.
    fn nothing_owed(&self, eid: &ItemId, kind: ItemKind) {
        match kind {
            ItemKind::Mail => self.acceptance_queued(eid),
            ItemKind::Receipt => {
                let done = self.store().receipt_filed(eid);
                if let Err(e) = done {
                    tracing::warn!(node = %self.name, "cannot note a receipt filed: {e}");
                }
            }
        }
    }

    fn acceptance_queued(&self, eid: &ItemId) {
        let done = self.store().acceptance_queued(eid);
        if let Err(e) = done {
            tracing::warn!(node = %self.name, "cannot note an acceptance queued: {e}");
        }
    }

    /// Queues the acceptance of mail filed here that the filing noted
    /// unsent and nothing has queued since: the node stopped between the
    /// filing's commit and the queuing, or the queuing failed. Design §18.1:
    /// what was committed and not sent is sent from the database. A filing
    /// younger than ten ticks is still in hand and is left alone.
    ///
    /// The same for receipts filed here whose content the codec has not
    /// filed. Each pass tries at most [`RETRY_BATCH`] of each, oldest
    /// first, and one that fails waits ten ticks again.
    fn send_unsent_acceptances(&self, now: u64) {
        let before = now.saturating_sub((self.params.tick * 10).as_millis() as u64);
        let unsent = self.store().unsent_acceptances(before, now, RETRY_BATCH);
        let unsent = match unsent {
            Ok(u) => u,
            Err(e) => {
                tracing::warn!(node = %self.name, "cannot read unsent acceptances: {e}");
                return;
            }
        };
        for eid in unsent {
            let body = self.store().filed_body(&eid);
            match body.map(|b| b.map(|b| (self.codec.parse(&b), b))) {
                Ok(Some((Ok(meta), body))) if meta.ttl_ms > now => {
                    self.on_filed(eid, &body, &meta, Filing::default());
                }
                // Expired (its origin has given up on it), or not an item
                // this node reads: nothing to send.
                Ok(Some(_) | None) => self.acceptance_queued(&eid),
                Err(e) => tracing::warn!(node = %self.name, "cannot read a filed item: {e}"),
            }
        }
        // The same for receipts filed here whose content the codec did not
        // file: they are kept with their bytes until it has.
        let unfiled = self.store().unfiled_receipts(before, now, RETRY_BATCH);
        let unfiled = match unfiled {
            Ok(u) => u,
            Err(e) => {
                tracing::warn!(node = %self.name, "cannot read unfiled receipts: {e}");
                return;
            }
        };
        for (eid, bytes) in unfiled {
            match self.codec.parse(&bytes) {
                Ok(meta) => self.on_filed(eid, &bytes, &meta, Filing::default()),
                // Not an item this node reads any more: nothing to file.
                Err(_) => self.nothing_owed(&eid, ItemKind::Receipt),
            }
        }
    }

    /// The node has crashed at its crash point and does no more work.
    fn crashed(&self) -> bool {
        #[cfg(feature = "fault-hooks")]
        {
            self.faults.crash_reached.load(Ordering::SeqCst)
        }
        #[cfg(not(feature = "fault-hooks"))]
        {
            false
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
        let delay = if s.link().class == mm_net::link::LinkClass::Severe {
            self.params.custody_batch_delay_severe
        } else {
            self.params.custody_batch_delay
        };
        let delay = delay.as_millis() as u64;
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
                tracing::debug!(node = %self.name, %peer, items = ?all, "offer got no answer: {e}");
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
        tracing::debug!(node = %self.name, %peer, items = ?all, want = want.len(), have = have.len(), refused = refused.len(), "offer answered");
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
            // Where this count's pages stopped: fetches for items that
            // state another count of this root keep their own pages, and
            // those that state another size share these (design §11.6).
            let start = self.store().manifest_progress(&root, object.count)?;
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
                Some(Ok(filing)) => self.on_filed(eid, &bytes, &meta, filing),
                Some(Err(e)) => tracing::warn!(node = %self.name, "filing failed: {e}"),
                None => {}
            }
        } else {
            let _ = self.store().chunks_arrived(&eid, now);
        }
        self.queue_changed.notify_waiters();
    }

    /// Notes an acceptance sent back from the delivered set, for the
    /// relay's report.
    fn note_resent(&self, eid: ItemId) {
        add(&self.stats.acceptances_resent, 1);
        let mut log = lock(&self.acceptances_resent);
        if log.len() >= RESENT_LOG {
            log.pop_front();
        }
        log.push_back(eid);
    }

    /// The lose-acceptance fault: whether to lose this acceptance, which
    /// is addressed here. Fires once.
    #[cfg(feature = "fault-hooks")]
    fn lose_this(&self, meta: &ItemMeta) -> bool {
        let mut armed = lock(&self.faults.lose_acceptance);
        if !armed.as_ref().is_some_and(|pick| pick(meta)) {
            return false;
        }
        *armed = None;
        lock(&self.faults.acceptances_dropped).extend(meta.accepts.iter().copied());
        tracing::warn!(node = %self.name, accepts = ?meta.accepts, "fault: losing an acceptance after signing custody");
        true
    }

    // ----- serving a neighbour's requests -----

    fn dispatch(&self, peer: NodeId, s: &Session, req: &Request) -> Response {
        // Design v1.4 row 48: an item taken now would be filed, or its
        // acceptance signed, before the node's time is settled; the
        // sender keeps it and offers it again.
        if matches!(req.op, op::OFFER | op::TRANSFER) && !self.clock.settled() {
            return Response::busy(1_000);
        }
        let result = match req.op {
            op::TIME_SAMPLE => self.on_time_sample(&req.body),
            op::OFFER => self.on_offer(peer, &req.body),
            op::TRANSFER => self.on_transfer(peer, &req.body),
            op::CUSTODY => self.on_custody(peer, &req.body),
            op::MANIFEST_GET => self.on_manifest_get(s, &req.body),
            op::CHUNK_HAVE => self.on_chunk_have(&req.body),
            op::STATUS => self.on_status(&req.body),
            op::LINK_PROBE => self.on_link_probe(s, &req.body),
            _ => return self.serve_hook(peer, req),
        };
        result.unwrap_or_else(|e| match e {
            ServeError::Bad => Response::error(status::BAD_REQUEST),
            // Nothing of the failed write was kept: the sender keeps its
            // copy and offers it again once the disk has room.
            ServeError::Full(why) => {
                add(&self.stats.busy_disk_full, 1);
                tracing::warn!(node = %self.name, "store full, answering busy: {why}");
                Response::busy(1_000)
            }
            ServeError::Internal(why) => {
                tracing::warn!(node = %self.name, "request failed: {why}");
                Response::error(status::INTERNAL)
            }
        })
    }

    /// A request for an operation the node does not serve itself.
    /// TimeSample (op 1, §13.2): `{0: nonce bstr(16)}`, answered with a
    /// TimeResponse.
    fn on_time_sample(&self, body: &Value) -> Result<Response, ServeError> {
        let nonce: [u8; NONCE_LEN] = body
            .get(0)
            .and_then(Value::as_bytes)
            .and_then(|b| b.try_into().ok())
            .ok_or(ServeError::Bad)?;
        let answer = match &self.time {
            Some(t) => t.respond(nonce),
            None => meshtime::plain_response(self.clock.as_ref(), nonce),
        };
        Ok(Response::ok(answer.to_value()))
    }

    fn serve_hook(&self, peer: NodeId, req: &Request) -> Response {
        match self.hook_for(req.op) {
            Some(h) => h.serve(peer, req),
            None => Response::error(status::UNKNOWN_OP),
        }
    }

    /// Whether `op` goes to a session hook: one a hook lists and the node
    /// does not serve itself. Such ops wait for the trust sync; the node's
    /// own trust ops must not, or the sync would wait on itself.
    fn is_hooked(&self, op: u64) -> bool {
        !is_node_op(op) && !trust::is_trust_op(op) && self.hook_for(op).is_some()
    }

    /// The first hook that lists `op`, if any. Hook ops are claimed (see
    /// [`Self::claims`]), so a node with a client service still serves them.
    fn hook_for(&self, op: u64) -> Option<&Arc<dyn SessionHook>> {
        self.hooks.iter().find(|h| h.ops().contains(&op))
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
                                    Some(new) => {
                                        tracing::debug!(node = %self.name, %peer, item = %eid, acceptance = %r_id, new, "re-offered item delivered: kept acceptance sent back");
                                        requeued |= new;
                                        self.note_resent(eid);
                                    }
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
            if self.crashed() {
                return Err(ServeError::Internal("crashed".into()));
            }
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
                tracing::debug!(node = %self.name, %peer, item = %eid, accepts = ?meta.accepts, "relaying an acceptance: delivery noted");
            }
            #[cfg(feature = "fault-hooks")]
            if meta.kind == ItemKind::Receipt && meta.dest == self.id && self.lose_this(&meta) {
                // Custody is owed, so signed, and nothing else is kept.
                self.store().owe_custody(peer, &[eid], now)?;
                accepted.push(eid);
                continue;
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
        if out.awaiting > 0 {
            tracing::debug!(node = %self.name, %peer, items = ?eids, awaiting = out.awaiting, "custody received: origin copies await acceptance");
        }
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

    /// A device's ChunkHave, ManifestGet or ChunkGet: served as for a
    /// neighbour if the service lets this device read the object, else
    /// "not found", as for an object not held, so a device learns nothing
    /// of objects that are not its own.
    async fn serve_device_read(&self, s: &Session, service: &dyn Service, req: IncomingRequest) {
        let root = req.request.body.req_array_n::<32>(0);
        let allowed = match &root {
            Ok(root) => service.may_read_blob(&s.peer(), root),
            Err(_) => {
                let _ = req.respond(&Response::error(status::BAD_REQUEST)).await;
                return;
            }
        };
        if !allowed {
            let _ = req.respond(&Response::error(status::NOT_FOUND)).await;
            return;
        }
        if req.request.op == op::CHUNK_GET {
            // A device asks for a batch at a time: at most this many
            // chunks, each once, so one request cannot hold the store.
            let want = req.request.body.get(1).and_then(Value::as_array);
            let bounded = want.is_some_and(|w| {
                let mut seen = HashSet::new();
                w.len() <= DEVICE_CHUNK_GET_MAX
                    && w.iter()
                        .all(|e| seen.insert(e.get(0).and_then(Value::as_u64)))
            });
            if !bounded {
                let _ = req.respond(&Response::error(status::BAD_REQUEST)).await;
                return;
            }
            self.serve_chunk_get(s, req).await;
            return;
        }
        let result = if req.request.op == op::MANIFEST_GET {
            self.on_manifest_get(s, &req.request.body)
        } else {
            self.on_chunk_have(&req.request.body)
        };
        let resp = result.unwrap_or_else(|e| match e {
            ServeError::Bad => Response::error(status::BAD_REQUEST),
            ServeError::Full(why) => {
                tracing::warn!(node = %self.name, "device read: store full: {why}");
                Response::busy(1_000)
            }
            ServeError::Internal(why) => {
                tracing::warn!(node = %self.name, "device read failed: {why}");
                Response::error(status::INTERNAL)
            }
        });
        let _ = req.respond(&resp).await;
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
        // Key 2, when given, asks for smaller pieces: a device on a slow
        // or broken link loses less to a cut.
        let wanted = body.get(2).and_then(Value::as_u64).unwrap_or(u64::MAX);
        let piece = (s.link().piece_size() as u64).min(wanted).max(1024);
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
    /// A store write found the disk full.
    Full(String),
    Internal(String),
}

impl From<StoreError> for ServeError {
    fn from(e: StoreError) -> Self {
        if e.disk_full() {
            Self::Full(e.to_string())
        } else {
            Self::Internal(e.to_string())
        }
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

// ----- the trust store (design §6.8, §9; v1.4 rows 23 and 33) -----

/// Why a trust sync with a peer did not finish.
#[derive(Debug)]
enum SyncError {
    Call(CallError),
    /// The peer answered something other than a StateDelta page.
    Refused(u64),
    /// A page said there was more without moving past the last one.
    Stalled,
    /// The sync passed `trust_sync_max_pages`.
    TooLong,
    /// The peer passed its `peer_junk_budget` (§9.4, row 35 (f)).
    Junk,
    /// This node's own store failed: the bookmark stays before the page.
    Store(TrustError),
}

impl SyncError {
    /// Whether the peer broke the sync's rules (§9.2, §9.4): its session
    /// is closed, not retried, and never becomes Ready.
    fn by_peer(&self) -> bool {
        matches!(self, Self::Stalled | Self::TooLong | Self::Junk)
    }
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Call(e) => write!(f, "{e}"),
            Self::Refused(st) => write!(f, "StateDelta answered status {st}"),
            Self::Stalled => f.write_str("StateDelta page said more without moving on"),
            Self::TooLong => f.write_str("trust sync passed its page limit"),
            Self::Junk => f.write_str("peer passed its junk budget"),
            Self::Store(e) => write!(f, "{e}"),
        }
    }
}

fn kid(peer: NodeId) -> Kid {
    Kid(peer.0)
}

/// Whether `s` runs on a C or S link, where `peer_record_pace` is one
/// record per 5 min (§7.1, row 35 (c)).
fn slow_link(s: &Session) -> bool {
    matches!(s.link().class, LinkClass::Constrained | LinkClass::Severe)
}

impl Inner {
    /// Pulls the peer's log with StateDelta (op 2) from the bookmark kept
    /// for it until `more` is false (design §9.2, §9.4 step 1), adding the
    /// oid of every object its pages carried, new or already held, to
    /// `served`.
    /// Acts on each page's newly stored objects at once
    /// ([`Self::after_trust_store`]), before the bookmark moves past them,
    /// so a later page that fails loses nothing. A page that says `more`
    /// must move past the last one, and a sync pulls at most
    /// `trust_sync_max_pages` pages, so a peer cannot keep a session
    /// Syncing for ever. When this node's own store fails, the bookmark
    /// stays before the page: an object waiting for its signer is kept in
    /// memory only until it is written, so the page is pulled again.
    async fn pull_trust(
        self: &Arc<Self>,
        nt: &NodeTrust,
        s: &Session,
        served: &mut Vec<Oid>,
    ) -> Result<(), SyncError> {
        let from = kid(s.peer());
        let mut since = nt.bookmark(&from);
        for _ in 0..self.params.trust_sync_max_pages {
            let req = trust::delta_request(since, trust::class::ALL, self.params.trust_page_bytes);
            let resp = s
                .call(&req, prio::AUTH, self.params.request_timeout)
                .await
                .map_err(SyncError::Call)?;
            if !resp.is_ok() {
                return Err(SyncError::Refused(resp.status));
            }
            let page = trust::parse_delta(&resp).ok_or(SyncError::Refused(status::BAD_REQUEST))?;
            if page.more && since.is_some_and(|(e, q)| e == page.upto.0 && page.upto.1 <= q) {
                return Err(SyncError::Stalled);
            }
            let mut stored = Vec::new();
            let mut failed = None;
            for b in &page.objects {
                // An object that does not decode or verify is simply not
                // stored, and counts against the peer (§9.4, row 35 (f)).
                let Ok(obj) = SignedObject::decode(b, mm_admission::object::MAX_OBJECT_BYTES)
                else {
                    let _ = nt.insert_bytes(b, mm_admission::trust::Source::Peer(from));
                    continue;
                };
                let oid = obj.oid();
                match nt.insert_from(obj, mm_admission::trust::Source::Peer(from)) {
                    Ok(new) => stored.extend(new),
                    Err(e @ (TrustError::Db(_) | TrustError::Io(_))) => {
                        failed = Some(e);
                        break;
                    }
                    Err(_) => continue,
                }
                served.push(oid);
            }
            self.after_trust_store(stored, Some(s.peer()));
            if let Some(e) = failed {
                return Err(SyncError::Store(e));
            }
            // Row 35 (f): past its junk budget the sync ends without Ready.
            if nt.cut_off(&from) {
                return Err(SyncError::Junk);
            }
            nt.set_bookmark(&from, page.upto)
                .map_err(SyncError::Store)?;
            since = Some(page.upto);
            if !page.more {
                return Ok(());
            }
        }
        Err(SyncError::TooLong)
    }

    /// After trust objects were newly stored: close the sessions of peers
    /// no longer allied (§8.6: any object may do it, as a NodeCert or
    /// Endorsement can give a stored Revocation rule K's power), then send
    /// them on to every Ready peer still open but the one they came from
    /// (design §9.4 "Eager push"), so a peer the batch revokes is not sent
    /// it, PeerRecords and Revocations by keys other than root keys at
    /// their pace (rows 35 (c) and 40 (a)); and when one may change which
    /// links are missing, ask for links (row 23: "on storing an operator
    /// Revocation").
    fn after_trust_store(self: &Arc<Self>, stored: Vec<Oid>, from: Option<NodeId>) {
        let Some(nt) = &self.trust else {
            return;
        };
        if stored.is_empty() {
            return;
        }
        let standing = stored
            .iter()
            .any(|o| nt.object_type(o).is_some_and(trust::changes_standing));
        self.enforce_trust();
        let targets: Vec<Session> = lock(&self.trust_ready)
            .values()
            .filter(|s| !s.is_closed() && Some(s.peer()) != from)
            .cloned()
            .collect();
        if !targets.is_empty() {
            // PeerRecords go to each peer at `peer_record_pace` per origin
            // (§7.1, row 35 (c)); what it may not have now waits in the
            // backlog, and goes later as the newest held.
            let (records, rest): (Vec<Oid>, Vec<Oid>) = stored
                .iter()
                .partition(|o| nt.object_type(o) == Some(ObjectType::PeerRecord));
            let records: Vec<(Oid, Kid)> = records
                .into_iter()
                .filter_map(|o| Some((o, nt.signer_of(&o)?)))
                .collect();
            // So do Revocations by keys other than root keys, per (signer,
            // subject) (row 40 (a)); a group held back goes later as what
            // decides of it then.
            let (revs, rest) = nt.paced_revocations(&rest);
            if revs.is_empty() {
                self.push_pages(&targets, &rest, true, &[]);
            }
            let rest_set: HashSet<Oid> = rest.iter().copied().collect();
            for s in &targets {
                if !revs.is_empty() {
                    // The groups are taken out of what the peer is owed
                    // before the pace is asked, and those it holds back put
                    // back after, so a group another store or the flush owes
                    // meanwhile stays owed.
                    {
                        let mut b = lock(&self.revocation_backlog);
                        if let Some(owed) = b.get_mut(&s.peer()) {
                            for (_, group) in &revs {
                                owed.remove(group);
                            }
                        }
                    }
                    let (go, rowed) = nt.revocations_to_send(kid(s.peer()), slow_link(s), &revs);
                    if !rowed.is_empty() {
                        lock(&self.revocation_backlog)
                            .entry(s.peer())
                            .or_default()
                            .extend(rowed);
                    }
                    // In stored order, the rest, and each group the pace lets
                    // go, whole, as what decides of it now, where its first
                    // Revocation was (a Revocation may so go before its
                    // `last_good`, which the peer then asks for); sent again
                    // until answered, like any revocation (§9.4).
                    let gone: Vec<trust::RevocationGroup> = go.iter().map(|(_, g, _)| *g).collect();
                    let at: HashMap<Oid, Vec<Oid>> =
                        go.into_iter().map(|(first, _, d)| (first, d)).collect();
                    let mut oids: Vec<Oid> = Vec::new();
                    for o in &stored {
                        if rest_set.contains(o) {
                            oids.push(*o);
                        } else if let Some(d) = at.get(o) {
                            oids.extend(d);
                        }
                    }
                    self.push_pages(std::slice::from_ref(s), &oids, true, &gone);
                }
                let (send, owed) = nt.records_to_send(kid(s.peer()), slow_link(s), &records);
                let oids: Vec<Oid> = send.iter().map(|(o, _)| *o).collect();
                // Settled before the push starts, so what a page that gets
                // no answer owes again is not cleared after it.
                {
                    let mut b = lock(&self.record_backlog);
                    nt.settle_owed(&send, owed, b.entry(s.peer()).or_default());
                }
                self.push_pages(std::slice::from_ref(s), &oids, false, &[]);
            }
        }
        // An own Revocation that decides again waits to go (row 40 (e)).
        if standing || nt.has_unannounced() {
            self.trust_wake.notify_one();
        }
    }

    /// Sends `oids`, held trust objects, as PutObjects pages of about
    /// `trust_page_bytes` to each of `targets`, one after another: a page
    /// goes only once the one before it was answered, or got none after
    /// all its sends, so a peer stores them in the order given. A
    /// Revocation may decide at a peer only after another in the same push
    /// (a group's turn carries what the node's own tools signed last, row
    /// 40 (e)); pages sent side by side could arrive the other way round,
    /// and the peer would refuse it. With `resend`, a send that gets no
    /// answer (it timed out, or its stream failed) is sent again while the
    /// session lives, after `backoff_base`, doubling up to `backoff_cap`,
    /// at most `trust_push_sends` sends in all: a revocation must reach
    /// every Ready peer (§8.6, §9.4), not only those whose link kept the
    /// first send. Any answer ends it (12: the peer held it); a page with
    /// none after all its sends ends the push to that peer, and what it and
    /// every page after it carried is owed again ([`Self::owe_again`]),
    /// with `groups`, the Revocation groups whose turn the push carried, so
    /// it goes in this session once the peer answers again: the next turn
    /// the pace gives a group sends what decides of it again, in order,
    /// from its first page. PeerRecords go once: the pace sends the newest
    /// later. A push may still arrive after requests sent after it, so what
    /// a peer must hold before it takes a discovery key it pulls (see
    /// [`Self::catch_up_trust`]).
    fn push_pages(
        self: &Arc<Self>,
        targets: &[Session],
        oids: &[Oid],
        resend: bool,
        groups: &[trust::RevocationGroup],
    ) {
        let Some(nt) = &self.trust else {
            return;
        };
        let batches = pages(nt.encoded_with_oids(oids), self.params.trust_page_bytes);
        if batches.is_empty() {
            return;
        }
        // Each page's request, and the oids it carries.
        let reqs: Arc<Vec<(Request, Vec<Oid>)>> = Arc::new(
            batches
                .into_iter()
                .map(|b| {
                    let (oids, objects): (Vec<Oid>, Vec<Vec<u8>>) = b.into_iter().unzip();
                    (trust::put_request(&objects), oids)
                })
                .collect(),
        );
        let p = &self.params;
        let sends = if resend { p.trust_push_sends.max(1) } else { 1 };
        let (timeout, first, cap) = (p.request_timeout, p.backoff_base, p.backoff_cap);
        let (delay, drops) = (p.trust_push_delay, p.trust_push_drops);
        let groups: Arc<[trust::RevocationGroup]> = groups.into();
        for s in targets {
            let (s, reqs, groups) = (s.clone(), reqs.clone(), groups.clone());
            let inner = Arc::clone(self);
            add(&self.stats.trust_pushes, reqs.len() as u64);
            self.go(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                for (i, (req, _)) in reqs.iter().enumerate() {
                    let mut wait = first;
                    for n in 1..=sends {
                        // A dropped send stands for one that got no answer.
                        let answered = u32::try_from(n).map_or(true, |n| n > drops)
                            && s.call(req, prio::AUTH, timeout).await.is_ok();
                        if answered {
                            break;
                        }
                        if s.is_closed() {
                            return;
                        }
                        // A page that got no answer ends the push: the next
                        // could overtake it, and a link that answers nothing
                        // would hold every page's sends in turn. It and the
                        // pages after it are owed again, with its groups.
                        if n == sends {
                            let unsent: Vec<Oid> = reqs[i..]
                                .iter()
                                .flat_map(|(_, oids)| oids.iter().copied())
                                .collect();
                            inner.owe_again(s.peer(), &unsent, &groups);
                            return;
                        }
                        tokio::select! {
                            _ = tokio::time::sleep(wait) => {}
                            _ = s.closed() => return,
                        }
                        wait = (wait * 2).min(cap);
                    }
                }
            });
        }
    }

    /// Owes `peer` again what a push to it did not get through, `oids`
    /// (the page that got no answer and every page after it), so it goes
    /// in this session once the peer answers again, not only at its next
    /// sync (§9.4): `groups`, the Revocation groups whose turn the push
    /// carried, to the revocation backlog, with the open Revocations in
    /// `oids` no longer counted as sent (row 40 (d)); the origin of each PeerRecord to the record backlog, which
    /// sends the newest at the pace (row 35 (c)); and the rest to the trust
    /// backlog ([`Self::flush_trust_backlog`]).
    fn owe_again(&self, peer: NodeId, oids: &[Oid], groups: &[trust::RevocationGroup]) {
        let Some(nt) = &self.trust else {
            return;
        };
        let mut open = Vec::new();
        let mut origins = BTreeSet::new();
        let mut rest = Vec::new();
        for o in oids {
            if let Some(group) = nt.paced_revocation(o) {
                open.push((group, *o));
            } else if nt.object_type(o) == Some(ObjectType::PeerRecord) {
                origins.extend(nt.signer_of(o));
            } else if nt.contains(o) {
                rest.push(*o);
            }
        }
        // The marks go before the groups are owed, so the turn the flush
        // gives a group sends its open ones again.
        nt.unsend_open(kid(peer), &open);
        if !groups.is_empty() {
            lock(&self.revocation_backlog)
                .entry(peer)
                .or_default()
                .extend(groups.iter().copied());
        }
        if !origins.is_empty() {
            lock(&self.record_backlog)
                .entry(peer)
                .or_default()
                .extend(origins);
        }
        if !rest.is_empty() {
            let mut b = lock(&self.trust_backlog);
            let owed = b.entry(peer).or_default();
            let mut held: HashSet<Oid> = owed.iter().copied().collect();
            owed.extend(rest.into_iter().filter(|o| held.insert(*o)));
        }
    }

    /// Sends each Ready peer the trust objects a push did not get through
    /// to it ([`Self::owe_again`]) that the node still holds, in the order
    /// their pushes failed, sent again until answered like any push (§9.4).
    /// What a peer that left Ready was owed is dropped: its next sync
    /// brings it.
    fn flush_trust_backlog(self: &Arc<Self>) {
        let Some(nt) = &self.trust else {
            return;
        };
        let ready: HashMap<NodeId, Session> = lock(&self.trust_ready)
            .values()
            .filter(|s| !s.is_closed())
            .map(|s| (s.peer(), s.clone()))
            .collect();
        let owed: Vec<(NodeId, Vec<Oid>)> = lock(&self.trust_backlog).drain().collect();
        for (peer, oids) in owed {
            let Some(s) = ready.get(&peer) else {
                continue;
            };
            let oids: Vec<Oid> = oids.into_iter().filter(|o| nt.contains(o)).collect();
            self.push_pages(std::slice::from_ref(s), &oids, true, &[]);
        }
    }

    /// Sends each Ready peer the newest PeerRecord of each origin the pace
    /// held back, once the pace allows (§7.1, row 35 (c)).
    fn flush_record_backlog(self: &Arc<Self>) {
        let Some(nt) = &self.trust else {
            return;
        };
        let ready: HashMap<NodeId, Session> = lock(&self.trust_ready)
            .values()
            .filter(|s| !s.is_closed())
            .map(|s| (s.peer(), s.clone()))
            .collect();
        let owed: Vec<(NodeId, Vec<Kid>)> = {
            let mut b = lock(&self.record_backlog);
            b.retain(|p, o| ready.contains_key(p) && !o.is_empty());
            b.iter()
                .map(|(p, o)| (*p, o.iter().copied().collect()))
                .collect()
        };
        for (peer, origins) in owed {
            let s = &ready[&peer];
            let mut send = Vec::new();
            for origin in origins {
                let Some(newest) = nt.peer_record_of(&origin) else {
                    lock(&self.record_backlog)
                        .entry(peer)
                        .or_default()
                        .remove(&origin);
                    continue;
                };
                if nt.pace_record(kid(peer), origin, slow_link(s)) {
                    send.push(newest);
                    lock(&self.record_backlog)
                        .entry(peer)
                        .or_default()
                        .remove(&origin);
                }
            }
            self.push_pages(std::slice::from_ref(s), &send, false, &[]);
        }
    }

    /// Sends each Ready peer, for each (signer, subject) group of
    /// Revocations the pace held back, the group's held Revocations that
    /// decide, once the pace allows (row 40 (a)).
    fn flush_revocation_backlog(self: &Arc<Self>) {
        let Some(nt) = &self.trust else {
            return;
        };
        let ready: HashMap<NodeId, Session> = lock(&self.trust_ready)
            .values()
            .filter(|s| !s.is_closed())
            .map(|s| (s.peer(), s.clone()))
            .collect();
        let owed: Vec<(NodeId, Vec<trust::RevocationGroup>)> = {
            let mut b = lock(&self.revocation_backlog);
            b.retain(|p, o| ready.contains_key(p) && !o.is_empty());
            b.iter()
                .map(|(p, o)| (*p, o.iter().copied().collect()))
                .collect()
        };
        for (peer, groups) in owed {
            let s = &ready[&peer];
            let mut send = Vec::new();
            let mut gone = Vec::new();
            for group in groups {
                // Taken out first, so a group a store owes meanwhile stays
                // owed; put back if the pace holds it back.
                let taken = lock(&self.revocation_backlog)
                    .get_mut(&peer)
                    .is_some_and(|o| o.remove(&group));
                if !taken {
                    continue;
                }
                let (each, open) = nt.deciding_and_open(group);
                if each.is_empty() && open.is_empty() {
                    continue;
                }
                if nt.pace_revocation(kid(peer), group, slow_link(s)) {
                    send.extend(nt.group_turn(kid(peer), group, each, open));
                    gone.push(group);
                } else {
                    lock(&self.revocation_backlog)
                        .entry(peer)
                        .or_default()
                        .insert(group);
                }
            }
            self.push_pages(std::slice::from_ref(s), &send, true, &gone);
        }
        let ready: HashSet<Kid> = ready.keys().map(|p| kid(*p)).collect();
        nt.prune_revocation_paces(|p| ready.contains(p));
    }

    /// Closes the session of every peer the trust set no longer finds
    /// allied, with its code (0x11 revoked, 0x13 suspended, 0x10 else), and
    /// of every peer cut off for junk (0x10, §9.4).
    fn enforce_trust(&self) {
        let Some(nt) = &self.trust else {
            return;
        };
        let live: Vec<Session> = lock(&self.peers)
            .values()
            .flat_map(|p| p.sessions.iter().chain(&p.pending))
            .filter(|s| !s.is_closed())
            .cloned()
            .collect();
        let mut peers: Vec<Kid> = live.iter().map(|s| kid(s.peer())).collect();
        peers.sort();
        peers.dedup();
        for (k, code) in nt.not_allied(&peers, self.now()) {
            for s in live.iter().filter(|s| kid(s.peer()) == k) {
                tracing::info!(node = %self.name, peer = %s.peer(), code, "peer no longer allied: closing");
                s.close(code, b"");
            }
        }
        for s in live.iter().filter(|s| nt.cut_off(&kid(s.peer()))) {
            tracing::info!(node = %self.name, peer = %s.peer(), "peer past its junk budget: closing");
            s.close(close::REFUSED, b"");
        }
    }

    /// The close code for `peer` if the trust set does not find it allied
    /// now.
    fn not_allied(&self, peer: NodeId) -> Option<u32> {
        let nt = self.trust.as_ref()?;
        nt.not_allied(&[kid(peer)], self.now())
            .first()
            .map(|(_, code)| *code)
    }

    /// Serves a mesh-state request (ops 2, 4 and 5).
    fn serve_trust(self: &Arc<Self>, peer: NodeId, req: &Request) -> Response {
        let Some(nt) = &self.trust else {
            return Response::error(status::UNKNOWN_OP);
        };
        if nt.cut_off(&kid(peer)) {
            self.enforce_trust();
            return Response::error(status::FORBIDDEN);
        }
        // The log is what StateDelta serves: first write into it what the
        // authenticator stored behind the store's back (a bundle it
        // absorbed, a revocation a refused peer's credentials resolved),
        // so a peer that catches up before a discovery key gets every
        // revocation this node acts on (§7.3, row 37).
        if req.op == trust::op::STATE_DELTA
            && let Ok(new) = nt.sweep()
        {
            self.after_trust_store(new, None);
        }
        match nt.serve(kid(peer), req, self.params.trust_page_bytes) {
            Some(served) => {
                self.after_trust_store(served.stored, Some(peer));
                // Row 35 (f): what it sent may have put it past its budget.
                if nt.cut_off(&kid(peer)) {
                    self.enforce_trust();
                }
                served.response
            }
            None => Response::error(status::UNKNOWN_OP),
        }
    }
}

/// The operations that move items, which wait for the trust sync.
fn is_item_op(o: u64) -> bool {
    matches!(
        o,
        op::OFFER | op::TRANSFER | op::CHUNK_HAVE | op::CHUNK_GET | op::CUSTODY | op::MANIFEST_GET
    )
}

impl Inner {
    /// With a trust store, waits until `s` is Ready, until `deadline`.
    /// False if it is not Ready by then or closes.
    async fn wait_trust_ready(&self, s: &Session, deadline: tokio::time::Instant) -> bool {
        if self.trust.is_none() {
            return true;
        }
        let deadline = tokio::time::sleep_until(deadline);
        tokio::pin!(deadline);
        loop {
            let changed = self.trust_ready_changed.notified();
            if lock(&self.trust_ready).contains_key(&s.id()) {
                return true;
            }
            if s.is_closed() {
                return false;
            }
            tokio::select! {
                _ = changed => {}
                _ = &mut deadline => return false,
                _ = s.closed() => return false,
            }
        }
    }

    /// With a trust store, before a hooked op from a Ready peer is served
    /// (discovery's op 13, design §7.3, §9.4, row 37): waits, until
    /// `deadline`, for a pull of the peer's log from the bookmark kept for
    /// it, as the trust sync makes, that started after the request came.
    /// So this node has then been served every object the peer's log held
    /// when it asked, whether its eager push arrived, is still on its way,
    /// or was lost: a key a node made after storing a revocation reaches
    /// only nodes that pulled the revocation, so none of them hands it on
    /// to the node it revokes.
    ///
    /// One pull runs per session at a time, to its end, whether or not
    /// anyone still waits: a request that comes while one runs asks for
    /// one more after it. A pull not done by `deadline` gets BUSY, and the
    /// asker offers again later, by when it may be done. So a slow link
    /// still moves on page by page, and a peer slow to answer, or
    /// answering for ever, holds up only its own requests. A pull that
    /// breaks the sync's rules (§9.4) closes the session, as in the sync.
    async fn catch_up_trust(self: &Arc<Self>, s: &Session, deadline: tokio::time::Instant) -> bool {
        let Some(nt) = self.trust.clone() else {
            return true;
        };
        let (want, start) = {
            let mut m = lock(&self.catch_ups);
            // Closed: the close watcher may have forgotten this session's
            // catch-ups already, and nothing would forget a new entry.
            if s.is_closed() {
                return false;
            }
            let c = m.entry(s.id()).or_default();
            if c.running {
                c.again = true;
                (c.started + 1, false)
            } else {
                c.started += 1;
                c.running = true;
                (c.started, true)
            }
        };
        if start {
            self.go(catch_up_loop(self.clone(), nt, s.clone()));
        }
        let deadline = tokio::time::sleep_until(deadline);
        tokio::pin!(deadline);
        loop {
            let ended = self.catch_up_ended.notified();
            match lock(&self.catch_ups).get(&s.id()) {
                Some(c) if c.done >= want => return !s.is_closed(),
                // It ended short of `want`: the pull failed.
                Some(c) if !c.running => return false,
                None => return false,
                Some(_) => {}
            }
            tokio::select! {
                _ = ended => {}
                _ = &mut deadline => return false,
                _ = s.closed() => return false,
            }
        }
    }
}

/// Runs the catch-up pulls of session `s`, one after another, while more
/// are wanted (see [`Inner::catch_up_trust`]).
async fn catch_up_loop(inner: Arc<Inner>, nt: NodeTrust, s: Session) {
    let peer = s.peer();
    loop {
        let n = match lock(&inner.catch_ups).get(&s.id()) {
            Some(c) => c.started,
            None => return,
        };
        let ok = match inner.pull_trust(&nt, &s, &mut Vec::new()).await {
            Ok(()) => true,
            Err(e) if e.by_peer() => {
                tracing::info!(node = %inner.name, %peer, "trust catch-up refused: {e}");
                s.close(close::PROTOCOL_VIOLATION, b"");
                false
            }
            Err(e) => {
                tracing::debug!(node = %inner.name, %peer, "trust catch-up failed: {e}");
                false
            }
        };
        let more = {
            let mut m = lock(&inner.catch_ups);
            match m.get_mut(&s.id()) {
                None => false,
                Some(c) => {
                    if ok {
                        c.done = n;
                    }
                    if ok && c.again && !s.is_closed() {
                        c.again = false;
                        c.started += 1;
                        true
                    } else {
                        c.running = false;
                        c.again = false;
                        false
                    }
                }
            }
        };
        inner.catch_up_ended.notify_waiters();
        if !more {
            return;
        }
    }
}

/// Splits encoded objects, each beside its oid, into PutObjects batches of
/// about `max_bytes`.
fn pages(objects: Vec<(Oid, Vec<u8>)>, max_bytes: usize) -> Vec<Vec<(Oid, Vec<u8>)>> {
    let mut out: Vec<Vec<(Oid, Vec<u8>)>> = Vec::new();
    let mut size = 0usize;
    for o in objects {
        let full = out.last().is_none_or(|b| {
            !b.is_empty() && (size + o.1.len() > max_bytes || b.len() >= trust::MAX_PUT_OBJECTS)
        });
        if full {
            out.push(Vec::new());
            size = 0;
        }
        size += o.1.len();
        if let Some(b) = out.last_mut() {
            b.push(o);
        }
    }
    out
}

/// Syncing, then Ready (design §8.6, §9.4): pulls the peer's trust set,
/// acts on what it brought, judges the peer again, ends kit key 9's hold
/// for the subjects it brought Revocations of, and only then lets items
/// flow.
async fn sync_then_flow(inner: Arc<Inner>, s: Session) {
    let Some(nt) = inner.trust.clone() else {
        return;
    };
    let peer = s.peer();
    // A joiner's bundle that the authenticator stored as it admitted it.
    if let Ok(new) = nt.sweep() {
        inner.after_trust_store(new, Some(peer));
    }
    if !inner.params.trust_sync_delay.is_zero() {
        tokio::select! {
            _ = tokio::time::sleep(inner.params.trust_sync_delay) => {}
            _ = s.closed() => return,
        }
    }
    let mut served = Vec::new();
    loop {
        if s.is_closed() || !inner.is_current(&s) {
            return;
        }
        match inner.pull_trust(&nt, &s, &mut served).await {
            Ok(()) => break,
            Err(SyncError::Call(e)) if e.is_connection_lost() => return,
            Err(e) if e.by_peer() => {
                tracing::info!(node = %inner.name, %peer, "trust sync refused: {e}");
                s.close(close::PROTOCOL_VIOLATION, b"");
                return;
            }
            Err(e) => {
                if matches!(e, SyncError::Store(_)) {
                    tracing::warn!(node = %inner.name, %peer, "trust sync failed: {e}");
                } else {
                    tracing::debug!(node = %inner.name, %peer, "trust sync failed: {e}");
                }
                tokio::select! {
                    _ = tokio::time::sleep(inner.params.tick * 5) => {}
                    _ = s.closed() => return,
                }
            }
        }
    }
    if s.is_closed() {
        return;
    }
    // Judged again before Ready (§8.6): a Revocation stored while this
    // session was neither registered nor deferred (a probe of the session
    // it replaced) closed nothing, and the sync may have brought nothing
    // that would. A Revocation stored from here on finds the session in
    // `trust_ready` or in its peer's sessions.
    if let Some(code) = inner.not_allied(peer) {
        tracing::info!(node = %inner.name, %peer, code, "peer not allied after its trust sync: closing");
        s.close(code, b"");
        return;
    }
    // Ready from here (§8.6). Counted before anything hears of it, so a
    // hook or a waiter that sees the session also sees it counted.
    add(&inner.stats.sessions_ready, 1);
    // The hooks hear of the session before the requests held for Ready
    // (op 13 among them) are let through.
    inner.hooks_up(&s);
    inner.time_up(&s);
    lock(&inner.trust_ready).insert(s.id(), s.clone());
    inner.trust_ready_changed.notify_waiters();
    match nt.end_hold_after_sync(&served) {
        Ok(true) => {
            tracing::info!(node = %inner.name, %peer, "kit key 9 hold ended for the subjects this sync brought");
        }
        Ok(false) => {}
        Err(e) => tracing::warn!(node = %inner.name, "kit key 9 hold: {e}"),
    }
    tracing::debug!(node = %inner.name, %peer, "trust sync done: session ready");
    // Row 23: ask for missing links after each trust sync.
    inner.trust_wake.notify_one();
    inner.start_flow(s);
    inner.queue_changed.notify_waiters();
}

/// Samples one neighbour's clock (§13.2) while its session lasts: at once,
/// then every `time_sample_interval` (jittered by a tenth either way), or
/// after `time_sample_retry` when a sample is lost (a timeout, a cut
/// link) or the node's time has not settled yet (row 48). An answer
/// refused or not given (unsigned, forged, malformed, an error status)
/// waits the full interval, so a neighbour that cannot
/// answer is not asked every half minute. A sample travels at the
/// priority of authentication, ahead of mail and chunks, so a busy link
/// widens its interval less.
async fn time_loop(inner: Arc<Inner>, s: Session, time: Arc<MeshTime>) {
    let peer = s.peer();
    loop {
        if s.is_closed() {
            return;
        }
        let result = sample_once(&inner, &s, &time).await;
        let wait = match result {
            Err(Sampled::Lost(why)) => {
                tracing::debug!(node = %inner.name, %peer, "time sample lost: {why}");
                inner.params.time_sample_retry
            }
            // Not settled yet (row 48): the node holds its mail until a
            // decision settles it, and a neighbour that answered a day off
            // may have stepped since, so ask again soon.
            Ok(()) if !time.settled() => inner.params.time_sample_retry,
            other => {
                if let Err(Sampled::Refused(why)) = other {
                    tracing::info!(node = %inner.name, %peer, "time sample refused: {why}");
                }
                let base = inner.params.time_sample_interval;
                lock(&inner.rng).duration_between(base * 9 / 10, base * 11 / 10)
            }
        };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = s.closed() => return,
        }
    }
}

/// Why a time sample gave nothing.
enum Sampled {
    /// The request or its answer did not get through: try again soon.
    Lost(String),
    /// The neighbour answered, but not with a usable time.
    Refused(String),
}

async fn sample_once(inner: &Inner, s: &Session, time: &MeshTime) -> Result<(), Sampled> {
    let mut nonce = [0u8; NONCE_LEN];
    lock(&inner.rng).fill(&mut nonce);
    let req = Request::new(
        op::TIME_SAMPLE,
        Value::map([(0, Value::bytes(nonce.to_vec()))]),
    );
    let sent_ms = time.system_ms();
    let started = Instant::now();
    let resp = s
        .call(&req, prio::AUTH, inner.params.request_timeout)
        .await
        .map_err(|e| Sampled::Lost(e.to_string()))?;
    let rtt = started.elapsed();
    if resp.status != status::OK {
        return Err(Sampled::Refused(format!("status {}", resp.status)));
    }
    let answer = TimeResponse::from_value(&resp.body)
        .ok_or_else(|| Sampled::Refused("malformed time answer".into()))?;
    time.add_sample(s.peer(), &nonce, answer, sent_ms, rtt)
        .map(|_| ())
        .map_err(|e| Sampled::Refused(e.to_string()))
}

/// Asks Ready peers for missing chain links, refreshes the chain alerts,
/// judges every session again and runs the §9.1 pruner: when woken (after
/// a trust sync or a stored revocation) and every `trust_check_interval`.
/// The judgement needs no stored object: a suspension starts at the time
/// of the vote that completes it, which may be later than its arrival, and
/// a NodeCert passes its `not_after` (§8.6 closes those sessions at once).
async fn trust_loop(inner: Arc<Inner>) {
    let Some(nt) = inner.trust.clone() else {
        return;
    };
    let mut last_prune = Instant::now();
    loop {
        tokio::select! {
            _ = inner.trust_wake.notified() => {}
            _ = tokio::time::sleep(inner.params.trust_check_interval) => {}
        }
        if let Ok(new) = nt.sweep() {
            inner.after_trust_store(new, None);
        }
        inner.enforce_trust();
        let tau = inner.now();
        let peers: Vec<(Kid, Session)> = lock(&inner.trust_ready)
            .values()
            .filter(|s| !s.is_closed())
            .map(|s| (kid(s.peer()), s.clone()))
            .collect();
        let timeout = inner.params.request_timeout;
        let stored = nt
            .fetch_missing_links(tau, &peers, |s: &Session, ids: Vec<Oid>| {
                let s = s.clone();
                async move {
                    let r = s
                        .call(&trust::get_request(&ids), prio::AUTH, timeout)
                        .await
                        .ok()?;
                    if !r.is_ok() {
                        return None;
                    }
                    trust::parse_objects(&r)
                }
            })
            .await;
        inner.after_trust_store(stored, None);
        // An asked-for answer may have put a peer past its junk budget.
        inner.enforce_trust();
        nt.refresh_chain_alerts(tau);
        if last_prune.elapsed() >= inner.params.trust_prune_interval {
            last_prune = Instant::now();
            match nt.prune(tau) {
                Ok(0) => {}
                Ok(n) => tracing::debug!(node = %inner.name, n, "pruned trust statements"),
                Err(e) => tracing::warn!(node = %inner.name, "trust pruner: {e}"),
            }
            // What the pruner swept in before it rebuilt the set.
            if let Ok(new) = nt.sweep() {
                inner.after_trust_store(new, None);
            }
        }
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
                    let code = match e {
                        AuthError::Status(code) => code,
                        _ => close::REFUSED,
                    };
                    lock(&me.refusal_log).push(code);
                    tracing::info!(node = %me.name, "refused a connection: {e}");
                }
                Err(e) => tracing::debug!(node = %me.name, "incoming connection failed: {e}"),
            }
        });
    }
}

/// What an upload of `object` may need: each chunk at its longest
/// (`chunk_size` plus its tag), the most the node takes of one, and its
/// entry in the chunk list. Held for the upload until it is whole; then it
/// takes what the object holds. A device that states a chunk size larger
/// than it sends only holds more of its own mailbox's room.
fn upload_reserve(object: &ChunkRef) -> u64 {
    let per_chunk = object
        .chunk_size
        .saturating_add(chunks::CHUNK_TAG)
        .saturating_add(crate::store::LIST_ENTRY_BYTES);
    object.count.saturating_mul(per_chunk)
}

/// The `upload_quota` a node applies: as set, but never less than twice
/// `max_message_bytes`, so a node whose message limit was raised and its
/// quota forgotten does not refuse its largest messages for ever. The
/// default leaves more, for padding, tags and rounding (§16.2).
pub fn upload_quota(params: &NodeParams) -> u64 {
    params
        .upload_quota
        .max(params.max_message_bytes.saturating_mul(2))
}

async fn housekeeping_loop(inner: Arc<Inner>) {
    let mut last_rotation = Instant::now();
    let mut last_upload_sweep = Instant::now();
    let mut settled = false;
    loop {
        tokio::time::sleep(inner.params.tick).await;
        if inner.crashed() {
            return;
        }
        // What a push did not get through first: certs and keys before
        // the records and Revocations that rest on them.
        inner.flush_trust_backlog();
        inner.flush_record_backlog();
        inner.flush_revocation_backlog();
        // Design v1.4 row 48: until the node's time settles, no sweep acts
        // on it: expiry (and its TTL Bounces), resends and unsent
        // acceptances wait, for a clock read before mesh time corrected it
        // could drop live items or date what is filed ahead. Then the
        // service signs what it held back.
        if !settled {
            settled = inner.clock.settled();
            if !settled {
                continue;
            }
            if let Some(service) = &inner.service {
                service.time_settled();
            }
        }
        let now = inner.now();
        let mut changed = false;
        inner.send_unsent_acceptances(now);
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
                if !resent.is_empty() {
                    tracing::debug!(node = %inner.name, items = ?resent, "re-sending origin copies past their deadline");
                }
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
        if last_upload_sweep.elapsed() >= inner.params.upload_sweep {
            last_upload_sweep = Instant::now();
            if let Err(e) = inner.collect_stale_uploads() {
                tracing::warn!(node = %inner.name, "collecting stale uploads failed: {e}");
            }
        }
        if last_rotation.elapsed() >= inner.params.cert_rotation {
            last_rotation = Instant::now();
            if let Err(e) = inner.transport.rotate_certificate() {
                tracing::warn!(node = %inner.name, "certificate rotation failed: {e}");
            }
        }
    }
}

/// Probes a Ready session's link (op 15, §14.6) while the peer has no
/// current estimate: one LinkProbe whenever the probe wait has passed. Its
/// answer is timed like any other. A session with traffic gives samples
/// for nothing and needs none. The design sends one probe per session; a
/// second, a probe wait later, lets a long session with no other traffic
/// set the estimate itself, where a one-sample value would wait for the
/// next session. A session that outlives its estimate measures afresh.
async fn link_probe(inner: Arc<Inner>, s: Session) {
    let peer = s.peer();
    let t = inner.params.rate_timers();
    // No probe until the session has settled, up two keep-alive
    // intervals (§14.6: a link with no other traffic). Just after it
    // comes up, a dial crossing it may still be signing in over the same
    // slow link, and a probe's answer, seconds of airtime there, would
    // hold that sign-in up past its timeout.
    loop {
        let settle = (s.link().keep_alive * 2).saturating_sub(s.established().elapsed());
        if settle.is_zero() {
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep(settle) => {}
            _ = s.closed() => return,
        }
    }
    loop {
        if s.is_closed()
            || !inner.is_current(&s)
            || matches!(inner.link_rate(peer), LinkRate::Configured(_))
        {
            return;
        }
        // While an estimate stands this waits until it would go stale by
        // age; then this session measures afresh, so a session that lasts
        // longer than `link_est_life` keeps an estimate.
        let samples = s.rate_samples().len();
        let now = inner.now();
        let step = inner.with_rate(peer, |r| {
            let step = r.probe_step(samples, now, &t);
            (step, step.wait.is_zero())
        });
        if step.clear {
            s.clear_rate_samples();
        }
        if !step.wait.is_zero() {
            tokio::select! {
                _ = tokio::time::sleep(step.wait) => {}
                _ = s.closed() => return,
            }
            continue;
        }
        let size = mm_net::rate::probe_size(s.path_mtu());
        let req = Request::new(op::LINK_PROBE, Value::map([(0, Value::Uint(size))]));
        let timeout = inner.timeout_for(size as usize);
        match s.call_timed(&req, prio::STATE, timeout).await {
            Ok(resp) => {
                tracing::debug!(node = %inner.name, %peer, status = resp.status, "link probe answered");
            }
            Err(e) if e.is_connection_lost() => return,
            Err(e) => tracing::debug!(node = %inner.name, %peer, "link probe failed: {e}"),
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
        // Cut off for junk (§9.4): not dialled; the backoff grows instead.
        if inner
            .trust
            .as_ref()
            .is_some_and(|nt| nt.cut_off(&kid(peer)))
        {
            inner.dial_failed(peer);
            continue;
        }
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
    lock(&inner.catch_ups).remove(&s.id());
    lock(&inner.probe_answers).remove(&s.id());
    lock(&inner.routed_around).remove(&s.id());
    let (wake, failures) = {
        let mut peers = lock(&inner.peers);
        let Some(p) = peers.get_mut(&s.peer()) else {
            return;
        };
        p.sessions.retain(|e| e.id() != s.id());
        lock(&inner.trust_ready).remove(&s.id());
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
            let hooked = me.is_hooked(req.request.op);
            // One wait for both steps below, half the request timeout, so
            // the answer reaches the asker within its own.
            let deadline = tokio::time::Instant::now() + me.params.sync_hold();
            // Design §9.4: items flow only once the trust sync with this
            // peer is done; a peer that holds it up gets nothing. Hooked
            // ops (discovery's op 13, §7.3) wait too: a key taken before
            // the sync could be handed on to a node whose revocation the
            // sync would have brought. On a Ready session they also wait
            // until this node holds the peer's log as it is now, for the
            // same reason: an eager push of that revocation can be lost or
            // overtaken, and is sent again only after a wait.
            let busy = ((is_item_op(req.request.op) || hooked)
                && !me.wait_trust_ready(&session, deadline).await)
                || (hooked && !me.catch_up_trust(&session, deadline).await);
            if busy {
                let _ = req.respond(&Response::error(status::BUSY)).await;
            } else if req.request.op == op::CHUNK_GET {
                me.serve_chunk_get(&session, req).await;
            } else if !me.claims(&req.request)
                && let Some(service) = me.service.clone()
            {
                let resp = service.handle(peer, req.request.clone()).await;
                let _ = req.respond(&resp).await;
            } else if trust::is_trust_op(req.request.op) {
                req.set_priority(prio::AUTH);
                let resp = me.serve_trust(peer, &req.request);
                let _ = req.respond(&resp).await;
            } else {
                if req.request.op == op::TIME_SAMPLE {
                    // A time answer waiting behind chunks would widen the
                    // asker's interval by the wait (§13.2, row 39).
                    req.set_priority(prio::AUTH);
                }
                if req.request.op == op::LINK_PROBE {
                    // Its answer goes in one write below the trust sync
                    // and waiting mail (§14.6).
                    req.set_priority(prio::STATE);
                }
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

/// The client service's own StateDelta: a push of directory records
/// (`{0: [records]}`, mm-mail), where the trust store's StateDelta is a
/// pull whose key 0 is a log position. Both use op 2 until the directory
/// joins the mesh-state store (design §9.1); this tells them apart.
fn is_directory_push(req: &Request) -> bool {
    req.op == trust::op::STATE_DELTA && req.body.get(0).and_then(Value::as_array).is_some()
}

impl Inner {
    /// Whether a neighbour's request is the node's own to serve: its
    /// store-and-forward ops and its trust store's ops 2, 4 and 5 (bar the
    /// client service's directory push). The one rule for what reaches the
    /// client service: only requests nothing here claims. Ops a session
    /// hook lists (discovery's op 13) are claimed too.
    fn claims(&self, req: &Request) -> bool {
        is_node_op(req.op)
            || (trust::is_trust_op(req.op) && !is_directory_push(req))
            || self.hook_for(req.op).is_some()
    }
}

/// Most chunks a device may ask for in one ChunkGet.
const DEVICE_CHUNK_GET_MAX: usize = 64;

/// The reads of chunked objects a device may make (ops 8, 9 and 14),
/// served by the node itself once the service allows them.
fn is_blob_read(code: u64) -> bool {
    matches!(code, op::CHUNK_HAVE | op::CHUNK_GET | op::MANIFEST_GET)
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
            | op::LINK_PROBE
    )
}

/// Serves one device session: every request goes to the service, bar
/// the reads of chunked objects, which the node serves once the service
/// allows them.
async fn device_loop(inner: Arc<Inner>, service: Arc<dyn Service>, s: Session) {
    let peer = s.peer();
    while let Ok(stream) = s.accept_stream().await {
        let service = service.clone();
        let timeout = inner.params.request_timeout;
        let session = s.clone();
        let node = inner.clone();
        inner.go(async move {
            let Ok(req) = stream.read(timeout).await else {
                return;
            };
            if is_blob_read(req.request.op) {
                node.serve_device_read(&session, service.as_ref(), req)
                    .await;
                return;
            }
            let resp = service.handle(peer, req.request.clone()).await;
            let _ = req.respond(&resp).await;
        });
    }
}

/// How many keep-alive intervals a session's peer may go unheard, or leave
/// what this node sends unacknowledged, before mail is routed around it
/// (see [`silence_watch`]).
pub const SILENT_KEEP_ALIVES: u32 = 3;

/// Routes around a session whose peer has gone silent or deaf.
///
/// A link that dies without a word, as a cut cable or a dropped radio
/// link does, leaves its session open until QUIC's idle timeout: 5 or 10
/// minutes on a constrained or severe link (§14.1). Until then the peer
/// would count as Ready, and §10.3 rule 2 would send everything for it
/// down the dead session, where each offer waits out its request timeout
/// and is offered to the same peer again, while a working route through
/// another neighbour sits unused.
///
/// QUIC sends a keep-alive whenever this side has been quiet for its
/// keep-alive interval, and a live peer acknowledges it (or anything else
/// sent) within a round trip and its ACK delay. So once nothing at all has
/// been heard from the peer for [`SILENT_KEEP_ALIVES`] keep-alive intervals
/// and two round trips, the peer is *silent*.
///
/// A link can also die one way only. Then the peer still sends, and its
/// keep-alives still arrive here, but nothing this side sends reaches it:
/// the peer is *deaf*. Only acknowledgements of what this side sends can
/// tell, so while it sends requests it also sends probes of its own and
/// watches for them to be acknowledged (see [`Hearing`]); a probe left
/// unacknowledged for as long, with nothing else new acknowledged
/// meanwhile, makes the peer deaf.
///
/// While the peer is silent or deaf, the session does not count as Ready
/// for routing, and what was handed to the peer without its custody goes
/// back to the queue for the next hop (§10.9: no progress). The session
/// itself stays open, as §14.1 wants: the moment the peer is heard again
/// and acknowledges a probe, it is Ready again; if that never happens, the
/// idle timeout closes it as before (the peer's, for a deaf peer: it hears
/// nothing from this side).
async fn silence_watch(inner: Arc<Inner>, s: Session) {
    let peer = s.peer();
    let look = (s.keep_alive() / 4).max(inner.params.tick);
    let mut heard = s.heard();
    let mut since = Instant::now();
    let mut hearing = Hearing::new(&s);
    let (mut silent, mut deaf) = (false, false);
    loop {
        tokio::select! {
            _ = tokio::time::sleep(look) => {}
            _ = s.closed() => return,
        }
        let limit = s.keep_alive() * SILENT_KEEP_ALIVES + s.rtt() * 2;
        let now = s.heard();
        if now != heard {
            heard = now;
            since = Instant::now();
        }
        let was_around = silent || deaf;
        match (silent, since.elapsed() >= limit) {
            (false, true) => {
                add(&inner.stats.sessions_silent, 1);
                tracing::debug!(node = %inner.name, %peer, unheard = ?since.elapsed(), "peer silent");
            }
            (true, false) => {
                tracing::debug!(node = %inner.name, %peer, "peer heard again");
            }
            _ => {}
        }
        silent = since.elapsed() >= limit;
        let now_deaf = hearing.look(&inner, &s, limit);
        match (deaf, now_deaf) {
            (false, true) => {
                add(&inner.stats.sessions_deaf, 1);
                tracing::debug!(node = %inner.name, %peer, "peer deaf: nothing this node sends is acknowledged");
            }
            (true, false) => {
                tracing::debug!(node = %inner.name, %peer, "peer hears this node again");
            }
            _ => {}
        }
        deaf = now_deaf;
        match (was_around, silent || deaf) {
            (false, true) => {
                lock(&inner.routed_around).insert(s.id());
                let requeued = inner.store().requeue_handed_to(peer).unwrap_or(0);
                tracing::debug!(node = %inner.name, %peer, silent, deaf, requeued, "routing around the peer");
                inner.queue_changed.notify_waiters();
            }
            (true, false) => {
                lock(&inner.routed_around).remove(&s.id());
                tracing::debug!(node = %inner.name, %peer, "Ready for routing again");
                inner.queue_changed.notify_waiters();
            }
            _ => {}
        }
    }
}

/// Probes a session keeps unacknowledged at most (see [`Hearing`]).
const MAX_PROBES: usize = 4;

/// Whether a session's peer hears this node (see [`silence_watch`]).
///
/// What arrives cannot tell: a peer that no longer hears this side still
/// sends its keep-alives, and QUIC repeats old acknowledgements in them
/// (see [`Session::confirm`]). So while this side sends requests on the
/// session, it also sends a probe, at most one a keep-alive interval: a
/// Status request for no items (op 11, which every node serves at once,
/// at the highest priority), and watches for the peer's QUIC to
/// acknowledge it. A session that sends no requests sends no probes.
///
/// A probe acknowledged shows that the peer heard this side when it was
/// sent, and so covers every older probe and every request sent before
/// it. While one is unacknowledged, another follows each interval, up to
/// [`MAX_PROBES`], so one lost packet, or one lost acknowledgement, does
/// not decide. Any other new acknowledgement ([`Session::acked`]) shows
/// the peer hears this side too: on a slow link busy with a large
/// transfer, a probe waits behind it in the link's queue, and a lost one
/// waits there twice, while the transfer's own acknowledgements keep
/// coming. So the peer is deaf once the oldest probe has gone
/// unacknowledged, and nothing new has been acknowledged, for the limit.
struct Hearing {
    /// Probes not acknowledged yet, oldest first.
    probes: VecDeque<Probe>,
    /// [`Session::requests`] when the newest acknowledged probe was sent.
    covered: u64,
    /// When the newest probe was sent.
    last: Option<Instant>,
    /// [`Session::acked`] at the last look, and when it last changed.
    acked: (mm_net::session::Acked, Instant),
}

struct Probe {
    sent: Instant,
    /// [`Session::requests`] when it was sent.
    requests: u64,
    /// Whether the peer acknowledged it, once known.
    acked: tokio::sync::oneshot::Receiver<bool>,
}

impl Hearing {
    fn new(s: &Session) -> Self {
        Self {
            probes: VecDeque::new(),
            covered: s.requests(),
            last: None,
            acked: (s.acked(), Instant::now()),
        }
    }

    /// One look: takes in what became of the probes, sends another if one
    /// is due, and says whether the peer is deaf.
    fn look(&mut self, inner: &Arc<Inner>, s: &Session, limit: Duration) -> bool {
        use tokio::sync::oneshot::error::TryRecvError;
        let mut i = self.probes.len();
        while i > 0 {
            i -= 1;
            match self.probes[i].acked.try_recv() {
                Ok(true) => {
                    self.covered = self.covered.max(self.probes[i].requests);
                    self.probes.drain(..=i);
                    break;
                }
                Ok(false) | Err(TryRecvError::Closed) => {
                    self.probes.remove(i);
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        let acked = s.acked();
        if acked != self.acked.0 {
            self.acked = (acked, Instant::now());
        }
        let deaf = self
            .probes
            .front()
            .is_some_and(|p| p.sent.max(self.acked.1).elapsed() >= limit);
        let due = !self.probes.is_empty() || s.requests() != self.covered;
        if due
            && self.probes.len() < MAX_PROBES
            && self.last.is_none_or(|t| t.elapsed() >= s.keep_alive())
        {
            self.probe(inner, s);
        }
        deaf
    }

    fn probe(&mut self, inner: &Arc<Inner>, s: &Session) {
        let (tx, acked) = tokio::sync::oneshot::channel();
        let now = Instant::now();
        self.probes.push_back(Probe {
            sent: now,
            requests: s.requests(),
            acked,
        });
        self.last = Some(now);
        let s = s.clone();
        let wait = inner.params.request_timeout;
        inner.go(async move {
            let req = Request::new(op::STATUS, Value::map([(0, Value::Array(Vec::new()))]));
            let mut tx = tx;
            // Given up once its outcome no longer counts (a later probe
            // was acknowledged, or the watch ended), so a peer that leaves
            // some probes unacknowledged holds no task for them.
            let acked = tokio::select! {
                r = s.confirm(&req, prio::AUTH) => r,
                () = tx.closed() => return,
            };
            match acked {
                Ok(answer) => {
                    let _ = tx.send(true);
                    answer.discard(wait).await;
                }
                Err(_) => {
                    let _ = tx.send(false);
                }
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

/// What `store` holds of `root`, or `None` if nothing of it is.
fn blob_state_in(store: &Store, root: &Root) -> Result<Option<BlobState>, StoreError> {
    let Some(m) = store.manifest(root)? else {
        return Ok(None);
    };
    let missing = store.missing_chunks(root)?;
    let partial: Vec<(u64, u64)> = missing.iter().map(|c| (c.index, c.have)).collect();
    let held = (0..m.have)
        .filter(|i| !missing.iter().any(|c| c.index == *i))
        .collect();
    Ok(Some(BlobState {
        manifest_have: m.have,
        manifest_complete: m.complete,
        count: m.total,
        chunk_size: m.chunk_size,
        held,
        partial,
    }))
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
        confirmed(&accepted).await;
        inner.register_session(accepted.clone());
        assert!(hold.held());
        accepted.close(close::NORMAL, b"");
        assert!(!hold.held());
        node.shutdown();
    }

    /// Waits until the peer has confirmed `s` (see
    /// [`Session::peer_confirmed`]).
    async fn confirmed(s: &Session) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !s.peer_confirmed() {
            assert!(Instant::now() < deadline, "never confirmed");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// On a flapping link, a session the peer dialled can be up here
    /// while the peer never got this node's AuthAccept: the peer's
    /// sign-in then times out and closes it with 0x18, which reaches this
    /// node only once the link is back. Holding fresh attempts for it
    /// cost the flapping link its speed. A dial holds only for a session
    /// the peer has confirmed: here the AuthAccept takes 0.6 s to reach
    /// the peer, and the hold starts only once it has.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dial_holds_only_for_a_session_the_peer_has_confirmed() {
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

        let (sa, auth_a) = loopback("a");
        let (sb, auth_b) = loopback("b");
        let ta = Transport::new(sa, EndpointSettings::new(mm_net::ALPN), auth_a, 1).unwrap();
        let tb =
            Arc::new(Transport::new(sb, EndpointSettings::new(mm_net::ALPN), auth_b, 2).unwrap());
        let via = slow_back_relay(tb.local_addr().unwrap(), Duration::from_millis(600)).await;
        let dial = tokio::spawn(async move {
            let s = ta
                .dial(via, PeerId::for_test_name("b"), LinkClass::Lan.settings())
                .await;
            (s, ta)
        });
        let accepted = tb.admit(tb.incoming().await.unwrap()).await.unwrap();
        inner.register_session(accepted.clone());
        assert!(!accepted.is_closed());
        assert!(!hold.held(), "the peer has not got the AuthAccept yet");
        let (dialled, _ta) = dial.await.unwrap();
        let _dialled = dialled.unwrap();
        confirmed(&accepted).await;
        assert!(hold.held());
        node.shutdown();
    }

    /// A UDP relay to `peer` that passes the dialler's datagrams on at
    /// once and the peer's after `back`.
    async fn slow_back_relay(peer: SocketAddr, back: Duration) -> SocketAddr {
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut dialler = None;
            let mut buf = vec![0u8; 65_536];
            while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                let data = buf[..n].to_vec();
                if from != peer {
                    dialler = Some(from);
                    let _ = socket.send_to(&data, peer).await;
                } else if let Some(d) = dialler {
                    let socket = socket.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(back).await;
                        let _ = socket.send_to(&data, d).await;
                    });
                }
            }
        });
        addr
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
        let at9 = attempt_airtime(Some(9.0)) * 8;
        assert_eq!(at9.as_millis(), 17_066);
        lock(&inner.peers).get_mut(&b).unwrap().link_rate_kbps = Some(9);
        let (_, r) = inner.dial_plan(b);
        assert_eq!(r.min_wait, at9);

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
        assert_eq!(r.min_wait, at9);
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

#[cfg(test)]
mod rate_tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// A node `b` on loopback, with no trust store, and its inner state.
    fn node_b(dir: &std::path::Path, auth: Arc<dyn Authenticator>) -> (NodeHandle, Arc<Inner>) {
        node_b_with(dir, auth, NodeParams::for_tests())
    }

    /// [`node_b`] with its own parameters.
    fn node_b_with(
        dir: &std::path::Path,
        auth: Arc<dyn Authenticator>,
        params: NodeParams,
    ) -> (NodeHandle, Arc<Inner>) {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut config = NodeConfig::new("b", PeerId::for_test_name("b"), dir);
        config.params = params;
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
        (node, inner)
    }

    /// The test authenticator, stating `stated` in place of a Hello.
    #[derive(Debug)]
    struct Stating(mm_net::SharedSecretTrust, Option<u64>);

    impl Authenticator for Stating {
        fn local_id(&self) -> PeerId {
            self.0.local_id()
        }
        fn initiate<'a>(
            &'a self,
            conn: &'a quinn::Connection,
            expected: PeerId,
        ) -> mm_net::auth::BoxFuture<'a, Result<mm_net::Authenticated, AuthError>> {
            Box::pin(async move {
                let mut a = self.0.initiate(conn, expected).await?;
                a.stated_kbps = self.1;
                Ok(a)
            })
        }
        fn respond<'a>(
            &'a self,
            conn: &'a quinn::Connection,
        ) -> mm_net::auth::BoxFuture<'a, Result<mm_net::auth::Responded, AuthError>> {
            Box::pin(async move {
                let mut a = self.0.respond(conn).await?;
                a.stated_kbps = self.1;
                Ok(a)
            })
        }
    }

    fn trust(name: &str) -> mm_net::SharedSecretTrust {
        mm_net::SharedSecretTrust::new(PeerId::for_test_name(name), [1; 32], [2; 32])
    }

    /// A session `a` dialled to `b` over loopback, with each end's
    /// authenticator stating `stated`: `b`'s end first.
    async fn pair(stated: Option<u64>) -> (Session, Session) {
        let sa = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let sb = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_b = sb.local_addr().unwrap();
        let ta = Arc::new(
            Transport::new(
                sa,
                EndpointSettings::new(mm_net::ALPN),
                Arc::new(Stating(trust("a"), stated)),
                1,
            )
            .unwrap(),
        );
        let tb = Arc::new(
            Transport::new(
                sb,
                EndpointSettings::new(mm_net::ALPN),
                Arc::new(Stating(trust("b"), stated)),
                2,
            )
            .unwrap(),
        );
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
        // Keep the transports alive with the sessions.
        std::mem::forget((ta, tb));
        (accept.await.unwrap(), dialled)
    }

    /// Sets the estimate of `peer`'s link to `kbps`, from two samples.
    fn estimate(inner: &Inner, peer: NodeId, kbps: f64) {
        let (now, t) = (inner.now(), inner.params.rate_timers());
        inner.with_rate(peer, |r| {
            r.on_samples(u64::MAX, &[kbps, kbps], now, &t);
            ((), true)
        });
    }

    /// §14.6: "512 means 'fast': its uses in §8.7 then change nothing".
    /// An estimate of 512 gives the dial plan of no estimate: no limit on
    /// a sign-in that still hears the peer (b), and no wait from the
    /// rate (a), here with the least wait between attempts at zero so
    /// that (a) would show.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_fast_estimate_changes_no_dial_rule() {
        let dir = tempfile::tempdir().unwrap();
        let mut params = NodeParams::for_tests();
        params.redial_min_wait = Duration::ZERO;
        let (node, inner) = node_b_with(dir.path(), Arc::new(trust("b")), params);
        let a = PeerId::for_test_name("a");
        let params = inner.params.clone();
        lock(&inner.peers).insert(a, Peer::new("a".into(), &params));
        let row = store::PeerRow {
            srtt_ms: Some(1000),
            backoff: 0,
        };
        inner.store().save_peer(a, row).unwrap();
        for handshake in [None, Some(ms(30)), Some(ms(6000))] {
            lock(&inner.peers).get_mut(&a).unwrap().handshake = handshake;
            // Any estimate from the round before goes stale.
            if let Some(r) = lock(&inner.rates).get_mut(&a) {
                r.est_at = 0;
            }
            let (_, none) = inner.dial_plan(a);
            assert_eq!(none.stuck_after, None);
            estimate(&inner, a, rate::FAST);
            assert_eq!(inner.link_rate(a), LinkRate::Estimated(rate::FAST));
            let (_, fast) = inner.dial_plan(a);
            assert_eq!(
                (fast.min_wait, fast.stuck_after, fast.handshake),
                (none.min_wait, none.stuck_after, none.handshake),
                "handshake {handshake:?}"
            );
            // Just under "fast", both rules apply.
            estimate(&inner, a, 400.0);
            let (_, slower) = inner.dial_plan(a);
            assert!(slower.stuck_after.is_some(), "handshake {handshake:?}");
            assert!(slower.min_wait > none.min_wait);
        }
        node.shutdown();
    }

    /// §8.7 (c): an estimated R sets only what sizes traffic, and the
    /// timers that end dials and sessions come from RTT and loss alone; a
    /// configured rate sets the whole class; "fast" changes nothing.
    #[test]
    fn an_estimate_sets_only_the_traffic_settings() {
        let wan_rtt = Some(ms(300));
        let wan = LinkClass::Wan.settings();
        let severe = LinkClass::Severe.settings();
        let s = link_settings(wan_rtt, None, LinkRate::Estimated(9.6));
        assert_eq!(s.class, LinkClass::Severe);
        assert_eq!(
            (s.max_frame, s.batch_window, s.offer_batch, s.receive_window),
            (
                severe.max_frame,
                severe.batch_window,
                severe.offer_batch,
                severe.receive_window
            )
        );
        assert_eq!(
            (s.initial_rtt, s.keep_alive, s.idle_timeout),
            (wan.initial_rtt, wan.keep_alive, wan.idle_timeout)
        );
        assert_eq!(
            link_settings(wan_rtt, None, LinkRate::Configured(9)),
            severe
        );
        assert_eq!(
            link_settings(wan_rtt, None, LinkRate::Estimated(512.0)),
            wan
        );
        // 40 kbit/s is constrained, not severe.
        let c = link_settings(wan_rtt, None, LinkRate::Estimated(40.0));
        assert_eq!(c.class, LinkClass::Constrained);
        assert_eq!(c.idle_timeout, wan.idle_timeout);
        // With no rate, a short RTT alone makes a LAN (row 44).
        assert_eq!(
            link_settings(Some(ms(2)), None, LinkRate::Unknown).class,
            LinkClass::Lan
        );
    }

    /// §8.7 (a) and (b) where no rate is configured: fresh attempts keep
    /// to an eighth of the estimated rate, never further apart than the
    /// longest wait; a heard sign-in may be joined past its limit only at
    /// 32 kbit/s and above, configured or estimated; a stale estimate is
    /// no rate.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_dial_rules_use_the_estimate_where_no_rate_is_configured() {
        let dir = tempfile::tempdir().unwrap();
        let (node, inner) = node_b(dir.path(), Arc::new(trust("b")));
        let a = PeerId::for_test_name("a");
        let params = inner.params.clone();
        lock(&inner.peers).insert(a, Peer::new("a".into(), &params));
        let row = store::PeerRow {
            srtt_ms: Some(1000),
            backoff: 0,
        };
        inner.store().save_peer(a, row).unwrap();

        let (_, r) = inner.dial_plan(a);
        assert_eq!(r.min_wait, params.redial_min_wait);
        assert_eq!(r.stuck_after, None);

        // 9.6 kbit/s: two datagrams take 2 s, attempts 16 s apart; no (b).
        estimate(&inner, a, 9.6);
        let (link, r) = inner.dial_plan(a);
        assert_eq!(r.min_wait, ms(16_000));
        assert_eq!(r.stuck_after, None);
        assert_eq!(link.class, LinkClass::Severe);
        assert_eq!(link.idle_timeout, params.link.idle_timeout.unwrap());

        // 2.4 kbit/s would be 64 s: capped at the longest wait.
        estimate(&inner, a, 2.4);
        assert_eq!(inner.dial_plan(a).1.min_wait, params.redial_max_wait);

        // 262 kbit/s: (b) applies. No handshake measured yet: three
        // remembered round trips, 3 s.
        estimate(&inner, a, 262.0);
        let (_, r) = inner.dial_plan(a);
        let want = rate::stuck_after(262.0, ms(3000), rate::SIGN_IN_BYTES);
        assert!(want.is_some());
        assert_eq!(r.stuck_after, want);
        // With a measured handshake, that one.
        lock(&inner.peers).get_mut(&a).unwrap().handshake = Some(ms(3500));
        let (_, r) = inner.dial_plan(a);
        assert_eq!(
            r.stuck_after,
            rate::stuck_after(262.0, ms(3500), rate::SIGN_IN_BYTES)
        );

        // A configured rate wins over the estimate, also for (b).
        lock(&inner.peers).get_mut(&a).unwrap().link_rate_kbps = Some(64);
        let (_, r) = inner.dial_plan(a);
        assert_eq!(
            r.stuck_after,
            rate::stuck_after(64.0, ms(3500), rate::SIGN_IN_BYTES)
        );
        lock(&inner.peers).get_mut(&a).unwrap().link_rate_kbps = Some(9);
        assert_eq!(inner.dial_plan(a).1.stuck_after, None);
        lock(&inner.peers).get_mut(&a).unwrap().link_rate_kbps = None;

        // A stale estimate is none.
        lock(&inner.rates).get_mut(&a).unwrap().est_at = 0;
        let (_, r) = inner.dial_plan(a);
        assert_eq!((r.min_wait, r.stuck_after), (params.redial_min_wait, None));
        node.shutdown();
    }

    /// A dial that knows nothing of its link waits for the peer's first
    /// answer at least as long as QUIC lets the server side wait (nine of
    /// its initial RTTs), however short an idle timeout the node sets; one
    /// with a remembered round trip or a configured rate keeps the node's
    /// own. No estimate is read for it, and the shipped timeout is longer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_first_dial_waits_nine_server_initial_rtts_for_the_first_answer() {
        let dir = tempfile::tempdir().unwrap();
        let (node, inner) = node_b(dir.path(), Arc::new(trust("b")));
        let a = PeerId::for_test_name("a");
        let params = inner.params.clone();
        let short = params.link.idle_timeout.unwrap();
        let first = first_contact_wait(params.server_initial_rtt);
        assert_eq!(first, Duration::from_secs(9));
        assert!(short < first);
        lock(&inner.peers).insert(a, Peer::new("a".into(), &params));

        let (link, r) = inner.dial_plan(a);
        assert_eq!(link.idle_timeout, first);
        assert_eq!(r.give_up, inner.dial_limit(&link));
        // Not by an estimate: the same with one.
        estimate(&inner, a, 9.6);
        assert_eq!(inner.dial_plan(a).0.idle_timeout, first);
        // A configured rate sets the class: the node's own timeout.
        lock(&inner.peers).get_mut(&a).unwrap().link_rate_kbps = Some(100_000);
        assert_eq!(inner.dial_plan(a).0.idle_timeout, short);
        lock(&inner.peers).get_mut(&a).unwrap().link_rate_kbps = None;
        // A remembered round trip: the node's own.
        let row = store::PeerRow {
            srtt_ms: Some(40),
            backoff: 0,
        };
        inner.store().save_peer(a, row).unwrap();
        assert_eq!(inner.dial_plan(a).0.idle_timeout, short);
        node.shutdown();

        // The shipped timers are longer than the wait: unchanged.
        let dir = tempfile::tempdir().unwrap();
        let (node, inner) = node_b_with(dir.path(), Arc::new(trust("b")), NodeParams::default());
        lock(&inner.peers).insert(a, Peer::new("a".into(), &inner.params));
        assert_eq!(
            inner.dial_plan(a).0.idle_timeout,
            LinkClass::Wan.settings().idle_timeout
        );
        node.shutdown();
    }

    /// §8.5 op 15: `size` zero bytes in one answer, at most one per
    /// session per `probe_answer_gap` (status 4 with `retry_after_ms`
    /// after), and status 3 above 4500.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_link_probe_is_answered_once_a_gap_and_never_above_4500() {
        let dir = tempfile::tempdir().unwrap();
        let (node, inner) = node_b(dir.path(), Arc::new(trust("b")));
        let (accepted, dialled) = pair(None).await;
        inner.register_session(accepted);
        let probe = |size| Request::new(op::LINK_PROBE, Value::map([(0, Value::Uint(size))]));
        let t = Duration::from_secs(5);
        let big = dialled.call(&probe(4501), prio::STATE, t).await.unwrap();
        assert_eq!(big.status, status::TOO_LARGE);
        let ok = dialled.call(&probe(3480), prio::STATE, t).await.unwrap();
        assert!(ok.is_ok());
        assert_eq!(
            ok.body.get(0).and_then(Value::as_bytes),
            Some(&[0u8; 3480][..])
        );
        let again = dialled.call(&probe(3480), prio::STATE, t).await.unwrap();
        assert_eq!(again.status, status::RATE_LIMITED);
        let wait = again.retry_after_ms.unwrap();
        assert!(wait > 0 && wait <= 5000, "{wait}");
        node.shutdown();
    }

    /// §14.6: the rate a peer states counts from the next dial and only
    /// lowers R; a session this node dialled that reached the peer at
    /// another host makes the estimate stale, one the peer dialled never.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stated_rate_lowers_r_and_another_dialled_host_drops_it() {
        let dir = tempfile::tempdir().unwrap();
        let (node, inner) = node_b(dir.path(), Arc::new(Stating(trust("b"), Some(5))));
        let a = PeerId::for_test_name("a");
        estimate(&inner, a, 50.0);
        assert_eq!(inner.link_rate(a), LinkRate::Estimated(50.0));
        // `a` dialled: `b` keeps what `a` stated.
        let (accepted, _dialled) = pair(Some(5)).await;
        inner.register_session(accepted.clone());
        assert_eq!(inner.link_rate(a), LinkRate::Estimated(5.0));
        // A higher one is ignored.
        inner.with_rate(a, |r| {
            r.on_stated(Some(80), 0);
            ((), false)
        });
        assert_eq!(inner.link_rate(a), LinkRate::Estimated(50.0));
        // A session `b` dialled sets the host; the next one at another
        // host makes the estimate stale. A session `a` dialled from
        // anywhere does not.
        accepted.close(close::NORMAL, b"");
        let (_, mine) = pair(None).await;
        let me = PeerId::for_test_name("b");
        assert!(mine.initiated_by_us() && mine.peer() == me);
        inner.with_rate(a, |r| {
            r.last_host = Some("127.0.0.1".into());
            ((), false)
        });
        inner.watch_rate(&accepted);
        assert!(matches!(inner.link_rate(a), LinkRate::Estimated(_)));
        inner.with_rate(a, |r| {
            r.last_host = Some("192.0.2.9".into());
            ((), false)
        });
        inner.watch_rate(&accepted);
        assert!(
            matches!(inner.link_rate(a), LinkRate::Estimated(_)),
            "a session the peer dialled never changes the host"
        );
        // A session this side dialled, at the host it reached last: the
        // estimate stands. At another host it goes stale.
        estimate(&inner, me, 50.0);
        inner.with_rate(me, |r| {
            r.last_host = Some("127.0.0.1".into());
            ((), false)
        });
        inner.watch_rate(&mine);
        assert_eq!(inner.link_rate(me), LinkRate::Estimated(50.0));
        inner.with_rate(me, |r| {
            r.last_host = Some("192.0.2.9".into());
            ((), false)
        });
        inner.watch_rate(&mine);
        assert_eq!(inner.link_rate(me), LinkRate::Unknown);
        node.shutdown();
    }

    /// §14.6: probes go on a link with no other traffic, so none until
    /// the session has settled (up two keep-alive intervals).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_first_probe_waits_until_the_session_settles() {
        let dir = tempfile::tempdir().unwrap();
        let (node, inner) = node_b(dir.path(), Arc::new(trust("b")));
        let a = PeerId::for_test_name("a");
        let (accepted, _dialled) = pair(None).await;
        inner.register_session(accepted.clone());
        let probed = |inner: &Inner| lock(&inner.rates).get(&a).and_then(|r| r.last_probe);
        tokio::spawn(link_probe(inner.clone(), accepted.clone()));
        // Two keep-alive intervals are 1.4 s in tests.
        tokio::time::sleep(ms(300)).await;
        assert_eq!(probed(&inner), None, "no probe on a session just up");
        tokio::time::sleep(ms(1200)).await;
        assert!(probed(&inner).is_some(), "a settled session probes");
        node.shutdown();
    }

    /// §14.6: a settled session (Ready, up two keep-alive intervals) sets
    /// the path floor; a settled one whose minimum RTT is under half
    /// another session's floor makes the estimate stale.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_settled_session_sets_the_floor_and_shows_a_changed_path() {
        let dir = tempfile::tempdir().unwrap();
        let (node, inner) = node_b(dir.path(), Arc::new(trust("b")));
        let a = PeerId::for_test_name("a");
        estimate(&inner, a, 9.6);
        let (accepted, _dialled) = pair(None).await;
        inner.register_session(accepted.clone());
        // Not settled yet: no floor.
        inner.reclassify(&accepted);
        assert_eq!(lock(&inner.rates).get(&a).unwrap().floor_us, None);
        // Two keep-alive intervals (1.4 s in tests) later it is.
        tokio::time::sleep(ms(1500)).await;
        inner.reclassify(&accepted);
        let floor = lock(&inner.rates).get(&a).unwrap().floor_us;
        assert!(floor.is_some_and(|f| f < 50_000), "{floor:?}");
        assert!(matches!(inner.link_rate(a), LinkRate::Estimated(_)));
        // Another session's floor far above this one's minimum RTT (under
        // half of it): the path changed.
        inner.with_rate(a, |r| {
            r.floor_us = Some(10_000_000);
            r.floor_session = None;
            ((), false)
        });
        inner.reclassify(&accepted);
        assert_eq!(inner.link_rate(a), LinkRate::Unknown);
        node.shutdown();
    }
}

#[cfg(test)]
mod refusal_log_tests {
    use super::*;

    #[test]
    fn the_refusal_log_keeps_the_latest_and_counts_what_it_drops() {
        let mut log = RefusalLog::default();
        for i in 0..REFUSAL_LOG as u32 + 3 {
            log.push(0x10 + i % 2);
        }
        assert_eq!(log.codes.len(), REFUSAL_LOG);
        assert_eq!(log.dropped, 3);
        assert_eq!(log.total(), REFUSAL_LOG as u64 + 3);
        // A reader that saw all but the last two gets exactly those.
        let (lost, new) = log.since(log.total() - 2);
        assert_eq!((lost, new.len()), (0, 2));
        // One that saw only the first gets the two dropped since as lost.
        let (lost, new) = log.since(1);
        assert_eq!((lost, new.len()), (2, REFUSAL_LOG));
    }
}

/// Steps of the node's start-up and its housekeeping loop that no other
/// fast test takes.
#[cfg(test)]
mod start_tests {
    use super::*;
    use crate::item::{TestCodec, TestItem};

    /// A node `b` on loopback with `params`, and its inner state.
    fn node_b(dir: &std::path::Path, params: NodeParams) -> (NodeHandle, Arc<Inner>) {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut config = NodeConfig::new("b", PeerId::for_test_name("b"), dir);
        config.params = params;
        let auth = mm_net::SharedSecretTrust::new(PeerId::for_test_name("b"), [1; 32], [2; 32]);
        let node = Node::start(
            config,
            socket,
            Arc::new(auth),
            Arc::new(TestCodec),
            Arc::new(SystemClock),
            tokio_spawner(),
        )
        .unwrap();
        let inner = node.inner.upgrade().unwrap();
        (node, inner)
    }

    /// Design §8.3: the refusal bounds the operator sets reach the network
    /// layer that counts refusals and blocks a rogue's address or host.
    /// Each is set apart from the endpoint's own default, so one left
    /// behind shows.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_refusal_bounds_reach_the_endpoint() {
        let dir = tempfile::tempdir().unwrap();
        let default = EndpointSettings::new(mm_net::ALPN);
        let mut params = NodeParams::for_tests();
        params.refusals_per_minute = default.refusals_per_minute + 7;
        params.refusals_per_minute_per_host = default.refusals_per_minute_per_host + 11;
        params.refusal_block = default.refusal_block + Duration::from_secs(13);
        params.refusal_delay = (
            default.refusal_delay.0 + Duration::from_millis(17),
            default.refusal_delay.1 + Duration::from_millis(19),
        );
        let (node, inner) = node_b(dir.path(), params.clone());
        let set = inner.transport.settings();
        assert_eq!(set.refusals_per_minute, params.refusals_per_minute);
        assert_eq!(
            set.refusals_per_minute_per_host,
            params.refusals_per_minute_per_host
        );
        assert_eq!(set.refusal_block, params.refusal_block);
        assert_eq!(set.refusal_delay, params.refusal_delay);
        node.shutdown();
    }

    /// An acceptance owed for mail whose ttl has passed is dropped, not
    /// queued: its origin has given up on it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn housekeeping_drops_the_owed_acceptance_of_expired_mail() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        let now = SystemClock.now_ms();
        let item = TestItem::mail(a, b, [1; 16], now - 1, "filed, then it expired");
        let bytes = item.encode();
        let eid = TestCodec.id(&bytes);
        {
            let mut store = Store::open(&dir.path().join("node.db")).unwrap();
            store
                .file(&eid, &bytes, &item.meta, Some(a), now - 60_000)
                .unwrap();
        }
        let (node, inner) = node_b(dir.path(), NodeParams::for_tests());
        let start = Instant::now();
        while !inner
            .store()
            .unsent_acceptances(i64::MAX as u64, i64::MAX as u64, 64)
            .unwrap()
            .is_empty()
        {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "housekeeping never dropped the owed acceptance"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // A queued acceptance would carry the mail's ttl, so the same pass
        // or the next would expire it.
        tokio::time::sleep(NodeParams::for_tests().tick * 3).await;
        assert_eq!(node.stats().unwrap().expired, 0, "an acceptance was queued");
        let back = TestCodec.accept_receipt(eid, &item.meta, b).unwrap();
        assert_eq!(node.lookup(&TestCodec.id(&back)).unwrap(), Held::Unknown);
        node.shutdown();
    }

    /// Design §18.1: what was committed and not sent is sent from the
    /// database. Mail filed here before a crash, whose acceptance was
    /// noted unsent and never queued, gets its acceptance queued toward
    /// its origin by housekeeping after the restart, with no peer to
    /// re-offer it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn housekeeping_queues_an_acceptance_a_crash_left_unsent() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        let now = SystemClock.now_ms();
        let item = TestItem::mail(a, b, [1; 16], now + 3_600_000, "filed, then a crash");
        let bytes = item.encode();
        let eid = TestCodec.id(&bytes);
        {
            // The filing committed a minute ago; the node stopped before
            // queuing the acceptance.
            let mut store = Store::open(&dir.path().join("node.db")).unwrap();
            let filing = store.file(&eid, &bytes, &item.meta, Some(a), now - 60_000);
            assert!(filing.unwrap().newly);
            assert_eq!(store.unsent_acceptances(now, now, 64).unwrap(), vec![eid]);
        }
        let (node, inner) = node_b(dir.path(), NodeParams::for_tests());
        let back = TestCodec.accept_receipt(eid, &item.meta, b).unwrap();
        let back = TestCodec.id(&back);
        let start = Instant::now();
        while !inner
            .store()
            .unsent_acceptances(i64::MAX as u64, i64::MAX as u64, 64)
            .unwrap()
            .is_empty()
        {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "housekeeping never queued the unsent acceptance"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            matches!(
                node.lookup(&back).unwrap(),
                Held::Item {
                    is_origin: true,
                    ..
                }
            ),
            "the acceptance is queued here as its origin"
        );
        node.shutdown();
    }
}
