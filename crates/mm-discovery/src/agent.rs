//! The running discovery of one node: it beacons, reads beacons and dials
//! the allied nodes it recognises, finds the mesh as a joiner, hands the
//! discovery key on inside sessions, rotates it, and keeps the active set
//! of neighbours (design §7, §6.7 step 5).
//!
//! [`Discovery`] owns no transport. It dials through a [`Dialer`] (the
//! node, see [`crate::glue`]), hears and sends beacons through a
//! [`Lan`], and is told of each authenticated session with
//! [`Discovery::on_session`].
//!
//! Lock order. Discovery shares the node's trust set (an `RwLock`) with
//! the authenticator, and std's `RwLock` lets no new reader in while a
//! writer waits, so one order holds everywhere the two meet: the trust
//! set first, then discovery's `state`, never the other way round. No
//! code here asks for the trust set while it holds `state`: what needs
//! both reads the trust set first ([`Discovery::lock_with_trust`]) and
//! passes the guard down. [`Discovery::hello`], which the authenticator
//! calls during a handshake, takes no lock at all.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, RwLockReadGuard};
use std::time::{Duration, Instant};

use mm_admission::NodeId;
use mm_admission::beacon::{self, DiscKey, FLAG_JOINERS, FLAG_RENDEZVOUS, Listener};
use mm_admission::ids::Kid;
use mm_admission::net::Clock;
use mm_admission::object::{Body, ObjectType, revoke};
use mm_admission::rng::OsRng;
use mm_admission::trust::{Judge, NodeStatus, TrustSet};
use mm_net::rpc::{prio, status};
use mm_net::{PeerId, Request, Response, Session, Value};
use mm_node::Spawner;
use tokio::sync::Notify;

use crate::joiner::{self, StaleProbes};
use crate::keys::{self, KeyRing, Offer, Rotation};
use crate::lan::{BoxFuture, Lan};
use crate::params::DiscoveryParams;
use crate::schedule::BeaconSchedule;
use crate::select::{self, Candidate};
use crate::store::{KeyStore, Saved, StoreError};
use crate::wire;

/// How discovery reaches peers: the node it runs in.
pub trait Dialer: Send + Sync + 'static {
    /// Keep a session with `node` at `addr`: it becomes a neighbour,
    /// redialled with backoff, and is dialled now if no session is up.
    fn dial(&self, node: NodeId, name: &str, addr: SocketAddr);

    /// Dial `addr` once, expecting `node`; true if a session is up after.
    /// Nothing is kept on failure.
    fn probe(&self, node: NodeId, name: &str, addr: SocketAddr) -> BoxFuture<'_, bool>;

    /// The nodes with a live session now.
    fn connected(&self) -> Vec<NodeId>;
}

/// Answers the dialable address of a node learned from a PeerRecord or a
/// kit contact. Outside tests none is set and the signed addresses are
/// dialled; in the acceptance harness every peer sits behind a relay whose
/// address differs per viewer, so a resolver gives that instead (and
/// nothing for a stale contact). Beacon addresses never go through it.
pub type Resolver = Arc<dyn Fn(&NodeId) -> Option<SocketAddr> + Send + Sync>;

/// Where a node learned the address of its first session's peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactSource {
    /// A kit contact's PeerRecord (§7.6 b).
    Kit,
    /// A PeerRecord from mesh state, or an address set by the operator.
    Record,
    /// A LAN beacon (§7.2, §7.6 a), including a stale-key attempt.
    Beacon,
    /// The peer dialled this node.
    Inbound,
}

/// The first authenticated session a node had.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstContact {
    pub peer: NodeId,
    pub via: ContactSource,
}

/// Counters, for logs and tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryStats {
    pub beacons_sent: u64,
    /// Datagrams heard on the LAN.
    pub datagrams_heard: u64,
    /// Beacons whose tag verified under a key held.
    pub tags_verified: u64,
    /// Beacons that named an allied node (tag, replay and hint passed).
    pub beacons_recognised: u64,
    /// Dials started because of a beacon.
    pub beacon_dials: u64,
    /// Stale-key attempts started (§7.6).
    pub stale_attempts: u64,
    pub keys_sent: u64,
    pub keys_adopted: u64,
    /// Op-13 requests refused (not allied, malformed, or an epoch above
    /// the cap, §7.3).
    pub keys_refused: u64,
    /// Op-13 keys answered "later" (status 4): the adoption gap or the cap.
    pub keys_deferred: u64,
    /// Op-13 calls the peer answered BUSY: its trust sync with this node
    /// was not done yet (§7.3, §9.4). The key is offered again.
    pub keys_busy: u64,
    pub rotations: u64,
    pub reviews: u64,
}

#[derive(Default)]
struct Counters {
    beacons_sent: AtomicU64,
    datagrams_heard: AtomicU64,
    tags_verified: AtomicU64,
    beacons_recognised: AtomicU64,
    beacon_dials: AtomicU64,
    stale_attempts: AtomicU64,
    keys_sent: AtomicU64,
    keys_adopted: AtomicU64,
    keys_refused: AtomicU64,
    keys_deferred: AtomicU64,
    keys_busy: AtomicU64,
    rotations: AtomicU64,
    reviews: AtomicU64,
}

fn add(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

/// How one node runs discovery.
#[derive(Clone, Debug)]
pub struct DiscoveryConfig {
    /// This node.
    pub me: NodeId,
    pub params: DiscoveryParams,
    /// Beacon flag bit 0: this node accepts joiners (§7.2).
    pub accepts_joiners: bool,
    /// Beacon flag bit 1: this node is a rendezvous node (§7.5).
    pub rendezvous: bool,
    /// The join kit's contacts, in kit order: whom a joiner with a stale
    /// key tries at an address it cannot verify (§7.6).
    pub contacts: Vec<NodeId>,
    /// Whether the node starts as a joiner: no session yet with the mesh.
    /// Stale-key attempts happen only until its first session.
    pub joining: bool,
}

impl DiscoveryConfig {
    pub fn new(me: NodeId) -> Self {
        Self {
            me,
            params: DiscoveryParams::default(),
            accepts_joiners: true,
            rendezvous: false,
            contacts: Vec::new(),
            joining: false,
        }
    }
}

#[derive(Clone, Debug)]
struct Allied {
    node: NodeId,
    name: String,
    operator: Kid,
}

struct State {
    ring: Option<KeyRing>,
    rotation: Rotation,
    listener: Listener,
    probes: StaleProbes,
    /// The allied nodes the hint is computed over, self excluded.
    allied: Vec<Allied>,
    allied_at: Option<Instant>,
    trust_len: usize,
    /// The revocations and suspension votes acted on, by object id: one
    /// in the trust set that is not here is news (stored, §18.1). Ids are
    /// kept after the trust set prunes their objects, so an object that
    /// comes back is not news again. News about an operator plans a
    /// rotation at once; news about a node does once it removes the node
    /// (`removed`).
    revocations: BTreeSet<[u8; 32]>,
    /// The nodes that a held Revocation or suspension vote names and that
    /// are not allied, acted on (stored, §18.1): one that is not here plans
    /// a rotation (§7.3), once each time the set grows, however it grew:
    /// a new Revocation or vote, or what gives one stored earlier its power
    /// (rule K, §6.8), arriving later. None until the first look on a
    /// node's first start (or its first with a store kept before this
    /// set was), which acts on nothing.
    removed: Option<BTreeSet<NodeId>>,
    /// Last beacon address and dial time per node heard.
    beacon_dials: HashMap<NodeId, (SocketAddr, Instant)>,
    /// Nodes reached, or being tried, by a stale-key attempt.
    probed: HashSet<NodeId>,
    /// Authenticated sessions, for handing on a new key.
    live: Vec<Session>,
    joined: bool,
    first: Option<FirstContact>,
    /// Addresses learned for each node: beacon, kit or record.
    addrs: HashMap<NodeId, SocketAddr>,
    /// The address each node was last handed to the dialer at by a
    /// review: the node redials it with backoff from then on.
    dialled: HashMap<NodeId, SocketAddr>,
    next_review: Instant,
    /// Where the ring, the planned rotation and `revocations` are kept
    /// (§18.1); none for a discovery that keeps nothing.
    store: Option<KeyStore>,
    /// What was last written to `store`.
    saved: Option<Saved>,
}

/// One node's discovery.
pub struct Discovery {
    config: DiscoveryConfig,
    trust: Arc<RwLock<TrustSet>>,
    clock: Clock,
    state: Mutex<State>,
    counters: Arc<Counters>,
    /// The newest epoch held, plus one (0: no key), kept beside `state` so
    /// that the Hello needs no lock. Written under `state` whenever the
    /// ring changes.
    epoch_plus_one: Arc<AtomicU64>,
    /// The first 8 bytes of the newest key, written with `epoch_plus_one`,
    /// so a resend stops once an equal-epoch key replaced the one sent.
    key_tag: Arc<AtomicU64>,
    /// Set by the first `start`; a later call does nothing.
    started: AtomicBool,
    dialer: OnceLock<Arc<dyn Dialer>>,
    resolver: OnceLock<Resolver>,
    spawn: OnceLock<Spawner>,
    wake: Notify,
}

impl fmt::Debug for Discovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Discovery")
            .field("me", &self.config.me)
            .field("epoch", &self.epoch())
            .finish_non_exhaustive()
    }
}

fn peer_kid(p: PeerId) -> NodeId {
    Kid(p.0)
}

impl Discovery {
    /// A discovery that keeps nothing on disk: it starts on `key` at
    /// every start, and what it held before is no news. For tests and
    /// tools; a node uses [`Self::open`].
    ///
    /// `key`: the discovery key the node starts with (its kit's), if any.
    /// `trust`: the node's live trust set, shared with its authenticator.
    pub fn new(
        config: DiscoveryConfig,
        key: Option<DiscKey>,
        trust: Arc<RwLock<TrustSet>>,
        clock: Clock,
    ) -> Arc<Self> {
        Self::build(config, key, trust, clock, None, None).0
    }

    /// A node's discovery, kept in `discovery.db` in `data_dir` (§18.1,
    /// row 36). On a first start it begins on `key` (its kit's), as
    /// [`Self::new`]; on a later one it goes on from what it stored: its
    /// keys, when they began, its last adoption, its planned rotation, the
    /// revocations and suspensions it acted on and the nodes it found
    /// removed, so a restart between learning of a revocation and rotating
    /// still rotates, and a key held above the epoch cap stays held over.
    /// `key` then replaces the stored key only when it is greater and
    /// within the cap (an operator's newer kit), or when none is stored.
    /// Revocations and suspensions of operators in `trust` that it has not
    /// acted on, and nodes removed that it has not acted on, plan a
    /// rotation at once. Times stored by a
    /// clock that ran ahead are brought back to now.
    ///
    /// A database that cannot be read (damaged, or of a newer schema) is an
    /// error, as for the node's other stores: the node does not start on a
    /// guess.
    pub fn open(
        config: DiscoveryConfig,
        key: Option<DiscKey>,
        trust: Arc<RwLock<TrustSet>>,
        clock: Clock,
        data_dir: &Path,
    ) -> Result<Arc<Self>, StoreError> {
        let store = KeyStore::open_in(data_dir)?;
        let saved = store.load()?;
        // What the node starts on (a newer start key, a rotation planned
        // for news) is on disk before anything is handed on, or it does
        // not start.
        match Self::build(config, key, trust, clock, Some(store), saved) {
            (d, true) => Ok(d),
            (_, false) => Err(StoreError(
                "could not store the discovery state at start".into(),
            )),
        }
    }

    fn build(
        config: DiscoveryConfig,
        key: Option<DiscKey>,
        trust: Arc<RwLock<TrustSet>>,
        clock: Clock,
        store: Option<KeyStore>,
        saved: Option<Saved>,
    ) -> (Arc<Self>, bool) {
        let now = clock().0;
        let joined = !config.joining;
        let review = Instant::now() + config.params.review_interval;
        let (ring, rotation) = match &saved {
            Some(s) => {
                let ring = match (s.ring.clone(), key) {
                    (Some(mut parts), key) => {
                        // A clock that ran ahead when these were stored:
                        // they count from now (the plan's time is handled
                        // by `Rotation::due`).
                        parts.began_ms = parts.began_ms.min(now);
                        if let Some((_, replaced)) = parts.previous.as_mut() {
                            *replaced = (*replaced).min(now);
                        }
                        let mut ring = KeyRing::from_parts(parts);
                        if let Some(k) = key {
                            ring.take_start_key(k, now, &config.params);
                        }
                        Some(ring)
                    }
                    (None, key) => key.map(|k| KeyRing::new(k, now)),
                };
                (ring, Rotation::from_planned(s.rotation))
            }
            None => (key.map(|k| KeyRing::new(k, now)), Rotation::default()),
        };
        let acted_on = saved.as_ref().map(|s| s.acted.clone());
        let removed = saved.as_ref().and_then(|s| s.removed.clone());
        let d = Arc::new(Self {
            trust,
            clock,
            state: Mutex::new(State {
                ring,
                rotation,
                listener: Listener::new(),
                probes: StaleProbes::new(),
                allied: Vec::new(),
                allied_at: None,
                trust_len: usize::MAX,
                revocations: BTreeSet::new(),
                removed,
                beacon_dials: HashMap::new(),
                probed: HashSet::new(),
                live: Vec::new(),
                joined,
                first: None,
                addrs: HashMap::new(),
                dialled: HashMap::new(),
                next_review: review,
                store,
                saved: None,
            }),
            counters: Arc::default(),
            epoch_plus_one: Arc::new(AtomicU64::new(0)),
            key_tag: Arc::new(AtomicU64::new(0)),
            started: AtomicBool::new(false),
            dialer: OnceLock::new(),
            resolver: OnceLock::new(),
            spawn: OnceLock::new(),
            wake: Notify::new(),
            config,
        });
        // On a first start, what is already held is no news: only
        // revocations learned later, and nodes removed later, start a
        // rotation. On a later one, those beyond the ones acted on are news
        // (learned just before a crash, or while the node was down), and
        // plan a rotation now.
        let stored = {
            let (trust, mut st) = d.lock_with_trust();
            let held = revocation_ids(&trust);
            if let Some(acted) = acted_on {
                // A store kept before removed nodes were: the nodes that
                // revocations it acted on name, and that are removed now,
                // are its baseline; those that only news names are news.
                if st.removed.is_none() {
                    let (tau, clock) = (d.clock)();
                    let judge = trust.judge(tau, clock);
                    st.removed = Some(
                        held.iter()
                            .filter(|(oid, _)| acted.contains(*oid))
                            .filter_map(|(_, node)| *node)
                            // Acted on, so taken as removed then: one out
                            // of date now stays so.
                            .filter(|n| is_removed(&judge.node(n), true))
                            .collect(),
                    );
                }
                st.revocations = acted;
                d.note_news(&trust, &mut st, &held, now);
            }
            st.revocations.extend(held.into_keys());
            d.refresh_allied(&trust, &mut st, true);
            drop(trust);
            st.saved = saved;
            let stored = d.persist(&mut st);
            d.note_epoch(&st);
            stored
        };
        (d, stored)
    }

    /// Writes the ring, the planned rotation, and the revocations and
    /// removed nodes acted on when they changed since the last write
    /// (§18.1). Call under `state` before a new key is handed on; a plan
    /// or removal noted on a beacon is written at the next tick, and a
    /// crash before then finds it again at the next start. Returns
    /// false when the write failed: the caller undoes a new key rather
    /// than hand on one that is not on disk, and the write is tried again
    /// at the next change or tick.
    fn persist(&self, st: &mut State) -> bool {
        let Some(store) = st.store.as_mut() else {
            return true;
        };
        let now = Saved {
            ring: st.ring.as_ref().map(KeyRing::parts),
            rotation: st.rotation.planned(),
            acted: st.revocations.clone(),
            removed: st.removed.clone(),
        };
        if st.saved.as_ref() == Some(&now) {
            return true;
        }
        match store.save(&now) {
            Ok(()) => {
                st.saved = Some(now);
                true
            }
            Err(e) => {
                tracing::warn!(me = %self.config.me, error = %e, "could not store the discovery state");
                false
            }
        }
    }

    /// The planned rotation: when, and its baseline epoch (§7.3).
    pub fn planned_rotation(&self) -> Option<(u64, u32)> {
        self.lock().rotation.planned()
    }

    /// Discovery's own state alone. Never ask for the trust set while
    /// holding it: use [`Self::lock_with_trust`] instead.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The trust set, then discovery's state: the one order in which the
    /// two are ever held together (see the module's "Lock order").
    fn lock_with_trust(&self) -> (RwLockReadGuard<'_, TrustSet>, MutexGuard<'_, State>) {
        let trust = self.trust.read().unwrap_or_else(PoisonError::into_inner);
        let st = self.lock();
        (trust, st)
    }

    /// Mirrors the ring's epoch for the lock-free Hello. Call under
    /// `state` after every change to the ring.
    fn note_epoch(&self, st: &State) {
        let e = st.ring.as_ref().map_or(0, |r| u64::from(r.epoch()) + 1);
        let tag = st.ring.as_ref().map_or(0, |r| key_tag(r.current()));
        self.key_tag.store(tag, Ordering::Release);
        self.epoch_plus_one.store(e, Ordering::Release);
    }

    fn held_epoch(&self) -> Option<u32> {
        match self.epoch_plus_one.load(Ordering::Acquire) {
            0 => None,
            e => u32::try_from(e - 1).ok(),
        }
    }

    fn now_ms(&self) -> u64 {
        (self.clock)().0
    }

    fn go(&self, f: impl std::future::Future<Output = ()> + Send + 'static) {
        match self.spawn.get() {
            Some(s) => s(Box::pin(f)),
            None => {
                tokio::spawn(f);
            }
        }
    }

    /// Starts discovery: dials the kit contacts' recorded addresses
    /// (through `resolver`, if set), and, with a LAN, beacons and listens.
    /// Call once, after the node is up.
    pub fn start(
        self: &Arc<Self>,
        dialer: Arc<dyn Dialer>,
        lan: Option<Arc<dyn Lan>>,
        resolver: Option<Resolver>,
        spawn: Spawner,
    ) {
        // One flag claims the start, so two racing calls cannot each set
        // half of what the loops need.
        if self.started.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.dialer.set(dialer);
        let _ = self.spawn.set(spawn);
        if let Some(r) = resolver {
            let _ = self.resolver.set(r);
        }
        self.dial_contacts();
        self.lock().next_review = Instant::now();
        self.go(tick_loop(self.clone()));
        if let Some(lan) = lan {
            self.go(beacon_loop(self.clone(), lan.clone()));
            self.go(listen_loop(self.clone(), lan));
        }
    }

    /// §7.6 (b): every recorded address of every kit contact.
    fn dial_contacts(&self) {
        let resolver = self.resolver.get();
        let Some(dialer) = self.dialer.get() else {
            return;
        };
        let targets: Vec<(NodeId, String, SocketAddr)> = {
            let (trust, st) = self.lock_with_trust();
            self.config
                .contacts
                .iter()
                .filter(|c| **c != self.config.me)
                .flat_map(|c| {
                    let name = st
                        .allied
                        .iter()
                        .find(|a| a.node == *c)
                        .map_or_else(|| c.to_string(), |a| a.name.clone());
                    let addrs: Vec<SocketAddr> = match resolver {
                        Some(r) => r(c).into_iter().collect(),
                        None => trust
                            .peer_record(c)
                            .map(joiner::record_addrs)
                            .unwrap_or_default(),
                    };
                    addrs.into_iter().map(move |a| (*c, name.clone(), a))
                })
                .collect()
        };
        // The node keeps one address per neighbour: the first becomes the
        // neighbour's, and the others are each tried once, in order, until
        // a session is up.
        let mut others: Vec<(NodeId, String, Vec<SocketAddr>)> = Vec::new();
        let mut st = self.lock();
        for (node, name, addr) in targets {
            match others.iter_mut().find(|(n, _, _)| *n == node) {
                Some((_, _, rest)) => rest.push(addr),
                None => {
                    st.dialled.insert(node, addr);
                    dialer.dial(node, &name, addr);
                    others.push((node, name, Vec::new()));
                }
            }
        }
        drop(st);
        for (node, name, rest) in others {
            if rest.is_empty() {
                continue;
            }
            let dialer = dialer.clone();
            let wait = self.config.params.contact_fallback;
            self.go(async move {
                tokio::time::sleep(wait).await;
                for addr in rest {
                    if dialer.connected().contains(&node) || dialer.probe(node, &name, addr).await {
                        break;
                    }
                }
            });
        }
    }

    /// The timers and limits this discovery runs with.
    pub fn params(&self) -> &DiscoveryParams {
        &self.config.params
    }

    /// The newest discovery-key epoch held (0: none).
    pub fn epoch(&self) -> u32 {
        self.held_epoch().unwrap_or(0)
    }

    /// The newest discovery key held.
    pub fn current_key(&self) -> Option<DiscKey> {
        self.lock().ring.as_ref().map(|r| r.current().clone())
    }

    /// This node's Hello entries (§8.4): key 7, its newest epoch, absent
    /// while it holds no key or one above its epoch cap (§7.3, row 36: a
    /// held-over key counts as none, so peers send theirs). Give it to the
    /// authenticator ([`crate::glue::hello_source`]). Takes no lock, so the
    /// authenticator may call it in any state.
    pub fn hello(&self) -> mm_admission::cbor::Value {
        match keys::stated_epoch(self.held_epoch(), self.now_ms(), &self.config.params) {
            Some(e) => mm_admission::cbor::Value::map([wire::hello_entry(e)]),
            None => mm_admission::cbor::Value::Map(Vec::new()),
        }
    }

    pub fn stats(&self) -> DiscoveryStats {
        let c = &self.counters;
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        DiscoveryStats {
            beacons_sent: g(&c.beacons_sent),
            datagrams_heard: g(&c.datagrams_heard),
            tags_verified: g(&c.tags_verified),
            beacons_recognised: g(&c.beacons_recognised),
            beacon_dials: g(&c.beacon_dials),
            stale_attempts: g(&c.stale_attempts),
            keys_sent: g(&c.keys_sent),
            keys_adopted: g(&c.keys_adopted),
            keys_refused: g(&c.keys_refused),
            keys_deferred: g(&c.keys_deferred),
            keys_busy: g(&c.keys_busy),
            rotations: g(&c.rotations),
            reviews: g(&c.reviews),
        }
    }

    /// The node's first authenticated session, and where its address came
    /// from.
    pub fn first_contact(&self) -> Option<FirstContact> {
        self.lock().first.clone()
    }

    /// Whether `node` is allied now in this node's trust set.
    pub fn is_allied(&self, node: &NodeId) -> bool {
        let (tau, clock) = (self.clock)();
        self.trust
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .judge(tau, clock)
            .node(node)
            .is_allied()
    }

    // ----- trust -----

    /// Rebuilds the hint list when the trust set changed, or when it is
    /// older than `allied_refresh` (validity windows move with time).
    /// `trust` is the guard taken before `st` ([`Self::lock_with_trust`]).
    ///
    /// It also looks again at the nodes held Revocations and suspension
    /// votes name ([`removed_nodes`]): when one more of them is not allied,
    /// a rotation is planned (§7.3: a revoked node must stop recognising
    /// beacons). That is how a Revocation stored before what gives it its
    /// power (rule K, §6.8) starts a rotation when that arrives.
    fn refresh_allied(&self, trust: &TrustSet, st: &mut State, force: bool) -> bool {
        let len = trust.len();
        let stale = st
            .allied_at
            .is_none_or(|t| t.elapsed() >= self.config.params.allied_refresh);
        if !force && !stale && len == st.trust_len {
            return false;
        }
        let changed = len != st.trust_len;
        let (tau, clock) = (self.clock)();
        let judge = trust.judge(tau, clock);
        let removed = removed_nodes(trust, &judge, st.removed.as_ref());
        if let Some(acted) = &st.removed
            && !removed.is_subset(acted)
            && let Some(r) = st.ring.as_ref()
        {
            tracing::info!(me = %self.config.me, "a node was removed: rotating the discovery key");
            st.rotation.trigger(r, tau, &mut OsRng, &self.config.params);
        }
        st.removed = Some(removed);
        st.allied = judge
            .allied_nodes()
            .into_iter()
            .filter(|p| p.node != self.config.me)
            .map(|p| Allied {
                node: p.node,
                name: p.name,
                operator: p.operator,
            })
            .collect();
        st.trust_len = len;
        st.allied_at = Some(Instant::now());
        changed
    }

    // ----- beacons -----

    fn flags(&self) -> u8 {
        let mut f = 0;
        if self.config.accepts_joiners {
            f |= FLAG_JOINERS;
        }
        if self.config.rendezvous {
            f |= FLAG_RENDEZVOUS;
        }
        f
    }

    /// One beacon on every interface, under the newest key. Nothing
    /// without a key.
    pub fn send_beacon(&self, lan: &dyn Lan) -> usize {
        let Some(key) = self.current_key() else {
            return 0;
        };
        let (flags, me) = (self.flags(), self.config.me);
        let n = lan.broadcast(&|addr| beacon::build(&key, flags, addr, &me, &mut OsRng).to_vec());
        self.counters
            .beacons_sent
            .fetch_add(n as u64, Ordering::Relaxed);
        n
    }

    /// One datagram from the LAN (§7.2 "Receiving"). A beacon that fails
    /// any check is dropped silently.
    pub fn on_datagram(self: &Arc<Self>, from: SocketAddr, datagram: &[u8]) {
        add(&self.counters.datagrams_heard);
        // Only what looks like a beacon is read on (§7.2); the epoch it
        // states decides nothing here.
        if joiner::stated_epoch(datagram).is_none() {
            return;
        }
        let now_ms = self.now_ms();
        let (trust, mut st) = self.lock_with_trust();
        self.refresh_allied(&trust, &mut st, false);
        drop(trust);
        let keys = st
            .ring
            .as_ref()
            .map(|r| r.listening(now_ms, &self.config.params))
            .unwrap_or_default();
        if beacon::tag_verifies(datagram, from.ip(), &keys).is_none() {
            // §7.6 (row 42): until its first contact, a joiner may try its
            // kit contacts at the address of any beacon it cannot verify,
            // whatever epoch that beacon states. Its kit's key may be the
            // one that lost in a split mesh (same epoch, smaller hash), newer
            // than a LAN node that has not caught up, or held over the cap;
            // and stating an epoch costs a sender nothing, so comparing it
            // gives no protection. The per-address bound does (§7.6).
            if !st.joined {
                // Only the port changes: a link-local sender keeps its
                // interface scope.
                let mut addr = from;
                addr.set_port(u16::from_be_bytes([datagram[6], datagram[7]]));
                self.stale_attempt(&mut st, addr, now_ms);
            }
            return;
        }
        add(&self.counters.tags_verified);
        let allied: Vec<NodeId> = st.allied.iter().map(|a| a.node).collect();
        let Some(heard) = st
            .listener
            .read(datagram, from, &keys, &allied, Instant::now())
        else {
            return;
        };
        if heard.node == self.config.me {
            return;
        }
        add(&self.counters.beacons_recognised);
        st.addrs.insert(heard.node, heard.addr);
        let Some(dialer) = self.dialer.get().cloned() else {
            return;
        };
        if dialer.connected().contains(&heard.node) {
            return;
        }
        let redial = self.config.params.beacon_redial;
        if let Some((addr, at)) = st.beacon_dials.get(&heard.node)
            && *addr == heard.addr
            && at.elapsed() < redial
        {
            return;
        }
        st.beacon_dials
            .insert(heard.node, (heard.addr, Instant::now()));
        let name = st
            .allied
            .iter()
            .find(|a| a.node == heard.node)
            .map_or_else(|| heard.node.to_string(), |a| a.name.clone());
        drop(st);
        add(&self.counters.beacon_dials);
        tracing::debug!(me = %self.config.me, node = %heard.node, addr = %heard.addr, "dialling a node heard by beacon");
        dialer.dial(heard.node, &name, heard.addr);
    }

    fn stale_attempt(self: &Arc<Self>, st: &mut State, addr: SocketAddr, now_ms: u64) {
        let contacts: Vec<NodeId> = self
            .config
            .contacts
            .iter()
            .copied()
            .filter(|c| *c != self.config.me)
            .collect();
        let Some(node) = st.probes.next(addr, now_ms, &contacts, &self.config.params) else {
            return;
        };
        let Some(dialer) = self.dialer.get().cloned() else {
            st.probes
                .done(addr, false, now_ms, contacts.len(), &self.config.params);
            return;
        };
        add(&self.counters.stale_attempts);
        let name = st
            .allied
            .iter()
            .find(|a| a.node == node)
            .map_or_else(|| node.to_string(), |a| a.name.clone());
        tracing::debug!(me = %self.config.me, %node, %addr, "stale discovery key: trying a kit contact at an unverified beacon's address");
        let n = contacts.len();
        // Marked before the dial: the session may come up, and be counted
        // as the first contact, before the dial returns.
        st.probed.insert(node);
        let this = self.clone();
        self.go(async move {
            let ok = dialer.probe(node, &name, addr).await;
            let now = this.now_ms();
            let mut st = this.lock();
            st.probes.done(addr, ok, now, n, &this.config.params);
            if ok {
                st.addrs.insert(node, addr);
            } else {
                st.probed.remove(&node);
            }
        });
    }

    // ----- sessions and the key -----

    /// An authenticated session with a neighbour came up. `peer_epoch` is
    /// what its Hello stated (§8.4 key 7). Sends the newest key when this
    /// node's epoch is not older and its key is not held over (§7.3; see
    /// [`KeyRing::hands_on`]).
    ///
    /// A node with a trust store calls this only once the session is
    /// Ready (§8.6): the key goes to no peer before this node's trust sync
    /// with it, which may bring the peer's revocation, is done.
    pub fn on_session(&self, s: &Session, peer_epoch: Option<u64>) {
        let peer = peer_kid(s.peer());
        let now = self.now_ms();
        let key = {
            let mut st = self.lock();
            st.live.retain(|l| !l.is_closed());
            if !st.live.iter().any(|l| l.id() == s.id()) {
                st.live.push(s.clone());
            }
            st.joined = true;
            if st.first.is_none() {
                let via = if !s.initiated_by_us() {
                    ContactSource::Inbound
                } else if st.probed.contains(&peer) || st.beacon_dials.contains_key(&peer) {
                    ContactSource::Beacon
                } else if self.config.contacts.contains(&peer) {
                    ContactSource::Kit
                } else {
                    ContactSource::Record
                };
                tracing::info!(me = %self.config.me, %peer, ?via, "first session with the mesh");
                st.first = Some(FirstContact { peer, via });
            }
            // §7.4: review when a link changes state.
            st.next_review = Instant::now();
            st.ring
                .as_ref()
                .filter(|r| r.hands_on(peer_epoch, now, &self.config.params))
                .map(|r| r.current().clone())
        };
        self.wake.notify_one();
        // The session's authentication found the peer allied just now.
        if let Some(key) = key {
            self.send_key(s.clone(), key);
        }
    }

    /// Hands `key` to the peer of `s` (op 13). A call that gets no answer
    /// (it timed out, or its stream failed) is sent again while the
    /// session lives and `key`'s epoch is still the newest held: a newer
    /// key is spread on its own. So is a call answered BUSY: the peer
    /// serves op 13 only once its own trust sync with this node is done
    /// (§9.4), which on a slow link can take longer than it waits.
    fn send_key(&self, s: Session, key: DiscKey) {
        add(&self.counters.keys_sent);
        let req = wire::key_request(&key);
        let p = &self.config.params;
        let (timeout, backoff) = (p.request_timeout, Backoff::of(p));
        let (held, held_tag) = (self.epoch_plus_one.clone(), self.key_tag.clone());
        let (sent, sent_tag) = (u64::from(key.epoch) + 1, key_tag(&key));
        let counters = self.counters.clone();
        self.go(async move {
            let call = || {
                let (s, req, counters) = (s.clone(), req.clone(), counters.clone());
                async move {
                    match s.call(&req, prio::AUTH, timeout).await {
                        Ok(r) => {
                            let a = answer_of(&r);
                            if a == Answer::Busy {
                                add(&counters.keys_busy);
                            }
                            a
                        }
                        Err(_) => Answer::None,
                    }
                }
            };
            let moot = || {
                s.is_closed()
                    || held.load(Ordering::Acquire) != sent
                    || held_tag.load(Ordering::Acquire) != sent_tag
            };
            send_until_answered(call, moot, backoff).await;
        });
    }

    /// Hands the newest key to every live session with an allied peer but
    /// `except`.
    fn spread(&self, except: Option<NodeId>) {
        let (key, live) = {
            let mut st = self.lock();
            st.live.retain(|l| !l.is_closed());
            let Some(key) = st.ring.as_ref().map(|r| r.current().clone()) else {
                return;
            };
            (key, st.live.clone())
        };
        let mut done: HashSet<NodeId> = HashSet::new();
        for s in live {
            let peer = peer_kid(s.peer());
            if Some(peer) == except || !done.insert(peer) || !self.is_allied(&peer) {
                continue;
            }
            self.send_key(s, key.clone());
        }
    }

    /// Serves op 13 DiscoveryKey from an authenticated neighbour (§7.3).
    pub fn serve(&self, peer: PeerId, req: &Request) -> Response {
        let peer = peer_kid(peer);
        if !self.is_allied(&peer) {
            add(&self.counters.keys_refused);
            return Response::error(status::NOT_ALLIED);
        }
        let Some(offered) = wire::parse_key_request(req) else {
            add(&self.counters.keys_refused);
            return Response::error(status::BAD_REQUEST);
        };
        let now = self.now_ms();
        let p = &self.config.params;
        // A key older than ours needs no answer: a peer sends only what its
        // view of our Hello said was not older, and a key adopted here
        // since then is spread to every live session, that one included.
        let answer = {
            let mut st = self.lock();
            let before = st.ring.clone();
            let mut answer = match st.ring.as_mut() {
                None => {
                    let a = keys::first_key(&offered, now, p);
                    if a == Offer::Adopted {
                        st.ring = Some(KeyRing::adopted(offered, now));
                    }
                    a
                }
                Some(r) => r.offer(offered, now, p),
            };
            // A key that could not be stored is not taken: the sender
            // offers it again after the wait.
            if answer == Offer::Adopted && !self.persist(&mut st) {
                st.ring = before;
                answer = Offer::Later {
                    retry_after_ms: (p.key_resend.as_millis() as u64).max(1),
                };
            }
            // Counted before the lock is let go: whoever sees the new key
            // (`current_key`) sees it counted too.
            if answer == Offer::Adopted {
                add(&self.counters.keys_adopted);
            }
            self.note_epoch(&st);
            answer
        };
        match answer {
            Offer::Adopted => {
                tracing::debug!(me = %self.config.me, %peer, epoch = self.epoch(), "adopted a discovery key");
                self.spread(Some(peer));
            }
            Offer::Kept => {}
            // §7.3: the epoch cap and the adoption gap (row 36).
            Offer::Later { retry_after_ms } => {
                add(&self.counters.keys_deferred);
                return Response {
                    status: status::RATE_LIMITED,
                    body: Value::Null,
                    retry_after_ms: Some(retry_after_ms),
                };
            }
            Offer::Refused => {
                add(&self.counters.keys_refused);
                tracing::warn!(me = %self.config.me, %peer, "refused a discovery key above the epoch cap");
                return Response::error(status::POLICY_REFUSED);
            }
        }
        Response::ok(Value::map(Vec::<(u64, Value)>::new()))
    }

    /// Runs one round of upkeep: notices new revocations and suspensions,
    /// rotates the key when due, and reviews the active set when due.
    pub fn tick(&self) {
        let now_ms = self.now_ms();
        let params = &self.config.params;
        let (rotate, review) = {
            let (trust, mut st) = self.lock_with_trust();
            // Every tick, by object id: a trust set that lost one and gained
            // another has as many objects as before, so its size says
            // nothing. News is looked at at once.
            let held = revocation_ids(&trust);
            let news = self.note_news(&trust, &mut st, &held, now_ms);
            st.revocations.extend(held.into_keys());
            self.refresh_allied(&trust, &mut st, news);
            drop(trust);
            let st = &mut *st;
            let (ring_before, plan_before) = (st.ring.clone(), st.rotation.planned());
            let mut rotate = match st.ring.as_ref() {
                Some(r) => st.rotation.due(r, now_ms, &mut OsRng, params),
                None => false,
            };
            if rotate && let Some(r) = st.ring.as_mut() {
                let k = r.rotate_within(&mut OsRng, now_ms, params);
                tracing::info!(me = %self.config.me, epoch = k.epoch, "rotated the discovery key");
            }
            // Before the new key is spread: a node that crashes now finds
            // it, and its plan, on the next start. A new key that could not
            // be stored is undone, still planned, and made again at the
            // next tick.
            if !self.persist(st) && rotate {
                let epoch = ring_before.as_ref().map_or(0, KeyRing::epoch);
                st.ring = ring_before;
                let baseline = plan_before.map_or(epoch, |(_, b)| b);
                st.rotation = Rotation::from_planned(Some((now_ms, baseline)));
                rotate = false;
            }
            // Counted under the lock, as an adoption is.
            if rotate {
                add(&self.counters.rotations);
            }
            self.note_epoch(st);
            let review = Instant::now() >= st.next_review;
            if review {
                st.next_review = Instant::now() + jittered(params.review_interval);
            }
            (rotate, review)
        };
        if rotate {
            self.spread(None);
        }
        if review {
            self.review();
        }
    }

    /// Notes the revocations and suspension votes in `held` not acted on
    /// yet. One about an operator (or anything but a node) plans a
    /// rotation now (§7.3), as its nodes' standing can change in many ways,
    /// and so does one about a node that is not allied now, whatever the
    /// reason: other nodes may still find it allied and hand it keys. One
    /// about a node still allied waits until it removes the node, which
    /// [`Self::refresh_allied`] sees: a Revocation that does not count yet
    /// (rule K's power not held, §6.8) makes no rotation for a node that
    /// is still allied. Returns whether there was news.
    fn note_news(
        &self,
        trust: &TrustSet,
        st: &mut State,
        held: &HeldRevocations,
        now_ms: u64,
    ) -> bool {
        let mut news = false;
        let mut judge = None;
        for (oid, subject) in held {
            if st.revocations.contains(oid) {
                continue;
            }
            news = true;
            let now = match subject {
                None => true,
                Some(node) => !judge
                    .get_or_insert_with(|| {
                        let (tau, clock) = (self.clock)();
                        trust.judge(tau, clock)
                    })
                    .node(node)
                    .is_allied(),
            };
            if now && let Some(r) = st.ring.as_ref() {
                st.rotation
                    .trigger(r, now_ms, &mut OsRng, &self.config.params);
            }
        }
        news
    }

    /// Reviews the active set (§7.4) and dials the chosen allied nodes it
    /// has an address for and no session with.
    pub fn review(&self) {
        add(&self.counters.reviews);
        let Some(dialer) = self.dialer.get().cloned() else {
            return;
        };
        let connected: HashSet<NodeId> = dialer.connected().into_iter().collect();
        let (cands, addrs) = {
            let (trust, st) = self.lock_with_trust();
            let mut addrs: HashMap<NodeId, (String, SocketAddr)> = HashMap::new();
            let resolver = self.resolver.get();
            for a in &st.allied {
                let addr = st.addrs.get(&a.node).copied().or_else(|| match resolver {
                    Some(r) => r(&a.node),
                    None => trust
                        .peer_record(&a.node)
                        .and_then(|r| joiner::record_addrs(r).into_iter().next()),
                });
                if let Some(addr) = addr {
                    addrs.insert(a.node, (a.name.clone(), addr));
                }
            }
            let cands: Vec<Candidate> = st
                .allied
                .iter()
                .filter(|a| addrs.contains_key(&a.node) || connected.contains(&a.node))
                .map(|a| Candidate {
                    node: a.node,
                    operator: a.operator,
                    queued_bytes: 0,
                    cost_ms: None,
                    connected: connected.contains(&a.node),
                })
                .collect();
            (cands, addrs)
        };
        let p = &self.config.params;
        let sel = select::choose(&cands, p.max_active_peers, p.max_candidates);
        for node in sel.active {
            if connected.contains(&node) {
                continue;
            }
            let Some((name, addr)) = addrs.get(&node) else {
                continue;
            };
            // Once handed over, the node redials with its own backoff;
            // only a new address is news.
            if self.lock().dialled.insert(node, *addr) == Some(*addr) {
                continue;
            }
            dialer.dial(node, name, *addr);
        }
    }
}

/// How an unanswered op-13 call is sent again.
#[derive(Clone, Copy, Debug)]
struct Backoff {
    first: Duration,
    max: Duration,
    sends: usize,
    /// The wait before a key refused as above the peer's cap is offered
    /// again.
    refused: Duration,
}

impl Backoff {
    fn of(p: &DiscoveryParams) -> Self {
        Self {
            first: p.key_resend,
            max: p.key_resend_max,
            sends: p.key_sends.max(1),
            refused: p.key_reoffer,
        }
    }
}

/// What became of one op-13 call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    /// The peer adopted or kept the key, or refused it for a reason that
    /// time does not change.
    Answered,
    /// Status 4: the peer takes the key after this many ms (§7.3).
    Later(u64),
    /// Status 22: the key is above the peer's epoch cap, whose clock runs
    /// behind this node's (§7.3, row 36).
    Refused,
    /// Status 11: the peer's trust sync with this node is not done yet
    /// (§7.3, §9.4); offered again after `first`, not counted.
    Busy,
    /// No answer: the call timed out or its stream failed.
    None,
}

/// What an op-13 response means for the sender (§7.3, row 36).
fn answer_of(r: &Response) -> Answer {
    match r.status {
        // The peer takes it later: its adoption gap, or just above its cap.
        status::RATE_LIMITED => Answer::Later(r.retry_after_ms.unwrap_or(0)),
        // Above the peer's cap: offered again hourly.
        status::POLICY_REFUSED => Answer::Refused,
        // Still Syncing with this node: offered again once it may be Ready.
        status::BUSY => Answer::Busy,
        _ => Answer::Answered,
    }
}

/// Calls until one is answered, `moot` says the call no longer matters,
/// or `b.sends` calls got no answer or "later". A "later" answer is
/// called again after the wait it asks for (at most `b.max`), or the
/// backoff's if longer. A refusal as above the peer's cap is called again
/// after `b.refused`, without end while the call matters, and is not
/// counted in `b.sends`. A BUSY answer counts against no bound and does
/// not grow the backoff: the peer is there and still syncing (it held the
/// call for half its request timeout first), so the key is offered again
/// every `b.first` until it is Ready or `moot`. Returns the calls made.
async fn send_until_answered<C, F>(mut call: C, moot: impl Fn() -> bool, b: Backoff) -> usize
where
    C: FnMut() -> F,
    F: std::future::Future<Output = Answer>,
{
    let (mut wait, mut calls, mut counted) = (b.first, 0, 0);
    loop {
        let answer = call().await;
        calls += 1;
        let pause = match answer {
            Answer::Answered => return calls,
            Answer::Refused => b.refused,
            Answer::Busy => b.first,
            Answer::Later(_) | Answer::None => {
                counted += 1;
                if counted >= b.sends {
                    return calls;
                }
                let pause = match answer {
                    Answer::Later(ms) => wait.max(Duration::from_millis(ms)).min(b.max),
                    _ => wait,
                };
                wait = (wait * 2).min(b.max);
                pause
            }
        };
        tokio::time::sleep(pause).await;
        if moot() {
            return calls;
        }
    }
}

/// The first 8 bytes of a key, to tell two keys of one epoch apart.
fn key_tag(k: &DiscKey) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&k.key[..8]);
    u64::from_le_bytes(b)
}

/// Revocations and suspension votes held, by object id, each with the
/// node it names, or None when it names an operator (or anything but a
/// node).
type HeldRevocations = std::collections::BTreeMap<[u8; 32], Option<NodeId>>;

/// The revocations and suspension votes the trust set holds.
fn revocation_ids(trust: &TrustSet) -> HeldRevocations {
    trust
        .objects()
        .iter()
        .filter(|o| {
            matches!(
                o.object_type(),
                ObjectType::Revocation | ObjectType::SuspensionVote
            )
        })
        .map(|o| {
            let oid = o.oid();
            let node = match trust.get(&oid).map(|s| &s.body) {
                Some(Body::Revocation(r)) if r.subject_kind == revoke::NODE => Some(r.subject),
                Some(Body::SuspensionVote(v)) if v.subject_kind == revoke::NODE => Some(v.subject),
                _ => None,
            };
            (oid.0, node)
        })
        .collect()
}

/// The nodes that a held Revocation or suspension vote names and that are
/// removed now (see [`is_removed`]), given those removed at the last look
/// (`before`): those this node treats as removed. A Revocation that is
/// stored but does not count yet leaves its node allied, and so out of
/// this set, until what gives it its power arrives (rule K, §6.8).
fn removed_nodes(
    trust: &TrustSet,
    judge: &Judge<'_>,
    before: Option<&BTreeSet<NodeId>>,
) -> BTreeSet<NodeId> {
    revocation_ids(trust)
        .into_values()
        .flatten()
        .filter(|n| is_removed(&judge.node(n), before.is_some_and(|b| b.contains(n))))
        .collect()
}

/// Whether a node of this standing counts as removed, given whether it was
/// at the last look: not allied, and not only out of date. Being out of
/// date follows the mesh clock's state (validity windows are not enforced
/// while it is unsynced, §13.3), and so can hide another standing, such as
/// a suspension, while the clock is synced; and expiry was never a reason
/// to rotate (§7.3). So being out of date neither adds a node nor takes
/// one out: a node removed at the last look and out of date now stays
/// removed, and one not removed then stays out.
fn is_removed(status: &NodeStatus, was: bool) -> bool {
    match status {
        NodeStatus::Allied(_) => false,
        NodeStatus::Expired => was,
        _ => true,
    }
}

fn jittered(d: Duration) -> Duration {
    let mut b = [0u8; 8];
    mm_admission::rng::Rng::fill(&mut OsRng, &mut b);
    let f = 0.8 + 0.4 * ((u64::from_le_bytes(b) >> 11) as f64 / (1u64 << 53) as f64);
    d.mul_f64(f)
}

async fn tick_loop(d: Arc<Discovery>) {
    loop {
        tokio::select! {
            _ = tokio::time::sleep(d.config.params.tick) => {}
            _ = d.wake.notified() => {}
        }
        d.tick();
    }
}

async fn beacon_loop(d: Arc<Discovery>, lan: Arc<dyn Lan>) {
    let seed = u64::from_le_bytes(d.config.me.0[..8].try_into().unwrap_or([0; 8]));
    let mut schedule = BeaconSchedule::new(seed, &d.config.params);
    loop {
        let delay = schedule.next_delay(&mut OsRng, &d.config.params);
        tokio::time::sleep(delay).await;
        d.send_beacon(&*lan);
    }
}

async fn listen_loop(d: Arc<Discovery>, lan: Arc<dyn Lan>) {
    while let Some((from, datagram)) = lan.recv().await {
        d.on_datagram(from, &datagram);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    fn quick(sends: usize) -> Backoff {
        Backoff {
            first: Duration::from_millis(1),
            max: Duration::from_millis(4),
            sends,
            refused: Duration::from_millis(30),
        }
    }

    /// Calls answered from the `answer_at`th on (1-based; 0: never).
    async fn run(answer_at: usize, moot_after: Option<usize>, sends: usize) -> (usize, usize) {
        run_busy(answer_at, 0, moot_after, sends).await
    }

    /// As [`run`], with the first `busy` calls answered BUSY (the peer's
    /// trust sync not done) and the rest as `answer_at` says.
    async fn run_busy(
        answer_at: usize,
        busy: usize,
        moot_after: Option<usize>,
        sends: usize,
    ) -> (usize, usize) {
        let calls = AtomicUsize::new(0);
        let call = || {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                if n <= busy {
                    Answer::Busy
                } else if answer_at != 0 && n >= answer_at {
                    Answer::Answered
                } else {
                    Answer::None
                }
            }
        };
        let moot = || moot_after.is_some_and(|m| calls.load(Ordering::SeqCst) >= m);
        let made = send_until_answered(call, moot, quick(sends)).await;
        (made, calls.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn an_answered_key_is_sent_once() {
        assert_eq!(run(1, None, 6).await, (1, 1));
    }

    #[tokio::test]
    async fn a_key_whose_call_timed_out_is_sent_again_until_answered() {
        assert_eq!(run(3, None, 6).await, (3, 3));
    }

    #[tokio::test]
    async fn resending_stops_at_the_bound() {
        assert_eq!(run(0, None, 4).await, (4, 4));
    }

    #[tokio::test]
    async fn resending_stops_once_the_session_closed_or_a_newer_key_went_out() {
        assert_eq!(run(0, Some(2), 6).await, (2, 2));
    }

    #[tokio::test]
    async fn a_later_answer_is_sent_again_after_the_wait_it_asks_for() {
        let b = Backoff {
            first: Duration::from_millis(1),
            max: Duration::from_millis(60),
            sends: 6,
            refused: Duration::from_millis(30),
        };
        // Answered "later" twice (status 4) with a 25 ms wait, then taken:
        // three calls, and the waits follow the answers (the backoff alone
        // would wait 1 and 2 ms).
        let calls = AtomicUsize::new(0);
        let call = || {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                if n < 3 {
                    Answer::Later(25)
                } else {
                    Answer::Answered
                }
            }
        };
        let started = Instant::now();
        assert_eq!(send_until_answered(call, || false, b).await, 3);
        assert!(started.elapsed() >= Duration::from_millis(50));
        // A wait asked for beyond the resend cap is cut to it.
        let calls = AtomicUsize::new(0);
        let call = || {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                if n < 2 {
                    Answer::Later(60_000)
                } else {
                    Answer::Answered
                }
            }
        };
        let started = Instant::now();
        assert_eq!(send_until_answered(call, || false, b).await, 2);
        assert!(started.elapsed() < Duration::from_secs(5));
        // Still bounded by the number of sends.
        let calls = AtomicUsize::new(0);
        let call = || {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Answer::Later(1) }
        };
        assert_eq!(send_until_answered(call, || false, quick(4)).await, 4);
    }

    #[test]
    fn op_13_answers_map_to_taken_later_or_refused() {
        let ok = Response::ok(Value::map(Vec::<(u64, Value)>::new()));
        assert_eq!(answer_of(&ok), Answer::Answered);
        let later = Response {
            status: status::RATE_LIMITED,
            body: Value::Null,
            retry_after_ms: Some(42_000),
        };
        assert_eq!(answer_of(&later), Answer::Later(42_000));
        let refused = Response::error(status::POLICY_REFUSED);
        assert_eq!(answer_of(&refused), Answer::Refused);
        // A refusal that time does not change ends the calls.
        assert_eq!(
            answer_of(&Response::error(status::NOT_ALLIED)),
            Answer::Answered
        );
        assert_eq!(
            answer_of(&Response::error(status::BAD_REQUEST)),
            Answer::Answered
        );
    }

    #[tokio::test]
    async fn a_key_above_the_peers_cap_is_offered_again_until_taken_or_moot() {
        // Refused (status 22) ten times, more than `sends`, then taken:
        // each refusal waits `refused` and none is counted.
        let calls = AtomicUsize::new(0);
        let call = || {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                if n <= 10 {
                    Answer::Refused
                } else {
                    Answer::Answered
                }
            }
        };
        let started = Instant::now();
        assert_eq!(send_until_answered(call, || false, quick(4)).await, 11);
        assert!(started.elapsed() >= Duration::from_millis(300));
        // Refusals and silence together: only the silences are counted.
        let calls = AtomicUsize::new(0);
        let call = || {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                if n % 2 == 1 {
                    Answer::Refused
                } else {
                    Answer::None
                }
            }
        };
        assert_eq!(send_until_answered(call, || false, quick(3)).await, 6);
        // It stops once the key is no longer the newest, or the session
        // closed.
        let calls = AtomicUsize::new(0);
        let call = || {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Answer::Refused }
        };
        let moot = || calls.load(Ordering::SeqCst) >= 5;
        assert_eq!(send_until_answered(call, moot, quick(2)).await, 5);
    }

    /// A peer still Syncing answers BUSY (§9.4): the key is offered again,
    /// past the bound on unanswered calls, until the peer takes it.
    #[tokio::test]
    async fn a_key_answered_busy_is_offered_again_until_taken() {
        assert_eq!(run_busy(9, 8, None, 3).await, (9, 9));
    }

    #[tokio::test]
    async fn busy_answers_do_not_use_up_the_bound_on_unanswered_calls() {
        // 5 BUSY, then 2 with no answer: the bound of 2 ends it at 7.
        assert_eq!(run_busy(0, 5, None, 2).await, (7, 7));
    }

    /// BUSY answers wait `first` each, without doubling: a peer that
    /// becomes Ready gets the key within one short wait.
    #[tokio::test]
    async fn busy_answers_do_not_grow_the_backoff() {
        let b = Backoff {
            first: Duration::from_millis(10),
            max: Duration::from_secs(1),
            sends: 3,
            refused: Duration::from_secs(1),
        };
        let calls = AtomicUsize::new(0);
        let call = || {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                if n <= 5 {
                    Answer::Busy
                } else {
                    Answer::Answered
                }
            }
        };
        let started = Instant::now();
        assert_eq!(send_until_answered(call, || false, b).await, 6);
        // Doubling would wait 10 + 20 + 40 + 80 + 160 ms.
        assert!(started.elapsed() < Duration::from_millis(250));
    }

    #[tokio::test]
    async fn offering_to_a_busy_peer_stops_once_the_session_closed() {
        assert_eq!(run_busy(0, usize::MAX, Some(4), 2).await, (4, 4));
    }

    #[test]
    fn a_busy_answer_maps_to_busy() {
        assert_eq!(answer_of(&Response::error(status::BUSY)), Answer::Busy);
    }
}
