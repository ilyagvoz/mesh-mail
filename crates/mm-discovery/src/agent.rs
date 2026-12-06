//! The running discovery of one node: it beacons, reads beacons and dials
//! the allied nodes it recognises, finds the mesh as a joiner, hands the
//! discovery key on inside sessions, rotates it, and keeps the active set
//! of neighbours (design §7, §6.7 step 5).
//!
//! [`Discovery`] owns no transport. It dials through a [`Dialer`] (the
//! node, see [`crate::glue`]), hears and sends beacons through a
//! [`Lan`], and is told of each authenticated session with
//! [`Discovery::on_session`].

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock};
use std::time::{Duration, Instant};

use mm_admission::NodeId;
use mm_admission::beacon::{self, DiscKey, FLAG_JOINERS, FLAG_RENDEZVOUS, Listener};
use mm_admission::ids::Kid;
use mm_admission::net::Clock;
use mm_admission::object::ObjectType;
use mm_admission::rng::OsRng;
use mm_admission::trust::TrustSet;
use mm_net::rpc::{prio, status};
use mm_net::{PeerId, Request, Response, Session, Value};
use mm_node::Spawner;
use tokio::sync::Notify;

use crate::joiner::{self, StaleProbes};
use crate::keys::{KeyRing, Offer, Rotation};
use crate::lan::{BoxFuture, Lan};
use crate::params::DiscoveryParams;
use crate::schedule::BeaconSchedule;
use crate::select::{self, Candidate};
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
    /// Op-13 requests refused (not allied, or malformed).
    pub keys_refused: u64,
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
    /// Revocations and suspension votes held, to notice new ones.
    revocations: usize,
    /// The trust set's size when they were last counted. Kept apart from
    /// `trust_len`, which a beacon's allied refresh may update first.
    revocations_at_len: usize,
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
}

/// One node's discovery.
pub struct Discovery {
    config: DiscoveryConfig,
    trust: Arc<RwLock<TrustSet>>,
    clock: Clock,
    state: Mutex<State>,
    counters: Counters,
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
    /// `key`: the discovery key the node starts with (its kit's), if any.
    /// `trust`: the node's live trust set, shared with its authenticator.
    pub fn new(
        config: DiscoveryConfig,
        key: Option<DiscKey>,
        trust: Arc<RwLock<TrustSet>>,
        clock: Clock,
    ) -> Arc<Self> {
        let now = clock().0;
        let joined = !config.joining;
        let review = Instant::now() + config.params.review_interval;
        let d = Arc::new(Self {
            trust,
            clock,
            state: Mutex::new(State {
                ring: key.map(|k| KeyRing::new(k, now)),
                rotation: Rotation::default(),
                listener: Listener::new(),
                probes: StaleProbes::new(),
                allied: Vec::new(),
                allied_at: None,
                trust_len: usize::MAX,
                revocations: 0,
                revocations_at_len: 0,
                beacon_dials: HashMap::new(),
                probed: HashSet::new(),
                live: Vec::new(),
                joined,
                first: None,
                addrs: HashMap::new(),
                dialled: HashMap::new(),
                next_review: review,
            }),
            counters: Counters::default(),
            started: AtomicBool::new(false),
            dialer: OnceLock::new(),
            resolver: OnceLock::new(),
            spawn: OnceLock::new(),
            wake: Notify::new(),
            config,
        });
        // What is already held when the node starts is no news: only
        // revocations learned later start a rotation.
        {
            let mut st = d.lock();
            d.refresh_allied(&mut st, true);
            st.revocations = d.count_revocations();
            st.revocations_at_len = st.trust_len;
        }
        d
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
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
            let trust = self.trust.read().unwrap_or_else(PoisonError::into_inner);
            let st = self.lock();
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

    /// The newest discovery-key epoch held (0: none).
    pub fn epoch(&self) -> u32 {
        self.lock().ring.as_ref().map_or(0, KeyRing::epoch)
    }

    /// The newest discovery key held.
    pub fn current_key(&self) -> Option<DiscKey> {
        self.lock().ring.as_ref().map(|r| r.current().clone())
    }

    /// This node's Hello entries (§8.4): key 7, its newest epoch. Give it
    /// to the authenticator ([`crate::glue::hello_source`]).
    pub fn hello(&self) -> mm_admission::cbor::Value {
        match self.lock().ring.as_ref() {
            Some(r) => mm_admission::cbor::Value::map([wire::hello_entry(r.epoch())]),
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

    fn count_revocations(&self) -> usize {
        self.trust
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .objects()
            .iter()
            .filter(|o| {
                matches!(
                    o.object_type(),
                    ObjectType::Revocation | ObjectType::SuspensionVote
                )
            })
            .count()
    }

    /// Rebuilds the hint list when the trust set changed, or when it is
    /// older than `allied_refresh` (validity windows move with time).
    fn refresh_allied(&self, st: &mut State, force: bool) -> bool {
        let trust = self.trust.read().unwrap_or_else(PoisonError::into_inner);
        let len = trust.len();
        let stale = st
            .allied_at
            .is_none_or(|t| t.elapsed() >= self.config.params.allied_refresh);
        if !force && !stale && len == st.trust_len {
            return false;
        }
        let changed = len != st.trust_len;
        let (tau, clock) = (self.clock)();
        st.allied = trust
            .judge(tau, clock)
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
        let Some(stated) = joiner::stated_epoch(datagram) else {
            return;
        };
        let now_ms = self.now_ms();
        let mut st = self.lock();
        self.refresh_allied(&mut st, false);
        let keys = st
            .ring
            .as_ref()
            .map(|r| r.listening(now_ms, &self.config.params))
            .unwrap_or_default();
        if beacon::tag_verifies(datagram, from.ip(), &keys).is_none() {
            // §7.6: a joiner whose key is stale may try its kit contacts
            // at the address of a beacon it cannot verify.
            let ours = st.ring.as_ref().map_or(0, KeyRing::epoch);
            if !st.joined && stated > ours {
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
    /// node's epoch is not older (§7.3; see [`KeyRing::should_send`]).
    pub fn on_session(&self, s: &Session, peer_epoch: Option<u64>) {
        let peer = peer_kid(s.peer());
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
                .filter(|r| r.should_send(peer_epoch))
                .map(|r| r.current().clone())
        };
        self.wake.notify_one();
        // The session's authentication found the peer allied just now.
        if let Some(key) = key {
            self.send_key(s.clone(), key);
        }
    }

    fn send_key(&self, s: Session, key: DiscKey) {
        add(&self.counters.keys_sent);
        let req = wire::key_request(&key);
        let timeout = self.config.params.request_timeout;
        self.go(async move {
            let _ = s.call(&req, prio::AUTH, timeout).await;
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
        // A key older than ours needs no answer: a peer sends only what its
        // view of our Hello said was not older, and a key adopted here
        // since then is spread to every live session, that one included.
        let adopted = {
            let mut st = self.lock();
            match st.ring.as_mut() {
                None => {
                    st.ring = Some(KeyRing::new(offered, now));
                    true
                }
                Some(r) => r.offer(offered, now) == Offer::Adopted,
            }
        };
        if adopted {
            add(&self.counters.keys_adopted);
            tracing::debug!(me = %self.config.me, %peer, epoch = self.epoch(), "adopted a discovery key");
            self.spread(Some(peer));
        }
        Response::ok(Value::map(Vec::<(u64, Value)>::new()))
    }

    /// Runs one round of upkeep: notices new revocations and suspensions,
    /// rotates the key when due, and reviews the active set when due.
    pub fn tick(&self) {
        let now_ms = self.now_ms();
        let params = &self.config.params;
        let (rotate, review) = {
            let mut st = self.lock();
            self.refresh_allied(&mut st, false);
            let len = self
                .trust
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .len();
            if len != st.revocations_at_len {
                st.revocations_at_len = len;
                let n = self.count_revocations();
                if n > st.revocations {
                    // §7.3: a revoked node must stop recognising beacons.
                    let st = &mut *st;
                    if let Some(r) = st.ring.as_ref() {
                        st.rotation.trigger(r, now_ms, &mut OsRng, params);
                    }
                }
                st.revocations = n;
            }
            let st = &mut *st;
            let rotate = match st.ring.as_ref() {
                Some(r) => st.rotation.due(r, now_ms, &mut OsRng, params),
                None => false,
            };
            if rotate && let Some(r) = st.ring.as_mut() {
                let k = r.rotate(&mut OsRng, now_ms);
                tracing::info!(me = %self.config.me, epoch = k.epoch, "rotated the discovery key");
            }
            let review = Instant::now() >= st.next_review;
            if review {
                st.next_review = Instant::now() + jittered(params.review_interval);
            }
            (rotate, review)
        };
        if rotate {
            add(&self.counters.rotations);
            self.spread(None);
        }
        if review {
            self.review();
        }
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
            let trust = self.trust.read().unwrap_or_else(PoisonError::into_inner);
            let st = self.lock();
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
