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
//!   (§7.1), stored in the trust store and so gossiped with mesh state,
//!   and originated again as §7.1's rules say: when its addresses or its
//!   software version change, and every `peer_record_refresh`, at most
//!   once per `peer_record_min_interval`.
//!
//! Every part judges by one clock, the node's mesh time (§13.3): the
//! authenticator, the trust store, [`TrustSetMesh`], discovery and the node
//! itself, so a session the handshake admits is never closed, and a peer
//! the node routes for never refused, for a difference between two clocks.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use mm_admission::kit::NodeBootstrap;
use mm_admission::mint;
use mm_admission::net::{AlliedAuthenticator, Clock as AdmissionClock};
use mm_admission::object::{PeerAddr, PeerRecord};
use mm_admission::sig::Signer as _;
use mm_admission::{Kid, Oid, TrustSet};
use mm_crypto::Signer as _;
use mm_crypto::sig::PublicKey;
use mm_discovery::{Discovery, DiscoveryConfig, DiscoveryParams, Lan, NodeHook, Resolver};
use mm_node::{Clock, MeshTime, NodeHandle, NodeParams, NodeTrust, Spawner};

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
    /// Discovery's timers. Its `request_timeout` is raised to at least
    /// `params.request_timeout` (see [`op13_timeout`]).
    pub discovery: DiscoveryParams,
    pub seed: u64,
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
    /// Addresses the node signs into its own PeerRecord (§7.1), at most
    /// [`MAX_RECORD_ADDRS`]. Empty: it originates none (in the acceptance
    /// harness every peer sits behind a per-viewer relay, so no address is
    /// worth signing). [`AlliedNode::set_advertise`] changes them.
    pub advertise: Vec<PeerAddr>,
}

/// The timeout discovery gives its op-13 calls on a node with `node`'s
/// parameters: `configured`, raised to at least the node's own
/// `request_timeout`. A peer holds an op 13 that waits for the trust sync
/// for up to [`NodeParams::sync_hold`], half that, before it answers 11
/// (BUSY); the other half is left for the request and the answer to cross
/// a slow link, as the node allows its own askers. A shorter timeout would
/// take a BUSY that is on its way for no answer, which counts toward
/// discovery's `key_sends` (6), after which the key is no longer offered on
/// that session (design §7.3). The rule assumes the mesh's nodes share a
/// `request_timeout`, as they do by default.
pub fn op13_timeout(node: &NodeParams, configured: std::time::Duration) -> std::time::Duration {
    configured.max(node.request_timeout)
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
    advertise: Arc<RwLock<Vec<PeerAddr>>>,
    record_failures: Arc<AtomicU64>,
    record_checks: Arc<AtomicU64>,
    stop: Arc<tokio::sync::watch::Sender<bool>>,
}

impl AlliedNode {
    /// Changes the addresses the node signs into its PeerRecord. A new
    /// record follows within `peer_record_min_interval` of the last one
    /// (§7.1); with none, the node originates no more records.
    pub fn set_advertise(&self, mut addrs: Vec<PeerAddr>) {
        addrs.truncate(MAX_RECORD_ADDRS);
        *self
            .advertise
            .write()
            .unwrap_or_else(PoisonError::into_inner) = addrs;
    }

    /// How many times the node failed to sign or store its own PeerRecord
    /// (each is logged, and tried again a `peer_record_min_interval`
    /// later).
    pub fn own_record_failures(&self) -> u64 {
        self.record_failures.load(Ordering::Relaxed)
    }

    /// How many times the node has finished checking whether its own
    /// PeerRecord is due (once a discovery tick). A check that starts after
    /// a change of addresses or of the clock acts on it, so once this has
    /// grown by two since the change, the node has decided on it.
    pub fn own_record_checks(&self) -> u64 {
        self.record_checks.load(Ordering::Acquire)
    }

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
/// already read it. Admission, the trust store, discovery and the node all
/// judge by this time and its state (design §13.3): there is no other
/// clock to give.
///
/// An error leaves nothing running: every step that can fail comes before
/// the node starts, and the node's own PeerRecord is originated by a task
/// of its own, which logs a failure and tries again.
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
    // The mesh the node seals and signs for is the one its kit founds:
    // a node told otherwise would sign PeerRecords no peer can check.
    if initial.mesh_id().0 != me.mesh.0 {
        return Err("the node identity's mesh is not the bootstrap's Charter".into());
    }
    initial
        .insert(boot.node_keys.clone())
        .map_err(|e| format!("own NodeKeys: {e}"))?;
    let store = NodeTrust::open(data_dir, initial).map_err(|e| format!("trust store: {e}"))?;
    // One clock (§13.3): what the node itself reads (enforce_trust, the
    // pre-Ready check, the mail service), and what every judge below reads.
    let clock: AdmissionClock = time.admission_clock();
    store.set_clock(clock.clone());
    let set = store.set();
    let auth = Arc::new(AlliedAuthenticator::new(
        boot.identity(),
        vec![boot.handshake()],
        boot.kit.bundle(),
        set.clone(),
        clock.clone(),
    ));
    let mesh = Arc::new(TrustSetMesh::new(
        set.clone(),
        clock.clone(),
        NodeEntry {
            id: my_id.0,
            key: identity.public_key().to_bytes(),
            name: me.name.clone(),
        },
    ));

    let mut dc = DiscoveryConfig::new(my_id);
    dc.params = setup.discovery;
    dc.params.request_timeout = op13_timeout(&setup.params, dc.params.request_timeout);
    dc.contacts = mm_discovery::joiner::kit_contacts(&boot.kit);
    dc.joining = setup.joining;
    // The key ring, planned rotation and revocations acted on are kept in
    // `data_dir` (§18.1), so a restart drops no key change; the kit's key
    // is used only on a first start, or when it is newer and within the
    // epoch cap (§7.3). A state that cannot be read or stored stops the
    // start.
    let disc = Discovery::open(dc, boot.kit.disc_key.clone(), set, clock, data_dir)
        .map_err(|e| format!("discovery store: {e}"))?;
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
    // Hello key 2 (§8.4, §14.6): the rate at which this node receives from
    // the peer, from the node's own estimate. It reads only a leaf lock of
    // the node's, as the responder asks while the trust set is locked.
    let rates = node.handle.clone();
    auth.set_link_rate(Arc::new(move |peer: &Kid| {
        rates.rate_to_state(&mm_net::PeerId(peer.0))
    }));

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
    // Nothing below can fail: the node is live from here on.
    let mut addrs = setup.advertise;
    addrs.truncate(MAX_RECORD_ADDRS);
    let advertise = Arc::new(RwLock::new(addrs));
    let record = OwnRecord::new(
        identity,
        mesh_id,
        store.clone(),
        node.handle.clone(),
        disc.clone(),
        node.time.clone(),
        advertise.clone(),
    );
    let record_failures = record.failures.clone();
    let record_checks = record.checks.clone();
    let tick = disc.params().tick;
    disc_spawn(Box::pin(record.run(tick)));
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
        advertise,
        record_failures,
        record_checks,
        stop: Arc::new(stop),
    })
}

/// What the node last signed into its own PeerRecord, and when.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Minted {
    /// The node's mesh time when it signed the record, in ms. For the
    /// record the trust store holds at start, its `seq`, which is that
    /// time unless the clock was ahead then; a time read below it moves it
    /// down to that time.
    at: u64,
    addrs: Vec<PeerAddr>,
    disc_epoch: u64,
    sw: String,
}

/// The node's own PeerRecord (§7.1), originated by the rules there: a new
/// one when its addresses or its software version change, or
/// `peer_record_refresh` has passed, and never more than one per
/// `peer_record_min_interval`; both are the Charter's. A clock that goes
/// back restarts both waits from the time it reads, so it neither makes a
/// record at once nor one a tick until it catches up. A new discovery
/// epoch is no reason of its own (design v1.4 row 50): any allied node
/// can raise it once a minute, and nothing reads it off a PeerRecord; the
/// next record carries it. (The record carries
/// no links yet, so the link rules have nothing to act on.) Across a
/// restart it starts from the record the trust store holds, so restarting
/// with nothing changed signs nothing new.
struct OwnRecord {
    identity: mm_admission::sig::SigningKey,
    mesh: mm_core::ids::MeshId,
    me: Kid,
    store: NodeTrust,
    handle: NodeHandle,
    disc: Arc<Discovery>,
    time: Arc<MeshTime>,
    advertise: Arc<RwLock<Vec<PeerAddr>>>,
    last: Mutex<Option<Minted>>,
    /// When a mint or a store last failed: tried again a
    /// `peer_record_min_interval` later.
    failed_at: Mutex<Option<u64>>,
    failures: Arc<AtomicU64>,
    /// How many checks [`OwnRecord::step`] has finished.
    checks: Arc<AtomicU64>,
}

impl std::fmt::Debug for OwnRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnRecord")
            .field("me", &self.me)
            .field("last", &self.last)
            .finish_non_exhaustive()
    }
}

/// Whether at least `interval` ms have passed from `since` to `now`.
fn passed(since: u64, now: u64, interval: u64) -> bool {
    now.saturating_sub(since) >= interval
}

/// A time read `now` that lies below `at` means the clock went back: the
/// wait from `at` starts again at `now`, rather than counting as passed
/// (which would make a record each tick until the clock caught up) or
/// lasting until the clock is back at `at`.
fn clamp(at: &mut u64, now: u64) {
    *at = (*at).min(now);
}

impl OwnRecord {
    fn new(
        identity: mm_admission::sig::SigningKey,
        mesh: mm_core::ids::MeshId,
        store: NodeTrust,
        handle: NodeHandle,
        disc: Arc<Discovery>,
        time: Arc<MeshTime>,
        advertise: Arc<RwLock<Vec<PeerAddr>>>,
    ) -> Self {
        let me = identity.kid();
        let last = store.read().peer_record(&me).map(|r| Minted {
            at: r.seq,
            addrs: r.addrs.clone(),
            disc_epoch: r.disc_epoch,
            sw: r.sw.clone(),
        });
        Self {
            identity,
            mesh,
            me,
            store,
            handle,
            disc,
            time,
            advertise,
            last: Mutex::new(last),
            failed_at: Mutex::new(None),
            failures: Arc::new(AtomicU64::new(0)),
            checks: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Checks every `tick` whether a new record is due, until the node's
    /// discovery spawner stops it.
    async fn run(self, tick: std::time::Duration) {
        loop {
            self.step();
            self.checks.fetch_add(1, Ordering::Release);
            tokio::time::sleep(tick).await;
        }
    }

    /// Originates a record if one is due; returns whether it stored one.
    fn step(&self) -> bool {
        // Design v1.4 row 48: nothing until mesh time settles. A trust
        // statement counts on other nodes only once their time reaches its
        // `hlc` (§6.6), so a record dated by a far-off clock would not count
        // for as long as that clock is off, and its `seq` would stay ahead.
        if !self.time.settled() {
            return false;
        }
        // The time first, then the addresses: a step that reads a time
        // after a change of addresses also reads that change.
        let now = self.time.now_ms();
        let addrs = self
            .advertise
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if addrs.is_empty() {
            return false;
        }
        let params = self.store.read().params();
        let (min_interval, refresh) = (params.peer_record_min_interval, params.peer_record_refresh);
        if let Some(at) = self
            .failed_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            clamp(at, now);
            if !passed(*at, now, min_interval) {
                return false;
            }
        }
        let want = Minted {
            at: now,
            addrs,
            disc_epoch: u64::from(self.disc.epoch()),
            sw: SOFTWARE.into(),
        };
        let due = match &mut *self.last.lock().unwrap_or_else(PoisonError::into_inner) {
            None => true,
            Some(last) => {
                clamp(&mut last.at, now);
                // Not `disc_epoch` (row 50): the record carries the newest
                // epoch, but a new one alone signs nothing.
                let changed = (&last.addrs, &last.sw) != (&want.addrs, &want.sw);
                passed(last.at, now, min_interval) && (changed || passed(last.at, now, refresh))
            }
        };
        if !due {
            return false;
        }
        match self.originate(want) {
            Ok(minted) => {
                *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some(minted);
                *self
                    .failed_at
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                true
            }
            Err(e) => {
                tracing::warn!(node = %self.me, "own PeerRecord not stored: {e}");
                self.failures.fetch_add(1, Ordering::Relaxed);
                *self
                    .failed_at
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(now);
                false
            }
        }
    }

    /// Signs and stores a record of `want`, which the trust store then
    /// gossips with mesh state.
    fn originate(&self, want: Minted) -> Result<Minted, String> {
        // `seq` is milliseconds of mesh time, so a restart needs nothing
        // stored; above the record the store holds, should the clock have
        // gone back.
        let held = self.store.read().peer_record(&self.me).map_or(0, |r| r.seq);
        let record = mint::peer_record(
            &self.identity,
            Oid(self.mesh.0),
            PeerRecord {
                seq: want.at.max(held.saturating_add(1)),
                addrs: want.addrs.clone(),
                links: Vec::new(),
                queue: None,
                time: None,
                disc_epoch: want.disc_epoch,
                sw: want.sw.clone(),
                elog: None,
            },
            mint::hlc(want.at),
        )
        .map_err(|e| format!("PeerRecord: {e}"))?;
        let stored = self
            .handle
            .insert_trust(record)
            .map_err(|e| format!("storing own PeerRecord: {e}"))?;
        // Nothing stored: the store holds a record of this node's key at
        // or above the seq (one only the holder of the key could sign).
        // A failure, logged and tried again, never taken for a record out.
        if stored.is_empty() {
            return Err(format!(
                "storing own PeerRecord: the store holds one at seq {held} or above"
            ));
        }
        Ok(want)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn node(request_timeout: Duration) -> NodeParams {
        NodeParams {
            request_timeout,
            ..NodeParams::default()
        }
    }

    /// Design §7.3: an op-13 call waits longer than the peer holds an op
    /// 13 for its trust sync, for every pair of settings, so a BUSY answer
    /// is never taken for no answer.
    #[test]
    fn an_op13_call_outwaits_the_peers_hold() {
        let ms = Duration::from_millis;
        let values = [
            1, 2, 499, 1_000, 7_500, 10_000, 15_000, 30_000, 60_000, 300_000,
        ];
        for n in values {
            for d in values.iter().copied().chain([0]) {
                let node = node(ms(n));
                // The rule leans on the hold being at most half.
                assert!(node.sync_hold() * 2 <= node.request_timeout, "{n}");
                let t = op13_timeout(&node, ms(d));
                assert!(
                    t > node.sync_hold(),
                    "node {n} ms, discovery {d} ms: {t:?} vs hold {:?}",
                    node.sync_hold()
                );
                assert!(t >= node.request_timeout && t >= ms(d), "{n} {d} {t:?}");
            }
        }
    }

    /// The defaults, the test timers and the acceptance run's former pair
    /// (30 s against the node's 60 s, exactly the hold).
    #[test]
    fn the_known_pairs_are_raised_where_they_fall_short() {
        let secs = Duration::from_secs;
        let d = DiscoveryParams::default().request_timeout;
        assert_eq!(op13_timeout(&NodeParams::default(), d), secs(60));
        assert_eq!(op13_timeout(&NodeParams::default(), secs(30)), secs(60));
        assert_eq!(op13_timeout(&NodeParams::for_tests(), secs(10)), secs(15));
        assert_eq!(op13_timeout(&node(secs(2)), secs(10)), secs(10));
    }
}
