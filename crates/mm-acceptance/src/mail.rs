//! The [`NodeImpl`] and [`ClientImpl`] adapters over `mm-mail`, and the
//! [`Admin`] that founds a mesh for them.
//!
//! - [`MailAdmin`] founds the mesh with [`AdmissionAdmin`] and adds to each
//!   node's kit the accounts it hosts (local part, mailbox id and identity
//!   key of each user homed there), which a node needs to sign its users'
//!   UserCerts. Device kits are unchanged.
//! - [`MailNodes`] runs a node: `mm-node` with `mm-mail`'s mail service,
//!   authenticating neighbours with `mm-admission`'s
//!   [`AlliedAuthenticator`] built from the node's bootstrap, and devices on
//!   the device ALPN. Allied nodes and their keys come from the live trust
//!   set. Peers are dialled at the harness's relay addresses, by node id
//!   (see the note on [`NodeImpl`]).
//! - [`MailClients`] runs a device: `mm-client` over `mm-mail`'s
//!   `CoreCrypto` and `QuicHomeNode`, on a thread of its own, syncing every
//!   half second and taking commands from the run.
//!
//! What the test mesh derives rather than being handed (the founding kit
//! carries no such keys): each node's release key from its identity seed,
//! and each user's mailbox key (MEK, epoch 1) from the identity seed its
//! devices share. A real enrolment hands the MEK between devices (§12.5).
//!
//! Not built yet, so declared nowhere: attachments (a draft's attachments
//! are left out and logged; the content checks catch it), Bcc variants
//! under one id (each Bcc variant has its own `msg_id`, §11.2), evidence,
//! beacons, the joiner, rogues and the fault hooks.
//!
//! Device renewal: [`ClientImpl::renew_device`] and
//! [`ClientView::device_cert`] are built (design §11.4, v1.4 rows 30 and
//! 31), but [`crate::sut::Part::DeviceRenewal`] is not declared: its check
//! also needs certified read on the client (a draft's `certified_read`, and
//! the certified open at display) and the evidence export and verifier
//! with `grant_certs`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mm_admission::kit::NodeBootstrap;
use mm_admission::net::{AlliedAuthenticator, Clock as AdmissionClock};
use mm_admission::{ClockState, TrustSet};
use mm_client::{Client, DirectoryRecord, FileVault, Folder, SignatureState, StatementKind};
use mm_core::ids::{Kid, MailboxId, MeshId, NodeId, Oid};
use mm_core::object::{ObjectType, SignedObject};
use mm_core::params::Limits;
use mm_core::types::{
    AcceptReceipt, Bounce, DeliveryReceipt, ReadReceipt, ReleaseReceipt, SubmissionReceipt,
};
use mm_crypto::keys::MailboxKey;
use mm_crypto::sig::PublicKey;
use mm_crypto::{KemSecretKey, Signer as _, SigningKey, receipt};
use mm_mail::client::{ClientDirectory, DeviceSecrets, LinkConfig};
use mm_mail::node::{Account, MailCore, MeshTrust, NodeIdentity};
use mm_mail::proto::NodeEntry;
use mm_mail::wiring::{self, NodeSetup};
use mm_net::PeerId;
use mm_net::cbor::Value;
use mm_net::link::LinkClass;
use mm_node::{NodeHandle, NodeParams, PeerAddr, Spawner};
use mm_testkit::{NodeCtx, Proto};
use sha2::{Digest, Sha256};

use crate::admission::{AdmissionAdmin, DeviceKit, wire_name};
use crate::sut::{
    Admin, Backlog, BoxFut, ClientImpl, ClientSpec, ClientView, Draft, Error, Filing, Founding,
    MsgId, NodeImpl, NodeSpec, NodeView, Plan, Receipt, ReceiptKind, Received, Sent, StoredReceipt,
};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn derive(label: &[u8], seed: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(label)
        .chain_update(seed)
        .finalize()
        .into()
}

/// The test mesh's release key for a node (see the module notes).
fn release_seed(identity_seed: &[u8; 32]) -> [u8; 32] {
    derive(b"MM1-ACCEPTANCE-RELEASE\0", identity_seed)
}

/// The test mesh's MEK for a user (see the module notes).
fn mek_seed(uik_seed: &[u8; 32]) -> [u8; 32] {
    derive(b"MM1-ACCEPTANCE-MEK\0", uik_seed)
}

// ---------------------------------------------------------------------------
// Founding

/// A node's kit as [`MailAdmin`] issues it: its admission bootstrap and the
/// accounts it hosts.
struct NodeKit {
    boot: Vec<u8>,
    accounts: Vec<Hosted>,
}

/// One hosted account: local part, mailbox id, identity key.
type Hosted = (String, [u8; 16], [u8; 32]);

impl NodeKit {
    fn encode(&self) -> Vec<u8> {
        Value::map([
            (0, Value::bytes(self.boot.clone())),
            (
                1,
                Value::Array(
                    self.accounts
                        .iter()
                        .map(|(local, mb, uik)| {
                            Value::map([
                                (0, Value::text(local.clone())),
                                (1, Value::bytes(*mb)),
                                (2, Value::bytes(*uik)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
        .encode()
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let v = Value::decode(bytes).map_err(|e| format!("node kit: {e}"))?;
        let boot = v
            .get(0)
            .and_then(Value::as_bytes)
            .ok_or("node kit: bootstrap")?
            .to_vec();
        let mut accounts = Vec::new();
        for a in v
            .get(1)
            .and_then(Value::as_array)
            .ok_or("node kit: accounts")?
        {
            let local = a.get(0).and_then(Value::as_text).ok_or("account local")?;
            let mb = a
                .get(1)
                .and_then(Value::as_bytes)
                .and_then(|b| <[u8; 16]>::try_from(b).ok())
                .ok_or("account mailbox")?;
            let uik = a
                .get(2)
                .and_then(Value::as_bytes)
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or("account uik")?;
            accounts.push((local.to_owned(), mb, uik));
        }
        Ok(Self { boot, accounts })
    }
}

/// [`AdmissionAdmin`], plus each node's hosted accounts.
#[derive(Debug, Default)]
pub struct MailAdmin;

impl Admin for MailAdmin {
    fn found(&self, plan: &Plan) -> Result<Founding, Error> {
        let mut founding = AdmissionAdmin.found(plan)?;
        let mut hosted: BTreeMap<String, Vec<Hosted>> = BTreeMap::new();
        for kit in founding.devices.values() {
            let k = DeviceKit::decode(kit)?;
            // What the run looks for in relays' stores (design v1.4 §19.3
            // step 4), as it goes on the wire.
            founding
                .mailbox_ids
                .insert(k.user.clone(), k.mailbox_id.to_vec());
            founding.device_kids.insert(
                k.device.clone(),
                SigningKey::from_seed(&k.device_seed).kid().0.to_vec(),
            );
            let local = k.address.split('@').next().unwrap_or_default().to_owned();
            let uik = SigningKey::from_seed(&k.uik_seed).public_key().to_bytes();
            let list = hosted.entry(k.home.clone()).or_default();
            if !list.iter().any(|(_, mb, _)| *mb == k.mailbox_id) {
                list.push((local, k.mailbox_id, uik));
            }
        }
        for (name, kit) in founding.nodes.iter_mut() {
            *kit = NodeKit {
                boot: std::mem::take(kit),
                accounts: hosted.remove(name).unwrap_or_default(),
            }
            .encode();
        }
        Ok(founding)
    }
}

// ---------------------------------------------------------------------------
// Nodes

/// Allied nodes from the live trust set, judged at the node's own time.
struct AdmissionTrust {
    set: Arc<RwLock<TrustSet>>,
    clock: AdmissionClock,
    me: NodeEntry,
}

impl MeshTrust for AdmissionTrust {
    fn node_key(&self, id: &NodeId) -> Option<PublicKey> {
        self.nodes()
            .into_iter()
            .find(|n| n.id == id.0)
            .and_then(|n| PublicKey::from_bytes(&n.key).ok())
    }

    fn nodes(&self) -> Vec<NodeEntry> {
        let (now, clock) = (self.clock)();
        let set = self.set.read().unwrap_or_else(|e| e.into_inner());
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

#[derive(Debug, Clone, Copy)]
struct OffsetClock(i64);

impl mm_node::Clock for OffsetClock {
    fn now_ms(&self) -> u64 {
        now_ms().saturating_add_signed(self.0)
    }
}

#[derive(Clone)]
struct Running {
    core: Arc<MailCore>,
    handle: NodeHandle,
    trust: Arc<AdmissionTrust>,
    me: [u8; 32],
}

#[derive(Default)]
struct NodesState {
    running: HashMap<String, Running>,
    /// Harness name → node id, for every node this adapter has started.
    ids: HashMap<String, [u8; 32]>,
}

/// Runs nodes over `mm-node`, `mm-mail` and `mm-admission`.
#[derive(Default)]
pub struct MailNodes {
    state: Arc<Mutex<NodesState>>,
}

impl std::fmt::Debug for MailNodes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailNodes").finish_non_exhaustive()
    }
}

/// Stops a node when its run is aborted.
struct StopNode {
    state: Arc<Mutex<NodesState>>,
    name: String,
    handle: NodeHandle,
}

impl Drop for StopNode {
    fn drop(&mut self) {
        self.handle.shutdown();
        lock(&self.state).running.remove(&self.name);
    }
}

async fn run_node(
    state: Arc<Mutex<NodesState>>,
    ctx: NodeCtx,
    spec: NodeSpec,
) -> Result<(), Error> {
    let kit = NodeKit::decode(&spec.kit)?;
    let boot = NodeBootstrap::decode(&kit.boot).map_err(|e| format!("bootstrap: {e}"))?;
    let offset = spec.clock_offset_ms;
    let clock: AdmissionClock =
        Arc::new(move || (now_ms().saturating_add_signed(offset), ClockState::Synced));
    let auth = Arc::new(
        AlliedAuthenticator::from_bootstrap(&boot, clock.clone())
            .map_err(|e| format!("authenticator: {e}"))?,
    );
    let set = auth.trust();
    let mesh = MeshId(set.read().unwrap_or_else(|e| e.into_inner()).mesh_id().0);
    let seed: [u8; 32] = *boot.identity_seed;
    let signing = SigningKey::from_seed(&seed);
    let id = signing.kid().0;
    let me_entry = NodeEntry {
        id,
        key: signing.public_key().to_bytes(),
        name: boot.name.clone(),
    };
    lock(&state).ids.insert(spec.name.clone(), id);
    let trust = Arc::new(AdmissionTrust {
        set,
        clock,
        me: me_entry,
    });
    let me = NodeIdentity {
        name: boot.name.clone(),
        mesh,
        signing,
        release: KemSecretKey::from_bytes(release_seed(&seed)),
        release_epoch: 1,
    };
    let accounts = kit
        .accounts
        .iter()
        .map(|(local, mb, uik)| Account {
            local: local.clone(),
            mailbox: MailboxId(*mb),
            uik_pk: *uik,
        })
        .collect();
    let rt = tokio::runtime::Handle::current();
    let sctx = ctx.clone();
    let spawn: Spawner = Arc::new(move |f| {
        let _g = rt.enter();
        sctx.spawn(f);
    });
    let socket = ctx.bind_udp_std().map_err(|e| format!("bind: {e}"))?;
    let node = wiring::start_node(
        me,
        NodeSetup {
            accounts,
            trust: trust.clone(),
            node_auth: auth,
            params: NodeParams::default(),
            seed: ctx.seed(),
        },
        &spec.data_dir,
        socket,
        Arc::new(OffsetClock(offset)),
        spawn,
    )?;
    lock(&state).running.insert(
        spec.name.clone(),
        Running {
            core: node.core.clone(),
            handle: node.handle.clone(),
            trust,
            me: id,
        },
    );
    let _stop = StopNode {
        state: state.clone(),
        name: spec.name.clone(),
        handle: node.handle.clone(),
    };
    // Neighbours are dialled at relay addresses, by node id.
    let mut known: HashSet<String> = HashSet::new();
    let mut neighbours: Vec<[u8; 32]> = Vec::new();
    loop {
        let mut added = false;
        for (peer, addr) in ctx.peers(Proto::Udp) {
            let pid = lock(&state).ids.get(&peer).copied();
            if let Some(pid) = pid
                && pid != id
                && known.insert(peer.clone())
            {
                let _ = node.handle.add_peer(PeerAddr {
                    id: PeerId(pid),
                    name: wire_name(&peer),
                    addr,
                    link_rate_kbps: None,
                });
                neighbours.push(pid);
                added = true;
            }
        }
        if added {
            // mm-node routes only by static next hops until the link-state
            // routes of design §10.2 land: reach each node through any
            // other neighbour when its own link is down. The router never
            // picks a node already on the item's path.
            for dest in &neighbours {
                let via = neighbours
                    .iter()
                    .filter(|n| *n != dest)
                    .map(|n| PeerId(*n))
                    .collect();
                let _ = node.handle.set_route(PeerId(*dest), via);
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

impl NodeImpl for MailNodes {
    fn run(&self, ctx: NodeCtx, spec: NodeSpec) -> BoxFut<'static, ()> {
        let state = self.state.clone();
        Box::pin(async move {
            let name = spec.name.clone();
            if let Err(e) = run_node(state, ctx, spec).await {
                tracing::error!(node = %name, "node failed to start: {e}");
            }
        })
    }

    fn inspect(&self, spec: &NodeSpec) -> BoxFut<'_, Result<NodeView, Error>> {
        let (running, ids) = {
            let s = lock(&self.state);
            (s.running.get(&spec.name).cloned(), s.ids.clone())
        };
        Box::pin(async move {
            let r = running.ok_or("the node is not running")?;
            let names: HashMap<[u8; 32], String> =
                ids.into_iter().map(|(name, id)| (id, name)).collect();
            let allied: BTreeSet<String> = r
                .trust
                .nodes()
                .into_iter()
                .filter(|n| n.id != r.me)
                .map(|n| {
                    names
                        .get(&n.id)
                        .cloned()
                        .unwrap_or_else(|| n.name.to_ascii_uppercase())
                })
                .collect();
            Ok(NodeView {
                allied,
                state_fingerprint: r.core.fingerprint(),
                origin_copies: r
                    .handle
                    .origin_copies()
                    .map_err(|e| e.to_string())?
                    .try_into()
                    .unwrap_or(usize::MAX),
                filed: r
                    .core
                    .filings()
                    .into_iter()
                    .map(|(msg, mailbox)| Filing {
                        msg: MsgId(msg.0.to_vec()),
                        mailbox,
                    })
                    .collect(),
                relayed_receipts: r
                    .core
                    .relayed_receipts(r.handle.held_receipts().map_err(|e| e.to_string())?)
                    .into_iter()
                    .map(|(msg, bytes)| StoredReceipt {
                        msg: msg.map(|m| MsgId(m.0.to_vec())),
                        bytes,
                    })
                    .collect(),
                ..NodeView::default()
            })
        })
    }

    fn backlog(&self, spec: &NodeSpec) -> BoxFut<'_, Result<Option<Backlog>, Error>> {
        let running = lock(&self.state).running.get(&spec.name).cloned();
        Box::pin(async move {
            let r = running.ok_or("the node is not running")?;
            // Every item state is work in hand: waiting for chunks, queued,
            // handed on without custody yet, or an origin copy waiting for
            // its acceptance.
            let counts = r.handle.state_counts().map_err(|e| e.to_string())?;
            Ok(Some(Backlog {
                moving: counts.iter().sum(),
                passes: 0,
            }))
        })
    }
}

// ---------------------------------------------------------------------------
// Clients

type Reply<T> = std::sync::mpsc::SyncSender<Result<T, String>>;

enum Cmd {
    Send(Box<Draft>, Reply<MsgId>),
    Display(MsgId, Reply<()>),
    Inspect(Reply<ClientView>),
    Renew(Reply<()>),
}

struct Worker {
    tx: mpsc::Sender<Cmd>,
    stop: Arc<AtomicBool>,
    address: String,
    /// The syncing connection's reading after its last pass.
    backlog: Arc<Mutex<DeviceReading>>,
}

/// What the syncing connection last reported, for [`ClientImpl::backlog`].
#[derive(Default)]
struct DeviceReading {
    last: Option<Backlog>,
    /// A pass moved something since the run last read this: kept until
    /// read, so a busy pass between two readings is never missed.
    busy_unread: bool,
}

/// Runs client devices over `mm-client` and `mm-mail`.
#[derive(Default)]
pub struct MailClients {
    workers: Arc<Mutex<HashMap<String, Worker>>>,
}

impl std::fmt::Debug for MailClients {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailClients").finish_non_exhaustive()
    }
}

struct StopWorker(Arc<AtomicBool>);

impl Drop for StopWorker {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// The device's enrolment time, kept so its certificates stay the same
/// across restarts.
fn issued_ms(dir: &Path) -> u64 {
    let path = dir.join("issued_ms");
    if let Some(ms) = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
    {
        return ms;
    }
    let ms = now_ms();
    let _ = std::fs::write(&path, ms.to_string());
    ms
}

fn secrets_of(kit: &DeviceKit) -> DeviceSecrets {
    DeviceSecrets {
        address: kit.address.clone(),
        mailbox: MailboxId(kit.mailbox_id),
        home: Kid(kit.home_node.0),
        uik: SigningKey::from_seed(&kit.uik_seed),
        device: SigningKey::from_seed(&kit.device_seed),
        device_kem: KemSecretKey::from_bytes(*kit.device_kem_seed),
        device_name: kit.device.clone(),
        primary: true,
        meks: vec![MailboxKey {
            epoch: 1,
            secret: KemSecretKey::from_bytes(mek_seed(&kit.uik_seed)),
        }],
    }
}

async fn run_client(
    workers: Arc<Mutex<HashMap<String, Worker>>>,
    ctx: NodeCtx,
    spec: ClientSpec,
) -> Result<(), Error> {
    let kit = DeviceKit::decode(&spec.kit)?;
    let mesh = MeshId(kit.mesh.0);
    let secrets = Arc::new(secrets_of(&kit));
    let home = spec.home.clone();
    let lctx = ctx.clone();
    // Client links in the run are slow (P2: 1.2 s RTT, 64 kbit/s).
    let link = LinkConfig {
        home: Kid(kit.home_node.0),
        address: Arc::new(move || lctx.peer(&home, Proto::Udp)),
        dial_timeout: Duration::from_secs(20),
        call_timeout: Duration::from_secs(30),
        refresh: Duration::from_secs(3),
        link: LinkClass::Constrained.settings(),
    };
    let issued = issued_ms(&spec.data_dir);
    let socket = ctx.bind_udp_std().map_err(|e| format!("bind: {e}"))?;
    let parts = wiring::device_parts(
        tokio::runtime::Handle::current(),
        mesh,
        secrets.clone(),
        issued,
        socket,
        link,
        ctx.seed(),
    )?;
    let (tx, rx) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let backlog = Arc::new(Mutex::new(DeviceReading::default()));
    lock(&workers).insert(
        spec.name.clone(),
        Worker {
            tx,
            stop: stop.clone(),
            address: spec.address.clone(),
            backlog: backlog.clone(),
        },
    );
    let _stop = StopWorker(stop.clone());
    let wspec = spec.clone();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        let vault = FileVault::new(wspec.data_dir.join("keys"));
        let path = wspec.data_dir.join("client.db");
        // Two connections, as the desktop app keeps them: one syncs with
        // the node, the other answers the run at once, online or not.
        let opened = wiring::open_client(&path, &wspec.address, &vault, parts).and_then(
            |(sync_client, dir)| {
                let window =
                    wiring::open_window(&path, &vault, mesh, secrets.clone(), issued, dir.clone())?;
                Ok((sync_client, window, dir))
            },
        );
        match opened {
            Ok((sync_client, window, dir)) => {
                let last_error = Arc::new(Mutex::new(None));
                let held = Arc::new(Mutex::new(HashSet::new()));
                let syncer = SyncLoop {
                    client: sync_client,
                    dir: dir.clone(),
                    copied: 0,
                    held: held.clone(),
                    last_error: last_error.clone(),
                    backlog,
                };
                let sync_stop = stop.clone();
                let sync_thread = std::thread::spawn(move || syncer.run(&sync_stop));
                DeviceLoop {
                    client: window,
                    dir,
                    secrets,
                    last_error,
                    held,
                    workers,
                    warm: false,
                }
                .run(&rx, &stop);
                stop.store(true, Ordering::Relaxed);
                let _ = sync_thread.join();
            }
            Err(e) => tracing::error!(device = %wspec.name, "client failed to open: {e}"),
        }
        let _ = done_tx.send(());
    });
    let _ = done_rx.await;
    Ok(())
}

/// The connection that syncs, on its own thread.
struct SyncLoop {
    client: Client,
    dir: ClientDirectory,
    copied: usize,
    /// The addresses whose records the client's own table holds.
    held: Arc<Mutex<HashSet<String>>>,
    last_error: Arc<Mutex<Option<String>>>,
    /// Read by [`ClientImpl::backlog`].
    backlog: Arc<Mutex<DeviceReading>>,
}

impl SyncLoop {
    fn run(mut self, stop: &AtomicBool) {
        let mut passes = 0;
        while !stop.load(Ordering::Relaxed) {
            let (err, busy) = match self.client.sync_now() {
                Ok(r) => {
                    let busy = !r.attempted
                        || r.error.is_some()
                        || r.more
                        || r.submitted + r.pulled + r.opened + r.receipts_sent > 0;
                    (r.error, busy)
                }
                Err(e) => (Some(e.to_string()), true),
            };
            *lock(&self.last_error) = err;
            passes += 1;
            // Unreadable counts as busy: the run then waits its bound.
            let held = self.client.backlog().map_or(1, |n| n as u64);
            let mut reading = lock(&self.backlog);
            reading.last = Some(Backlog {
                moving: held + u64::from(busy),
                passes,
            });
            reading.busy_unread |= busy;
            drop(reading);
            self.copy_records();
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    /// Hands the records the link has checked to the client's own table,
    /// which it seals from (and so offline).
    fn copy_records(&mut self) {
        let records = self.dir.records();
        if records.len() == self.copied {
            return;
        }
        let recs: Vec<DirectoryRecord> = records
            .iter()
            .map(|r| DirectoryRecord {
                address: r.address.clone(),
                mailbox: mm_client::MailboxId(r.mailbox.0),
                material: r.material.clone(),
            })
            .collect();
        if self.client.add_directory_records(&recs).is_ok() {
            self.copied = records.len();
            lock(&self.held).extend(recs.into_iter().map(|r| r.address));
        }
    }
}

/// The connection that answers the run.
struct DeviceLoop {
    client: Client,
    dir: ClientDirectory,
    secrets: Arc<DeviceSecrets>,
    last_error: Arc<Mutex<Option<String>>>,
    held: Arc<Mutex<HashSet<String>>>,
    workers: Arc<Mutex<HashMap<String, Worker>>>,
    /// Ready once; it stays so, offline or not.
    warm: bool,
}

impl DeviceLoop {
    fn run(mut self, rx: &mpsc::Receiver<Cmd>, stop: &AtomicBool) {
        while !stop.load(Ordering::Relaxed) {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(cmd) => self.handle(cmd),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    /// Gives the syncing connection a moment.
    fn sync(&mut self) {
        std::thread::sleep(Duration::from_millis(300));
    }

    fn ready(&mut self) -> Result<(), String> {
        if self.warm {
            return Ok(());
        }
        if !self.dir.has_nodes() {
            return Err(format!(
                "the trust feed has not arrived (last sync: {})",
                lock(&self.last_error).as_deref().unwrap_or("no error")
            ));
        }
        if self.dir.record(&self.secrets.address).is_none() {
            return Err("not enrolled yet".into());
        }
        // A device seals offline from the records it holds, so before the
        // run it holds those of every account in use, as an app holds its
        // contacts' keys: the accounts of the devices running now.
        let wanted: BTreeSet<String> = lock(&self.workers)
            .values()
            .map(|w| w.address.clone())
            .collect();
        let held = lock(&self.held);
        let missing: Vec<&String> = wanted.iter().filter(|a| !held.contains(*a)).collect();
        if !missing.is_empty() {
            return Err(format!("no keys yet for {missing:?}"));
        }
        drop(held);
        self.warm = true;
        Ok(())
    }

    fn handle(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Send(d, reply) => {
                let _ = reply.send(self.send(&d));
            }
            Cmd::Display(m, reply) => {
                let _ = reply.send(self.display(&m));
            }
            Cmd::Inspect(reply) => {
                let r = self.ready().and_then(|()| self.view());
                let _ = reply.send(r);
            }
            Cmd::Renew(reply) => {
                let _ = reply.send(self.renew());
            }
        }
    }

    /// Renews the device's certificate (design §11.4) and waits until the
    /// home node has accepted it: the syncing connection publishes it
    /// (op 28) at its next pass, and again while the node answers status 23
    /// (each session start and every 10 minutes).
    fn renew(&mut self) -> Result<(), String> {
        let oid = self.client.renew_device().map_err(|e| e.to_string())?;
        let deadline = Instant::now() + Duration::from_secs(25);
        loop {
            let certs = self.client.device_certs().map_err(|e| e.to_string())?;
            let state = certs.iter().find(|c| c.oid == oid);
            if state.is_some_and(|c| c.accepted_ms.is_some()) {
                return Ok(());
            }
            if Instant::now() > deadline {
                return Err(format!(
                    "the home node has not accepted the renewal (last status {:?})",
                    state.and_then(|c| c.last_status)
                ));
            }
            self.sync();
        }
    }

    fn send(&mut self, d: &Draft) -> Result<MsgId, String> {
        if !d.attachments.is_empty() {
            tracing::warn!(
                device = %self.secrets.device_name,
                "attachments are not supported yet: sending the text only"
            );
        }
        let id = self
            .client
            .send(&mm_client::Draft {
                id: None,
                to: d.to.join(", "),
                cc: d.cc.join(", "),
                bcc: d.bcc.join(", "),
                subject: d.subject.clone(),
                body: String::from_utf8_lossy(&d.body).into_owned(),
                in_reply_to: None,
                read_receipt: d.want_read_receipt,
                updated_ms: now_ms(),
            })
            .map_err(|e| e.to_string())?;
        // Sealed at once when every recipient's keys are held; otherwise
        // give the link a few seconds to fetch them.
        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            let detail = self.client.message(id).map_err(|e| e.to_string())?;
            if let Some(m) = detail.msg_id {
                return Ok(MsgId(m.0.to_vec()));
            }
            if Instant::now() > deadline {
                return Err(format!(
                    "not sealed: {}",
                    detail.outbox.map(|o| format!("{o:?}")).unwrap_or_default()
                ));
            }
            self.sync();
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn display(&mut self, msg: &MsgId) -> Result<(), String> {
        let id = self
            .client
            .list(Folder::Inbox)
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|m| m.msg_id.is_some_and(|x| x.0.as_slice() == msg.0.as_slice()))
            .map(|m| m.id)
            .ok_or("no such message in the inbox")?;
        let mut last = String::new();
        for _ in 0..10 {
            match self.client.open_message(id) {
                Ok(d) if d.locked_reason.is_none() => return Ok(()),
                Ok(d) => last = d.locked_reason.unwrap_or_default(),
                Err(e) => last = e.to_string(),
            }
            self.sync();
            std::thread::sleep(Duration::from_millis(300));
        }
        Err(last)
    }

    fn view(&mut self) -> Result<ClientView, String> {
        let mut view = ClientView {
            device_cert: self
                .client
                .current_cert()
                .map_err(|e| e.to_string())?
                .map(|o| o.0.to_vec()),
            ..ClientView::default()
        };
        for s in self.client.list(Folder::Inbox).map_err(|e| e.to_string())? {
            let Some(msg) = s.msg_id else {
                continue;
            };
            let d = self.client.message(s.id).map_err(|e| e.to_string())?;
            let opened = d.locked_reason.is_none();
            let verified = d.signature == SignatureState::Verified;
            view.inbox.push(Received {
                msg: MsgId(msg.0.to_vec()),
                from: d.from,
                visible_recipients: d.to.into_iter().chain(d.cc).collect(),
                subject: d.subject,
                body: d.body.into_bytes(),
                attachments: vec![],
                decrypted: opened,
                key_commit_ok: opened,
                signature_ok: opened && verified,
                chain_ok: opened && verified,
                // mm-client reports no status-3 reason code for a message
                // it could not verify; `signature_ok` carries that.
                unverified: None,
            });
        }
        let mut sent = self.client.list(Folder::Sent).map_err(|e| e.to_string())?;
        sent.extend(
            self.client
                .list(Folder::Outbox)
                .map_err(|e| e.to_string())?,
        );
        for s in sent {
            let Some(msg) = s.msg_id else {
                continue;
            };
            let mut receipts = Vec::new();
            for v in self.client.variants(s.id).map_err(|e| e.to_string())? {
                let held = self.client.receipts(&v).map_err(|e| e.to_string())?;
                receipts.extend(self.receipts(&v, &held));
            }
            view.sent.push(Sent {
                msg: MsgId(msg.0.to_vec()),
                receipts,
                // mm-client does not rebuild Envelopes from the Submission
                // yet (design v1.4 §11.3), so it neither counts them nor
                // can see a server change.
                rebuilt_envelopes: 0,
                server_changed: false,
            });
        }
        Ok(view)
    }

    /// The run's view of one variant's receipts, each checked for its link
    /// to its predecessor (design §11.7).
    fn receipts(
        &self,
        msg_id: &mm_core::MessageId,
        held: &[mm_client::StoredReceipt],
    ) -> Vec<Receipt> {
        let limits = Limits::default();
        let oids = |k: &StatementKind| -> HashSet<[u8; 32]> {
            held.iter()
                .filter(|r| r.kind == *k)
                .map(|r| r.oid.0)
                .collect()
        };
        let submits = oids(&StatementKind::Submit);
        let accepts = oids(&StatementKind::Accept);
        let deliveries = oids(&StatementKind::Delivery);
        let eids: HashSet<[u8; 32]> = held
            .iter()
            .filter(|r| r.kind == StatementKind::Submission)
            .filter_map(|r| statement::<SubmissionReceipt>(&r.statement, &limits))
            .flat_map(|s| s.eids.into_iter().map(|e| e.0))
            .collect();
        let has = |set: &HashSet<[u8; 32]>, o: &Oid| set.contains(&o.0);
        held.iter()
            .map(|r| {
                let (kind, status, code, linked) = match &r.kind {
                    StatementKind::Submit => (ReceiptKind::Submit, None, None, true),
                    StatementKind::Submission => (
                        ReceiptKind::SubmissionReceipt,
                        None,
                        None,
                        statement::<SubmissionReceipt>(&r.statement, &limits)
                            .is_some_and(|s| has(&submits, &s.submit) && s.msg_id == *msg_id),
                    ),
                    StatementKind::Accept => (
                        ReceiptKind::AcceptReceipt,
                        None,
                        None,
                        statement::<AcceptReceipt>(&r.statement, &limits)
                            .is_some_and(|a| has(&eids, &a.eid) && a.msg_id == *msg_id),
                    ),
                    StatementKind::Delivery => (
                        ReceiptKind::DeliveryReceipt,
                        None,
                        None,
                        statement::<DeliveryReceipt>(&r.statement, &limits)
                            .is_some_and(|d| has(&accepts, &d.accept)),
                    ),
                    StatementKind::Release => (
                        ReceiptKind::ReleaseReceipt,
                        None,
                        None,
                        statement::<ReleaseReceipt>(&r.statement, &limits)
                            .is_some_and(|x| has(&deliveries, &x.predecessor)),
                    ),
                    StatementKind::Read => (
                        ReceiptKind::ReadReceipt,
                        Some(1),
                        None,
                        self.capsule(msg_id, &r.statement, &limits)
                            .is_some_and(|x| x.delivery.is_some_and(|d| has(&deliveries, &d))),
                    ),
                    StatementKind::Rejected { code } => (
                        ReceiptKind::ReadReceipt,
                        Some(3),
                        Some(*code),
                        statement::<ReadReceipt>(&r.statement, &limits).is_some_and(|x| {
                            x.delivery.map_or_else(
                                || x.accept.is_some_and(|a| has(&accepts, &a)),
                                |d| has(&deliveries, &d),
                            )
                        }),
                    ),
                    StatementKind::Declined => (
                        ReceiptKind::ReadReceipt,
                        Some(4),
                        None,
                        statement::<ReadReceipt>(&r.statement, &limits)
                            .is_some_and(|x| x.delivery.is_some_and(|d| has(&deliveries, &d))),
                    ),
                    StatementKind::Bounce { reason } => (
                        ReceiptKind::Bounce,
                        None,
                        Some(*reason),
                        statement::<Bounce>(&r.statement, &limits)
                            .is_some_and(|b| has(&eids, &b.eid)),
                    ),
                };
                let covers_message =
                    matches!(kind, ReceiptKind::Submit | ReceiptKind::SubmissionReceipt);
                Receipt {
                    kind,
                    recipient: if covers_message {
                        None
                    } else {
                        // A recipient is (home node, mailbox): mailbox ids
                        // are unique only per node (design v1.4 row 34 (a)).
                        r.mailbox
                            .and_then(|m| match r.home {
                                Some(h) => self.dir.by_home_mailbox(&Kid(h), &MailboxId(m.0)),
                                None => self.dir.by_mailbox(&MailboxId(m.0)),
                            })
                            .map(|rec| rec.address)
                    },
                    device: match kind {
                        ReceiptKind::DeliveryReceipt
                        | ReceiptKind::ReleaseReceipt
                        | ReceiptKind::ReadReceipt => r
                            .device
                            .zip(r.home)
                            .zip(r.mailbox)
                            // The device of the recipient the receipt
                            // counted for (design v1.4 row 38).
                            .and_then(|((k, h), m)| {
                                mm_mail::client::device_name(&self.dir, &h, &m, &k)
                            })
                            .map(|(_, name)| name),
                        _ => None,
                    },
                    verified: true,
                    linked,
                    stamped: r.stamp.is_some(),
                    status,
                    code,
                }
            })
            .collect()
    }

    fn capsule(
        &self,
        msg_id: &mm_core::MessageId,
        capsule: &[u8],
        limits: &Limits,
    ) -> Option<ReadReceipt> {
        let mesh = self.dir.mesh();
        self.secrets.meks.iter().find_map(|m| {
            let (obj, _) = receipt::open_capsule(
                &m.secret,
                &mesh,
                &self.secrets.mailbox,
                msg_id,
                capsule,
                limits,
            )
            .ok()?;
            obj.parse::<ReadReceipt>(limits).ok().map(|s| s.body)
        })
    }
}

/// A statement's body, read without checking its signature (the client
/// checked it when it stored it).
fn statement<B: mm_core::object::Body>(bytes: &[u8], limits: &Limits) -> Option<B> {
    let obj = SignedObject::decode(bytes, limits).ok()?;
    if obj.t() == ObjectType::Message {
        return None;
    }
    obj.parse::<B>(limits).ok().map(|s| s.body)
}

impl MailClients {
    fn call<T: Send + 'static>(
        &self,
        spec: &ClientSpec,
        make: impl FnOnce(Reply<T>) -> Cmd,
    ) -> BoxFut<'_, Result<T, Error>> {
        let tx = lock(&self.workers)
            .get(&spec.name)
            .filter(|w| !w.stop.load(Ordering::Relaxed))
            .map(|w| w.tx.clone());
        let (rtx, rrx) = mpsc::sync_channel(1);
        let sent = tx.is_some_and(|tx| tx.send(make(rtx)).is_ok());
        Box::pin(async move {
            if !sent {
                return Err::<T, Error>("the device is not running".into());
            }
            tokio::task::spawn_blocking(move || rrx.recv_timeout(Duration::from_secs(30)))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|_| "the device did not answer".to_string())?
                .map_err(Error::from)
        })
    }
}

impl ClientImpl for MailClients {
    fn run(&self, ctx: NodeCtx, spec: ClientSpec) -> BoxFut<'static, ()> {
        let workers = self.workers.clone();
        Box::pin(async move {
            let name = spec.name.clone();
            if let Err(e) = run_client(workers, ctx, spec).await {
                tracing::error!(device = %name, "device failed to start: {e}");
            }
        })
    }

    fn send(&self, spec: &ClientSpec, draft: Draft) -> BoxFut<'_, Result<MsgId, Error>> {
        self.call(spec, |r| Cmd::Send(Box::new(draft), r))
    }

    fn display(&self, spec: &ClientSpec, msg: &MsgId) -> BoxFut<'_, Result<(), Error>> {
        let msg = msg.clone();
        self.call(spec, |r| Cmd::Display(msg, r))
    }

    fn inspect(&self, spec: &ClientSpec) -> BoxFut<'_, Result<ClientView, Error>> {
        self.call(spec, Cmd::Inspect)
    }

    fn backlog(&self, spec: &ClientSpec) -> BoxFut<'_, Result<Option<Backlog>, Error>> {
        let reading = lock(&self.workers)
            .get(&spec.name)
            .filter(|w| !w.stop.load(Ordering::Relaxed))
            .map(|w| {
                let mut r = lock(&w.backlog);
                let busy = std::mem::take(&mut r.busy_unread);
                r.last.map(|b| Backlog {
                    moving: b.moving + u64::from(busy),
                    ..b
                })
            });
        Box::pin(std::future::ready(match reading {
            Some(Some(b)) => Ok(Some(b)),
            // Running, but no pass finished yet: busy, not unreported.
            Some(None) => Ok(Some(Backlog {
                moving: 1,
                passes: 0,
            })),
            None => Err("the device is not running".into()),
        }))
    }

    fn renew_device(&self, spec: &ClientSpec) -> BoxFut<'_, Result<(), Error>> {
        self.call(spec, Cmd::Renew)
    }

    fn export_evidence(
        &self,
        _spec: &ClientSpec,
        _msg: &MsgId,
        _recipient: &str,
    ) -> BoxFut<'_, Result<Vec<u8>, Error>> {
        Box::pin(std::future::ready(Err::<Vec<u8>, Error>(
            "evidence export not built".into(),
        )))
    }
}
