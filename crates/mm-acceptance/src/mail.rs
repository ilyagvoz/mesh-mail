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
//!   half second and taking commands from the run. A sender's device exports
//!   a message's evidence with `mm-mail`'s `client::evidence`, rebuilding
//!   its Envelopes from the Submission it kept.
//! - [`MailEvidence`] reads an exported file with `mm-crypto`'s evidence
//!   verifier and reports its verdict in the run's terms.
//!
//! The cheating cases (design §19.3 step 7) and the faults (a crash between
//! commit and receipt, a full disk) are planted through `mm-mail`'s
//! `cheats` and `mm-node`'s fault hooks, which only this crate compiles in
//! (the `fault-hooks` features), each armed for one device, or one node,
//! message and mailbox.
//!
//! What the test mesh derives rather than being handed (the founding kit
//! carries no such keys): each node's release key from its identity seed,
//! and each user's mailbox key (MEK, epoch 1) from the identity seed its
//! devices share. A real enrolment hands the MEK between devices (§12.5).
//!
//! Each Bcc variant has its own `msg_id` (§11.2): the adapters report every
//! variant under the id of the message's first, which the run knows it by.
//!
//! The lost acceptance: N1's `mm-node` fault loses the armed acceptance
//! after signing custody; the relay's own report
//! ([`NodeHandle::acceptances_resent`]) gives [`NodeView::acceptances_resent`].
//! The origin's re-send timer (`e2e_timeout`, 1 h) is shortened by the run's
//! time scale, as the Charter may shorten its timers (see [`Plan`]).
//!
//! The list swap: the origin's `mm-mail` hook swaps the list; the sender's
//! other device checks the Sent copy and the key-9 list its node sends with
//! it against the Submit, and exports its evidence from them
//! (`client::evidence::rebuild_sent_copy`, `export_sent_copy`).
//!
//! Not built yet, so declared nowhere: attachments (a draft's attachments
//! are left out and logged; the content checks catch it), beacons, the
//! joiner, rogues, mesh-time sampling (clock skew), a display of mail whose
//! sender does not verify (forged From) and a second published mailbox key
//! (mislabelled MEK).
//!
//! Device renewal: [`ClientImpl::renew_device`] and
//! [`ClientView::device_cert`] are built (design §11.4, v1.4 rows 30 and
//! 31), but [`crate::sut::Part::DeviceRenewal`] is not declared: its check
//! also needs certified read on the client (a draft's `certified_read`, and
//! the certified open at display) and the verifier's `grant_certs`.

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
    AcceptReceipt, Bounce, DeliveryReceipt, EvidenceBundle, ReadReceipt, ReleaseReceipt,
    SubmissionReceipt, Submit, Which,
};
use mm_crypto::evidence::{
    Blame, Check, DeviceReport, ReadTime, RecipientReport, Rejection, Report,
    Verdict as ReportVerdict,
};
use mm_crypto::keys::MailboxKey;
use mm_crypto::sig::PublicKey;
use mm_crypto::{KemSecretKey, Signer as _, SigningKey, StaticDirectory, receipt};
use mm_mail::cheats;
use mm_mail::client::{ClientDirectory, DeviceSecrets, LinkConfig, evidence};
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
    Admin, Backlog, BoxFut, CheckResult, ClientImpl, ClientSpec, ClientView, CrashPoint, Draft,
    Error, EvidenceVerifier, Filing, Founding, GrantCert, MsgId, NodeImpl, NodeSpec, NodeView,
    Party, Plan, Receipt, ReceiptKind, Received, Sent, StoredReceipt, Verdict,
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

/// What the adapters of one run share.
#[derive(Default)]
pub struct Shared {
    /// What the founding fixed, for the evidence verifier.
    facts: Mutex<Option<Facts>>,
    /// Each sealed variant's `msg_id` → the id the run knows its message by:
    /// the first variant's, which [`ClientImpl::send`] returns. Each Bcc
    /// recipient's variant has its own `msg_id` (design §11.2), while the
    /// run counts one message; the views report every variant under the
    /// message's id.
    aliases: Mutex<HashMap<[u8; 32], [u8; 32]>>,
    /// Each account's address → its mailbox id, for the node hooks.
    mailboxes: Mutex<HashMap<String, [u8; 16]>>,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}

impl Shared {
    /// The id the run knows the message of variant `id` by.
    fn message_of(&self, id: &[u8; 32]) -> MsgId {
        MsgId(lock(&self.aliases).get(id).unwrap_or(id).to_vec())
    }

    fn mailbox(&self, address: &str) -> Result<MailboxId, Error> {
        lock(&self.mailboxes)
            .iter()
            .find(|(a, _)| a.eq_ignore_ascii_case(address))
            .map(|(_, m)| MailboxId(*m))
            .ok_or_else(|| format!("no account {address}").into())
    }
}

fn message_id(msg: &MsgId) -> Result<mm_core::MessageId, Error> {
    Ok(mm_core::MessageId(
        msg.0
            .as_slice()
            .try_into()
            .map_err(|_| "not a message id")?,
    ))
}

/// The mesh as the founding made it: the allied nodes with their names,
/// and each account's identity key, as a third party who checks evidence
/// knows them from the Charter and the directory.
#[derive(Clone)]
struct Facts {
    mesh: MeshId,
    dir: StaticDirectory,
}

/// [`AdmissionAdmin`], plus each node's hosted accounts.
#[derive(Debug, Default)]
pub struct MailAdmin {
    shared: Arc<Shared>,
}

impl MailAdmin {
    pub fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }
}

impl Admin for MailAdmin {
    fn found(&self, plan: &Plan) -> Result<Founding, Error> {
        let mut founding = AdmissionAdmin.found(plan)?;
        let mut hosted: BTreeMap<String, Vec<Hosted>> = BTreeMap::new();
        let mut dir = StaticDirectory::new();
        let mut mesh = None;
        for kit in founding.nodes.values() {
            let boot = NodeBootstrap::decode(kit).map_err(|e| format!("bootstrap: {e}"))?;
            let key = SigningKey::from_seed(&boot.identity_seed);
            dir.ally(key.public_key(), 0, u64::MAX);
            dir.name_node(key.kid(), &boot.name, 0, u64::MAX);
        }
        for kit in founding.devices.values() {
            let k = DeviceKit::decode(kit)?;
            mesh = Some(MeshId(k.mesh.0));
            lock(&self.shared.mailboxes).insert(k.address.clone(), k.mailbox_id);
            dir.set_uik(
                Kid(k.home_node.0),
                MailboxId(k.mailbox_id),
                SigningKey::from_seed(&k.uik_seed).kid(),
                0,
                u64::MAX,
            );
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
        if let Some(mesh) = mesh {
            *lock(&self.shared.facts) = Some(Facts { mesh, dir });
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
    shared: Arc<Shared>,
}

impl MailNodes {
    pub fn new(shared: Arc<Shared>) -> Self {
        Self {
            shared,
            ..Self::default()
        }
    }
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
            params: NodeParams {
                // Every peer reaches a node through the harness's loopback
                // relays, so all share one host (see NodeSpec).
                refusals_per_minute_per_host: spec.refusal_host_limit as usize,
                // The run compresses time; the Charter may shorten its
                // timers by the same factor (see Plan::time_scale).
                e2e_timeout: scaled(NodeParams::default().e2e_timeout, spec.time_scale),
                ..NodeParams::default()
            },
            seed: ctx.seed(),
        },
        &spec.data_dir,
        socket,
        Arc::new(OffsetClock(offset)),
        spawn,
    )?;
    if spec.crash_at == Some(CrashPoint::AfterCommitBeforeReceipt) {
        node.handle
            .arm_crash_after_commit()
            .map_err(|e| format!("arming the crash point: {e}"))?;
    }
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

/// `d` shortened by the run's time scale (at most 1), never below a second.
fn scaled(d: Duration, time_scale: f64) -> Duration {
    if !(time_scale > 0.0 && time_scale < 1.0) {
        return d;
    }
    d.mul_f64(time_scale).max(Duration::from_secs(1))
}

impl MailNodes {
    fn running(&self, spec: &NodeSpec) -> Result<Running, Error> {
        Ok(lock(&self.state)
            .running
            .get(&spec.name)
            .cloned()
            .ok_or("the node is not running")?)
    }

    /// The node id, message and mailbox a node hook is scoped to.
    fn scope(
        &self,
        spec: &NodeSpec,
        msg: &MsgId,
        mailbox: &str,
    ) -> Result<(Kid, mm_core::MessageId, MailboxId), Error> {
        let node = lock(&self.state)
            .ids
            .get(&spec.name)
            .copied()
            .ok_or("the node has not run yet")?;
        Ok((Kid(node), message_id(msg)?, self.shared.mailbox(mailbox)?))
    }
}

impl NodeImpl for MailNodes {
    fn set_disk_full(&self, spec: &NodeSpec, full: bool) -> Result<(), Error> {
        let r = lock(&self.state)
            .running
            .get(&spec.name)
            .cloned()
            .ok_or("the node is not running")?;
        r.handle.set_disk_full(full).map_err(|e| e.to_string())?;
        Ok(())
    }

    fn arm_wrong_release(&self, spec: &NodeSpec, msg: &MsgId, mailbox: &str) -> Result<(), Error> {
        let (node, m, mb) = self.scope(spec, msg, mailbox)?;
        cheats::arm_release(&node, &m, &mb, cheats::ReleaseCheat::WrongK2);
        Ok(())
    }

    fn arm_two_releases(&self, spec: &NodeSpec, msg: &MsgId, mailbox: &str) -> Result<(), Error> {
        let (node, m, mb) = self.scope(spec, msg, mailbox)?;
        cheats::arm_release(&node, &m, &mb, cheats::ReleaseCheat::TwoReleases);
        Ok(())
    }

    fn arm_swap_k2(&self, spec: &NodeSpec, msg: &MsgId, mailbox: &str) -> Result<(), Error> {
        let (node, m, mb) = self.scope(spec, msg, mailbox)?;
        cheats::arm_swap_k2(&node, &m, &mb);
        Ok(())
    }

    fn arm_swap_list(&self, spec: &NodeSpec, msg: &MsgId, mailbox: &str) -> Result<(), Error> {
        let (node, m, mb) = self.scope(spec, msg, mailbox)?;
        cheats::arm_swap_list(&node, &m, &mb);
        Ok(())
    }

    fn arm_lose_acceptance(&self, spec: &NodeSpec, msg: &MsgId) -> Result<(), Error> {
        let r = self.running(spec)?;
        let (core, shared, msg) = (r.core.clone(), self.shared.clone(), msg.clone());
        // The acceptance of an Envelope of `msg` that passed this node (as
        // origin, it signed it).
        let pick: mm_node::LoseFilter = Arc::new(move |meta: &mm_node::ItemMeta| {
            meta.accepts.iter().any(|e| {
                core.message_of_envelope(e)
                    .is_some_and(|m| shared.message_of(&m.0) == msg)
            })
        });
        r.handle
            .arm_lose_acceptance(pick)
            .map_err(|e| e.to_string())?;
        Ok(())
    }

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
        let shared = self.shared.clone();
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
                        msg: shared.message_of(&msg.0),
                        mailbox,
                    })
                    .collect(),
                relayed_receipts: r
                    .core
                    .relayed_receipts(r.handle.held_receipts().map_err(|e| e.to_string())?)
                    .into_iter()
                    .map(|(msg, bytes)| StoredReceipt {
                        msg: msg.map(|m| shared.message_of(&m.0)),
                        bytes,
                    })
                    .collect(),
                acceptances_dropped: messages_of(
                    &r.core,
                    &shared,
                    r.handle.acceptances_dropped().map_err(|e| e.to_string())?,
                ),
                acceptances_resent: messages_of(
                    &r.core,
                    &shared,
                    r.handle.acceptances_resent().map_err(|e| e.to_string())?,
                ),
                hosts_blocked: r.handle.stats().map_err(|e| e.to_string())?.hosts_blocked,
                busy_answers: r.handle.busy_answers().map_err(|e| e.to_string())?,
                crash_point_reached: r.handle.crash_point_reached().map_err(|e| e.to_string())?,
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

/// The run's messages of Envelopes that passed a node, in order; an
/// Envelope the node never saw is left out.
fn messages_of(core: &MailCore, shared: &Shared, eids: Vec<mm_node::ItemId>) -> Vec<MsgId> {
    eids.iter()
        .filter_map(|e| core.message_of_envelope(e))
        .map(|m| shared.message_of(&m.0))
        .collect()
}

// ---------------------------------------------------------------------------
// Clients

type Reply<T> = std::sync::mpsc::SyncSender<Result<T, String>>;

enum Cmd {
    Send(Box<Draft>, Reply<MsgId>),
    Display(MsgId, Reply<()>),
    Inspect(Reply<ClientView>),
    Renew(Reply<()>),
    Export(MsgId, String, Reply<Vec<u8>>),
    Lie(MsgId, LieKind, Reply<()>),
}

/// What a lying device says about a message it opened (design §19.3 step
/// 7).
enum LieKind {
    /// Code 5, embedding its own ReleaseReceipt.
    FalseRejection,
    /// Code 4, embedding its own, correct ReleaseReceipt.
    FalseCode4,
    /// Code 4, embedding the ReleaseReceipt of the other message's delivery.
    ForeignRelease(MsgId),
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
    shared: Arc<Shared>,
}

impl MailClients {
    pub fn new(shared: Arc<Shared>) -> Self {
        Self {
            shared,
            ..Self::default()
        }
    }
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
    shared: Arc<Shared>,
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
                // Its releases are kept from the first, so a lie can embed
                // one of an earlier delivery.
                cheats::watch_releases(&secrets.device.kid());
                let sync_stop = stop.clone();
                let sync_thread = std::thread::spawn(move || syncer.run(&sync_stop));
                DeviceLoop {
                    client: window,
                    dir,
                    secrets,
                    last_error,
                    held,
                    workers,
                    shared,
                    rebuilt: HashMap::new(),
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
    shared: Arc<Shared>,
    /// Each sent variant's rebuild, once its SubmissionReceipt is held: it
    /// never changes after.
    rebuilt: HashMap<[u8; 32], evidence::Rebuild>,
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
            Cmd::Export(m, recipient, reply) => {
                let _ = reply.send(self.export(&m, &recipient));
            }
            Cmd::Lie(m, kind, reply) => {
                let _ = reply.send(self.lie(&m, &kind));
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

    /// The Inbox entry of the run's message `msg`, with the id of the
    /// variant this device received.
    fn inbox_entry(&self, msg: &MsgId) -> Result<(mm_client::LocalId, [u8; 32]), String> {
        self.client
            .list(Folder::Inbox)
            .map_err(|e| e.to_string())?
            .into_iter()
            .find_map(|m| {
                let x = m.msg_id?;
                (self.shared.message_of(&x.0) == *msg).then_some((m.id, x.0))
            })
            .ok_or_else(|| "no such message in the inbox".to_string())
    }

    /// Signs a status-3 rejection of `msg`, which this device opened, in
    /// place of a read receipt, and queues it for its node, which stamps it
    /// and sends it on.
    fn lie(&mut self, msg: &MsgId, kind: &LieKind) -> Result<(), String> {
        use mm_core::types::RejectCode;
        let (id, own) = self.inbox_entry(msg)?;
        let (code, release_of) = match kind {
            LieKind::FalseRejection => (RejectCode::KwDoesNotOpen, own),
            LieKind::FalseCode4 => (RejectCode::GrantMismatch, own),
            LieKind::ForeignRelease(other) => {
                (RejectCode::GrantMismatch, self.inbox_entry(other)?.1)
            }
        };
        if release_of == own && matches!(kind, LieKind::ForeignRelease(_)) {
            return Err("the foreign release is of the same message".into());
        }
        let (kid, msg_id) = (self.secrets.device.kid(), mm_core::MessageId(own));
        cheats::arm_lie(
            &kid,
            &msg_id,
            cheats::Lie {
                code,
                release_of: mm_core::MessageId(release_of),
            },
        )?;
        let told = self.client.force_read_receipt(id);
        // Told, it is gone; not told, it must not wait for a later receipt.
        cheats::disarm_lie(&kid, &msg_id);
        told.map_err(|e| e.to_string())
    }

    fn send(&mut self, d: &Draft) -> Result<MsgId, String> {
        // The cheating sender's cases (design §19.3 step 7): armed until the
        // message is sealed, whichever of the device's seals it takes.
        let entries: Vec<(String, cheats::EntryCheat)> = [
            (&d.junk_wrap_for, cheats::EntryCheat::JunkWrap),
            (&d.junk_k2_for, cheats::EntryCheat::JunkK2),
            (
                &d.junk_k2_uncommitted_for,
                cheats::EntryCheat::JunkK2Uncommitted,
            ),
        ]
        .into_iter()
        .filter_map(|(a, c)| a.clone().map(|a| (a, c)))
        .collect();
        let kid = self.secrets.device.kid();
        let armed = !entries.is_empty();
        if armed {
            cheats::arm_seal(&kid, cheats::SealCheats { entries });
        }
        let sent = self.send_draft(d);
        if armed {
            cheats::disarm_seal(&kid);
        }
        sent
    }

    fn send_draft(&mut self, d: &Draft) -> Result<MsgId, String> {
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
                // Every variant, Bcc ones included, under the message's id.
                let variants = self.client.variants(id).map_err(|e| e.to_string())?;
                let mut aliases = lock(&self.shared.aliases);
                for v in variants {
                    aliases.insert(v.0, m.0);
                }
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
        let (id, _) = self.inbox_entry(msg)?;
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
                msg: self.shared.message_of(&msg.0),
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
            let msg = self.shared.message_of(&msg.0);
            let mut receipts = Vec::new();
            let (mut rebuilt, mut changed) = (0, false);
            for v in self.client.variants(s.id).map_err(|e| e.to_string())? {
                let held = self.client.receipts(&v).map_err(|e| e.to_string())?;
                receipts.extend(self.receipts(&v, &held));
                if let Some(r) = self.rebuild(&v, &held) {
                    rebuilt += r.bodies.len() as u32;
                    changed |= r.changed;
                }
            }
            // A Sent copy per variant on another device: one message.
            match view.sent.iter_mut().find(|x| x.msg == msg) {
                Some(x) => {
                    x.receipts.extend(receipts);
                    x.rebuilt_envelopes += rebuilt;
                    x.server_changed |= changed;
                }
                None => view.sent.push(Sent {
                    msg,
                    receipts,
                    rebuilt_envelopes: rebuilt,
                    server_changed: changed,
                }),
            }
        }
        Ok(view)
    }

    /// Design §11.3, "Rebuilding the Envelopes", once the node has signed
    /// for variant `v`: on the device that sealed it from its Submission,
    /// on the sender's other devices from the Sent copy and its key-9 list,
    /// checked against the Submit first.
    fn rebuild(
        &mut self,
        v: &mm_core::MessageId,
        held: &[mm_client::StoredReceipt],
    ) -> Option<evidence::Rebuild> {
        if let Some(r) = self.rebuilt.get(&v.0) {
            return Some(r.clone());
        }
        let sv = self.client.sent_variant(v).ok()??;
        let rebuilt = match (sv.submission, sv.sent_copy) {
            (Some(sub), _) => evidence::rebuild(&self.dir.mesh(), self.dir.limits(), v, &sub, held),
            (None, Some(copy)) => {
                evidence::rebuild_sent_copy(&self.dir, &self.secrets.mailbox, v, &copy, held)
            }
            (None, None) => Ok(None),
        };
        match rebuilt {
            Ok(Some(r)) => {
                self.rebuilt.insert(v.0, r.clone());
                Some(r)
            }
            Ok(None) => None,
            Err(e) => {
                tracing::warn!(device = %self.secrets.device_name, "rebuilding the Envelopes: {e}");
                None
            }
        }
    }

    /// The evidence file of message `msg` for `recipient` (an address), from
    /// the variant sealed to that recipient.
    fn export(&mut self, msg: &MsgId, recipient: &str) -> Result<Vec<u8>, String> {
        let mut sent = self.client.list(Folder::Sent).map_err(|e| e.to_string())?;
        sent.extend(
            self.client
                .list(Folder::Outbox)
                .map_err(|e| e.to_string())?,
        );
        for s in sent {
            for v in self.client.variants(s.id).map_err(|e| e.to_string())? {
                if self.shared.message_of(&v.0) != *msg {
                    continue;
                }
                let Some(sv) = self.client.sent_variant(&v).map_err(|e| e.to_string())? else {
                    continue;
                };
                let Some((_, mailbox)) = sv
                    .recipients
                    .iter()
                    .find(|(a, _)| a.eq_ignore_ascii_case(recipient))
                else {
                    continue;
                };
                let held = self.client.receipts(&v).map_err(|e| e.to_string())?;
                let mailbox = MailboxId(mailbox.0);
                return match (&sv.submission, &sv.sent_copy) {
                    (Some(sub), _) => {
                        evidence::export(&self.secrets, &self.dir, &v, sub, &held, &mailbox)
                    }
                    (None, Some(copy)) => evidence::export_sent_copy(
                        &self.secrets,
                        &self.dir,
                        &v,
                        copy,
                        &held,
                        &mailbox,
                    ),
                    (None, None) => {
                        Err("this device holds neither the Submission nor the Sent copy".into())
                    }
                };
            }
        }
        Err(format!("no sent message to {recipient} with that id"))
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
                        r.mailbox
                            .and_then(|m| self.dir.by_mailbox(&MailboxId(m.0)))
                            .map(|rec| rec.address)
                    },
                    device: match kind {
                        ReceiptKind::DeliveryReceipt
                        | ReceiptKind::ReleaseReceipt
                        | ReceiptKind::ReadReceipt => r
                            .device
                            .and_then(|k| mm_mail::client::device_name(&self.dir, &k))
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
        let shared = self.shared.clone();
        Box::pin(async move {
            let name = spec.name.clone();
            if let Err(e) = run_client(workers, shared, ctx, spec).await {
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
        spec: &ClientSpec,
        msg: &MsgId,
        recipient: &str,
    ) -> BoxFut<'_, Result<Vec<u8>, Error>> {
        let (msg, recipient) = (msg.clone(), recipient.to_owned());
        self.call(spec, |r| Cmd::Export(msg, recipient, r))
    }

    fn send_false_rejection(
        &self,
        spec: &ClientSpec,
        msg: &MsgId,
    ) -> BoxFut<'_, Result<(), Error>> {
        let msg = msg.clone();
        self.call(spec, |r| Cmd::Lie(msg, LieKind::FalseRejection, r))
    }

    fn send_false_code4(&self, spec: &ClientSpec, msg: &MsgId) -> BoxFut<'_, Result<(), Error>> {
        let msg = msg.clone();
        self.call(spec, |r| Cmd::Lie(msg, LieKind::FalseCode4, r))
    }

    fn send_foreign_release(
        &self,
        spec: &ClientSpec,
        msg: &MsgId,
        other: &MsgId,
    ) -> BoxFut<'_, Result<(), Error>> {
        let (msg, other) = (msg.clone(), other.clone());
        self.call(spec, |r| Cmd::Lie(msg, LieKind::ForeignRelease(other), r))
    }
}

// ---------------------------------------------------------------------------
// Evidence

/// The largest evidence file the verifier reads.
const MAX_EVIDENCE: usize = 64 * 1024 * 1024;

/// Problems the verifier lists that point to a party's misbehaviour (a node
/// that signed conflicting statements, an origin that changed a list)
/// rather than to a file that does not check out. A key 9 that does not
/// give the Submit's lists is the file's own fault, so it is not here.
const MISBEHAVIOUR: [&str; 6] = [
    "different ReleaseReceipts",
    "contradicts its own acceptance or release",
    "two different AcceptReceipts",
    "did not commit to",
    "never committed to",
    "did not submit",
];

/// The evidence verifier of design §11.7 (`mm-crypto`'s), as a third party
/// runs it: it knows the mesh from the founding (the allied nodes and their
/// names, each account's identity key) and nothing of the run.
#[derive(Debug, Default)]
pub struct MailEvidence {
    shared: Arc<Shared>,
}

impl MailEvidence {
    pub fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }
}

impl EvidenceVerifier for MailEvidence {
    fn verify(&self, bytes: &[u8]) -> Result<Verdict, Error> {
        let facts = lock(&self.shared.facts)
            .clone()
            .ok_or("the mesh was not founded through this adapter")?;
        let limits = Limits::default();
        let bundle = EvidenceBundle::decode(bytes, MAX_EVIDENCE, &limits)
            .map_err(|e| format!("evidence file: {e}"))?;
        let mailbox = bundle
            .wraps
            .first()
            .ok_or("the file discloses no recipient's wrap")?
            .mailbox;
        let report = mm_crypto::evidence::verify(&bundle, &facts.mesh, &facts.dir, &limits)
            .map_err(|e| format!("verifier: {e}"))?;
        Ok(verdict_of(&report, &bundle, &mailbox, &limits))
    }
}

fn check_result(c: &Check) -> CheckResult {
    match c {
        Check::Passed => CheckResult::Passed,
        Check::Failed(_) => CheckResult::Failed,
        Check::NotChecked(_) => CheckResult::NotMade,
    }
}

/// The run's view of the verifier's report on one recipient.
fn verdict_of(
    report: &Report,
    bundle: &EvidenceBundle,
    mailbox: &MailboxId,
    limits: &Limits,
) -> Verdict {
    let rcpts: Vec<&RecipientReport> = report.recipients_for(mailbox).collect();
    let first = rcpts.first();
    let devices: Vec<&DeviceReport> = rcpts.iter().flat_map(|r| &r.devices).collect();
    let rejections: Vec<&Rejection> = rcpts.iter().flat_map(|r| &r.rejections).collect();
    let counted: Vec<&&Rejection> = rejections
        .iter()
        .filter(|x| x.stamped_at.is_some() && !matches!(x.verdict, ReportVerdict::Malformed(_)))
        .collect();
    let rejected = !counted.is_empty();
    let lists = bundle
        .statements
        .iter()
        .filter_map(|o| o.parse::<Submit>(limits).ok())
        .find(|s| s.body.msg_id == report.msg_id)
        .map(|s| s.body.lists);
    Verdict {
        valid: report.sender.as_ref().is_some_and(|s| s.signer_valid)
            && first.is_some()
            && report
                .problems
                .iter()
                .all(|p| MISBEHAVIOUR.iter().any(|m| p.what.contains(m))),
        delivered: devices
            .iter()
            .any(|d| d.signer_valid && d.delivered_at.is_some()),
        could_open: rcpts
            .iter()
            .any(|r| !r.node_conflict && r.devices.iter().any(|d| d.could_open)),
        displayed: devices.iter().any(|d| d.read.is_some()),
        read_time_attested: devices
            .iter()
            .any(|d| matches!(d.read, Some(ReadTime::Attested { .. }))),
        rejected,
        refuted: rejected && counted.iter().all(|x| x.verdict == ReportVerdict::Refuted),
        blames: counted.iter().find_map(|x| match x.verdict {
            ReportVerdict::Stands(b) => Some(match b {
                Blame::Sender => Party::Sender,
                Blame::SenderServer => Party::SenderServer,
                Blame::HomeNode => Party::HomeNode,
                Blame::Dispute => Party::Dispute,
            }),
            ReportVerdict::Unsettled(_) => Some(Party::Dispute),
            _ => None,
        }),
        envelopes: report.envelopes.len() as u32,
        list_hashes: match (&bundle.list_hashes, lists) {
            (Some(k9), Some(lists)) => mm_crypto::wrap::lists_hash(k9) == lists,
            _ => false,
        },
        committed_wraps: first.is_some_and(|r| !matches!(r.commitment, Check::NotChecked(_))),
        origin_check: first.map_or(CheckResult::NotMade, |r| check_result(&r.origin)),
        commitment_check: first.map_or(CheckResult::NotMade, |r| check_result(&r.commitment)),
        two_releases: report
            .problems
            .iter()
            .any(|p| p.what.contains("different ReleaseReceipts")),
        malformed_rejection: rejections
            .iter()
            .any(|x| x.stamped_at.is_some() && matches!(x.verdict, ReportVerdict::Malformed(_))),
        grant_certs: devices
            .iter()
            .flat_map(|d| &d.grant_certs)
            .map(|g| GrantCert {
                which: match g.which {
                    Which::K2 => 2,
                    Which::K3 => 3,
                },
                cert: g.cert.0.to_vec(),
            })
            .collect(),
    }
}
