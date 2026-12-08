//! The [`NodeImpl`] and [`ClientImpl`] adapters over `mm-mail`, and the
//! [`Admin`] that founds a mesh for them.
//!
//! - [`MailAdmin`] founds the mesh with [`AdmissionAdmin`] and adds to each
//!   node's kit the accounts it hosts (local part, mailbox id and identity
//!   key of each user homed there), which a node needs to sign its users'
//!   UserCerts. Device kits are unchanged.
//! - [`MailNodes`] runs a node: `mm-mail`'s allied mail node
//!   ([`start_allied_node`]): `mm-node` with the mail service, its trust
//!   store, `mm-admission`'s authenticator over that store, devices on the
//!   device ALPN, and `mm-discovery` beaconing on the node's [`crate::lan::LanPort`]
//!   (N2 and the joiner) and handing the discovery key on in sessions.
//!   Allied nodes and their keys come from the live trust set, which
//!   sessions sync. Peers are dialled at the harness's relay addresses, by
//!   node id, through discovery's resolver (see the note on [`NodeImpl`]);
//!   the joiner's stale kit contacts resolve to nothing until its first
//!   session, so it finds the mesh by beacon.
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
//! carries no such key): each node's release key from its identity seed.
//! Each user's mailbox keys (MEKs) come from the founding kit, the same on
//! each of its devices, epochs 1, 2, ... in the kit's order, as a real
//! enrolment hands them between devices (§12.5). A user of
//! [`Plan::two_meks`] holds two, but its devices publish only the newest as
//! their KeyBundle: a node keeps one KeyBundle per mailbox, not the several
//! of design §12.5. The run's cheating sender gets the other MEK's public
//! key from the founding (as it would from an earlier KeyBundle after a
//! rotation), seals to it, and names the published one: the mislabelled
//! MEK.
//!
//! Each Bcc variant has its own `msg_id` (§11.2): nodes and clients share a
//! [`MsgAliases`], so the run sees each message under the one id that `send`
//! returned.
//!
//! Each node keeps mesh time over its own clock, set off by
//! [`NodeSpec::clock_offset_ms`] (design §13.2): admission, its trust
//! store and discovery judge by that time and its state, and its view
//! reports the state, the mail service's HLC and the offset Marzullo's
//! algorithm gave.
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
//! The rogues are in [`crate::rogue`].
//!
//! Device renewal ([`crate::sut::Part::DeviceRenewal`], design §11.4, v1.4
//! rows 30 and 31): [`ClientImpl::renew_device`] returns once the home node
//! has accepted the new DeviceCert (op 28), and [`ClientView::device_cert`]
//! names the device's newest certificate by `oid`. Which certificate each
//! grant used comes only from the verifier's report on the exported file:
//! `DeviceReport::grant_certs` names, for each grant that recomputed, the
//! certificate its signed ReleaseReceipts carry (key 23), and
//! [`MailEvidence`] passes those on as [`Verdict::grant_certs`] unchanged.
//! Nothing the device or the run believes about its certificates enters
//! that list.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mm_admission::DialTarget;
use mm_admission::kit::NodeBootstrap;
use mm_client::{Client, DirectoryRecord, FileVault, Folder, SignatureState, StatementKind};
use mm_core::ids::{Kid, MailboxId, MeshId, Oid};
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
use mm_crypto::{KemSecretKey, Signer as _, SigningKey, StaticDirectory, receipt};
use mm_discovery::{DiscoveryParams, Lan, Resolver};
use mm_mail::allied::{AlliedNode, AlliedSetup, start_allied_node_with_time};
use mm_mail::cheats;
use mm_mail::client::{ClientDirectory, DeviceSecrets, LinkConfig, evidence};
use mm_mail::node::{Account, MailCore, MeshTrust, NodeIdentity};
use mm_mail::wiring;
use mm_net::PeerId;
use mm_net::cbor::Value;
use mm_net::link::LinkClass;
use mm_node::{MeshTime, NodeHandle, NodeParams, Spawner, TimeState};
use mm_testkit::{NodeCtx, Proto};
use sha2::{Digest, Sha256};

use crate::admission::{AdmissionAdmin, DeviceKit};
use crate::lan::PortLan;
use crate::sut::{
    Admin, Backlog, BoxFut, CheckResult, ClientImpl, ClientSpec, ClientView, Contact,
    ContactSource, CrashPoint, Draft, Error, EvidenceVerifier, Filing, Founding, GrantCert, MsgId,
    NodeImpl, NodeSpec, NodeView, Party, Plan, Receipt, ReceiptKind, Received, Refusal, Sent,
    StoredReceipt, TimeStatus, Verdict,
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

/// One id per message for the run, across its Bcc variants.
///
/// A message with Bcc recipients goes out as several variants, each with
/// its own `msg_id` (design §11.2): the visible one, and one per Bcc
/// recipient, sealed and filed only for that recipient. The run knows a
/// message by the one id [`ClientImpl::send`] returns, the message's own
/// (its first variant's). The sender's device records here every variant
/// it sealed, and the views report a filing or a received copy of any
/// variant under that id, as they report the sender's receipts for all
/// variants under it. Nothing crosses the mesh: only the sender knows
/// which variants belong together.
#[derive(Clone, Default)]
pub struct MsgAliases(Arc<Mutex<Aliases>>);

#[derive(Default)]
struct Aliases {
    /// Variant `msg_id` → the run's id for its message. Set once: a later
    /// reading never moves a variant to another message.
    variants: HashMap<Vec<u8>, MsgId>,
    /// (device, its local id of a sent message) → the run's id for it,
    /// kept across the device's restarts.
    sent: HashMap<(String, i64), MsgId>,
}

impl std::fmt::Debug for MsgAliases {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("MsgAliases")
            .field(&lock(&self.0).variants.len())
            .finish()
    }
}

impl MsgAliases {
    /// Records the variants of the message `id` that `device`'s `client`
    /// holds as sent, once sealed, and returns the run's id for it: the
    /// message's own `msg_id` when first read. `None` while it waits to be
    /// sealed.
    ///
    /// The variants are stored in the same transaction as that id. A
    /// variant sealed again after a status-9 refusal gets a new id (and so
    /// may the message, if none had gone out), so this is read again each
    /// time the sender's view is. A Sent copy synced from another of the
    /// sender's devices lists the variants it applied, under the id of the
    /// first to arrive: those the sealing device recorded keep its id.
    pub fn record_sent(
        &self,
        client: &Client,
        device: &str,
        id: mm_client::LocalId,
    ) -> Result<Option<MsgId>, String> {
        let Some(current) = client.message(id).map_err(|e| e.to_string())?.msg_id else {
            return Ok(None);
        };
        let variants = client.variants(id).map_err(|e| e.to_string())?;
        Ok(Some(self.record(
            device,
            id.0,
            &current.0,
            variants.into_iter().map(|v| v.0.to_vec()),
        )))
    }

    /// [`Self::record_sent`] over what the client reported: `current`, the
    /// message's `msg_id` now, and its `variants`.
    pub(crate) fn record(
        &self,
        device: &str,
        local: i64,
        current: &[u8],
        variants: impl IntoIterator<Item = Vec<u8>>,
    ) -> MsgId {
        let mut a = lock(&self.0);
        let key = (device.to_owned(), local);
        let msg = match a.sent.get(&key) {
            Some(m) => m.clone(),
            None => a
                .variants
                .get(current)
                .cloned()
                .unwrap_or_else(|| MsgId(current.to_vec())),
        };
        a.sent.insert(key, msg.clone());
        a.variants
            .entry(current.to_vec())
            .or_insert_with(|| msg.clone());
        for v in variants {
            a.variants.entry(v).or_insert_with(|| msg.clone());
        }
        msg
    }

    /// The run's id for a variant's `msg_id`: its message's, else itself.
    pub fn message_of(&self, variant: &[u8]) -> MsgId {
        lock(&self.0)
            .variants
            .get(variant)
            .cloned()
            .unwrap_or_else(|| MsgId(variant.to_vec()))
    }

    /// A node's filings, each under its message's id.
    pub fn filings(&self, filed: Vec<(mm_core::MessageId, String)>) -> Vec<Filing> {
        filed
            .into_iter()
            .map(|(msg, mailbox)| Filing {
                msg: self.message_of(&msg.0),
                mailbox,
            })
            .collect()
    }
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

// ---------------------------------------------------------------------------
// Founding

/// A node's kit as [`MailAdmin`] issues it: its admission bootstrap, the
/// accounts it hosts, and whether it is the run's joiner.
struct NodeKit {
    boot: Vec<u8>,
    accounts: Vec<Hosted>,
    /// It starts in joiner mode (design §7.6).
    joining: bool,
    /// Its kit contacts' recorded addresses are stale (design §19.3 step
    /// 5): until its first session, the dial resolver answers nothing.
    stale_contacts: bool,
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
            (2, Value::Bool(self.joining)),
            (3, Value::Bool(self.stale_contacts)),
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
        let flag = |k| v.get(k).and_then(Value::as_bool).unwrap_or(false);
        Ok(Self {
            boot,
            accounts,
            joining: flag(2),
            stale_contacts: flag(3),
        })
    }
}

/// What the adapters of one run share.
#[derive(Default)]
pub struct Shared {
    /// What the founding fixed, for the evidence verifier.
    facts: Mutex<Option<Facts>>,
    /// One id per message for the run, across its Bcc variants: see
    /// [`MsgAliases`].
    aliases: MsgAliases,
    /// Each account's address → its mailbox id, for the node hooks.
    mailboxes: Mutex<HashMap<String, [u8; 16]>>,
    /// Each account's address → the public keys of its MEKs, as its
    /// KeyBundles publish them, for a cheating sender to seal to.
    meks: Mutex<HashMap<String, Vec<Vec<u8>>>>,
    /// What each device has queued, so a retried send is never a second
    /// copy: see [`Queued`].
    queued: Queued,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}

impl Shared {
    /// The id the run knows the message of variant `id` by.
    fn message_of(&self, id: &[u8]) -> MsgId {
        self.aliases.message_of(id)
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
            lock(&self.shared.meks).insert(
                k.address.clone(),
                meks_of(&k)?.iter().map(|m| m.public().0.to_vec()).collect(),
            );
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
            let joining = *name == plan.joiner.name;
            let stale_contacts = plan
                .genesis_nodes
                .iter()
                .chain(std::iter::once(&plan.joiner))
                .any(|n| n.name == *name && n.stale_contacts);
            *kit = NodeKit {
                boot: std::mem::take(kit),
                accounts: hosted.remove(name).unwrap_or_default(),
                joining,
                stale_contacts,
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

#[derive(Debug, Clone, Copy)]
struct OffsetClock(i64);

impl mm_node::Clock for OffsetClock {
    fn now_ms(&self) -> u64 {
        now_ms().saturating_add_signed(self.0)
    }
}

#[derive(Clone)]
struct Running {
    node: AlliedNode,
    me: [u8; 32],
    /// Which start of the node this is, so a stopping run never removes
    /// the entry of the run that replaced it.
    run: u64,
}

/// A set of ids or key ids.
type Ids = BTreeSet<Vec<u8>>;

/// What `trust` holds ([`NodeView::trust_held`], [`NodeView::trust_peers`]):
/// the ids of the trust set's stored and waiting objects, as the node
/// judges by them, and of every object row in `trust.db` itself (its log,
/// its waiting objects, the Revocations it keeps aside); and the peers that
/// `trust.db` keeps a sync bookmark for or names as a waiting object's
/// sender.
fn trust_held(trust: &mm_node::NodeTrust) -> Result<(Ids, Ids), Error> {
    let mut held: Ids = {
        let set = trust.read();
        set.stored_objects()
            .iter()
            .map(|o| o.oid().0.to_vec())
            .chain(set.pending_oids().into_iter().map(|o| o.0.to_vec()))
            .collect()
    };
    let path = trust.data_dir().join("trust.db");
    let db = rusqlite::Connection::open_with_flags(
        &path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("opening {}: {e}", path.display()))?;
    db.busy_timeout(Duration::from_secs(5))
        .map_err(|e| e.to_string())?;
    let column = |sql: &str| -> Result<Vec<Vec<u8>>, Error> {
        let mut stmt = db.prepare(sql).map_err(|e| format!("{sql}: {e}"))?;
        let out = stmt
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .and_then(|rows| rows.collect::<Result<Vec<_>, _>>())
            .map_err(|e| format!("{sql}: {e}"))?;
        Ok(out)
    };
    for sql in [
        "SELECT oid FROM log",
        "SELECT oid FROM pending",
        "SELECT oid FROM own_revocations",
    ] {
        held.extend(column(sql)?);
    }
    let mut peers = BTreeSet::new();
    for sql in [
        "SELECT peer FROM bookmarks",
        "SELECT sender FROM pending WHERE sender IS NOT NULL",
        "SELECT sender FROM pending_senders",
    ] {
        // A peer asked for an object is kept as a byte 1 and its id.
        peers.extend(column(sql)?.into_iter().map(|p| match p.len() {
            33 => p[1..].to_vec(),
            _ => p,
        }));
    }
    Ok((held, peers))
}

/// How a rogue reaches a node: its id and the keys its AuthInit is sealed
/// and checked with. All of it is public mesh state.
#[derive(Clone, Debug)]
pub(crate) struct Target {
    pub(crate) id: [u8; 32],
    pub(crate) dial: DialTarget,
}

#[derive(Default)]
pub(crate) struct NodesState {
    running: HashMap<String, Running>,
    /// Harness name → node id, for every node this adapter has started.
    ids: HashMap<String, [u8; 32]>,
    /// Harness name → how to dial it, for every node started.
    pub(crate) targets: HashMap<String, Target>,
    /// Node id → harness name, for parties that are no node of this
    /// adapter (the rogues), so a node's views name them as the run does.
    pub(crate) others: HashMap<[u8; 32], String>,
    /// Per node name: its refusals over all its runs, and how many of its
    /// current run's were read.
    refusals: HashMap<String, (Vec<u64>, u64)>,
    runs: u64,
}

/// Runs nodes over `mm-mail`'s allied node: `mm-node` with the mail
/// service, `mm-admission`'s authenticator over the node's trust store,
/// and `mm-discovery`.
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

impl MailNodes {
    /// What the nodes this adapter started publish: for the rogues.
    pub(crate) fn state(&self) -> Arc<Mutex<NodesState>> {
        self.state.clone()
    }
}

/// Stops a node when its run is aborted.
struct StopNode {
    state: Arc<Mutex<NodesState>>,
    name: String,
    node: AlliedNode,
    run: u64,
}

impl Drop for StopNode {
    fn drop(&mut self) {
        self.node.shutdown();
        let mut st = lock(&self.state);
        if st
            .running
            .get(&self.name)
            .is_some_and(|r| r.run == self.run)
        {
            st.running.remove(&self.name);
        }
    }
}

/// Discovery's timers in the run. The run compresses protocol time
/// ([`NodeSpec::time_scale`]), so beacons and reviews come sooner than the
/// design's defaults; the stale-key gap stays, as it keeps a joiner under
/// a responder's per-address refusal bound (5 a minute). The op-13
/// timeout is left at its default: [`start_allied_node`] never lets it
/// below the node's own request timeout, as a peer holds an op 13 for up
/// to half that before it answers BUSY (§7.3).
fn discovery_params() -> DiscoveryParams {
    DiscoveryParams {
        beacon_fast: Duration::from_secs(1),
        beacon_fast_for: Duration::from_secs(60),
        beacon_slow: Duration::from_secs(5),
        beacon_redial: Duration::from_secs(5),
        allied_refresh: Duration::from_secs(1),
        rotation_jitter: Duration::from_secs(10),
        contact_fallback: Duration::from_secs(2),
        review_interval: Duration::from_secs(10),
        tick: Duration::from_millis(500),
        ..DiscoveryParams::default()
    }
}

/// The node's parameters in the run.
pub(crate) fn node_params(refusal_host_limit: u32) -> NodeParams {
    NodeParams {
        refusals_per_minute_per_host: refusal_host_limit as usize,
        ..NodeParams::default()
    }
}

async fn run_node(
    state: Arc<Mutex<NodesState>>,
    ctx: NodeCtx,
    spec: NodeSpec,
) -> Result<(), Error> {
    let kit = NodeKit::decode(&spec.kit)?;
    let boot = NodeBootstrap::decode(&kit.boot).map_err(|e| format!("bootstrap: {e}"))?;
    // The node keeps mesh time over its own system clock, which the run
    // may set off (N3, a day ahead); certificates are judged by mesh time
    // and its state (design §13.3).
    let time = Arc::new(MeshTime::new(Arc::new(OffsetClock(spec.clock_offset_ms))));
    let mesh = MeshId(
        boot.kit
            .charter_chain
            .first()
            .ok_or("bootstrap: no Charter")?
            .oid()
            .0,
    );
    let seed: [u8; 32] = *boot.identity_seed;
    let signing = SigningKey::from_seed(&seed);
    let id = signing.kid().0;
    {
        let mut st = lock(&state);
        st.ids.insert(spec.name.clone(), id);
        st.targets.insert(
            spec.name.clone(),
            Target {
                id,
                dial: DialTarget {
                    node: mm_admission::Kid(id),
                    node_pk: mm_admission::sig::Signer::public_key(&boot.identity()),
                    kem_epoch: boot.handshake_epoch,
                    handshake_pk: boot.handshake().public(),
                },
            },
        );
    }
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
    let params = NodeParams {
        // The run compresses time; the Charter may shorten its timers by
        // the same factor (see Plan::time_scale).
        e2e_timeout: scaled(NodeParams::default().e2e_timeout, spec.time_scale),
        ..node_params(spec.refusal_host_limit)
    };
    // Every peer sits behind a relay whose address differs per viewer, so
    // no PeerRecord can carry a dialable address (see the note on
    // `NodeImpl`): kit contacts and allied nodes are dialled by node id at
    // the relay this node sees them at. A joiner whose kit contacts are
    // stale reaches nobody that way until its first session, so it has to
    // find the mesh by beacon.
    //
    // Discovery calls the resolver while it holds its own locks (the trust
    // set, then its state), so the resolver never calls into discovery or
    // the trust set: it reads a flag, which the loop below sets once
    // discovery reports a first contact, and then takes only leaf locks
    // (`NodesState`, the harness's), under which nothing here takes those.
    let joined = Arc::new(AtomicBool::new(!kit.stale_contacts));
    let resolver: Resolver = {
        let (state, ctx, joined) = (state.clone(), ctx.clone(), joined.clone());
        Arc::new(move |node: &mm_admission::NodeId| {
            if !joined.load(Ordering::Acquire) {
                return None;
            }
            let name = lock(&state)
                .ids
                .iter()
                .find(|(_, v)| **v == node.0)
                .map(|(n, _)| n.clone())?;
            ctx.peer(&name, Proto::Udp)
        })
    };
    let lan: Option<Arc<dyn Lan>> = spec.lan.clone().map(|port| {
        let l: Arc<dyn Lan> = PortLan::attach(port, &ctx);
        l
    });
    let node = start_allied_node_with_time(
        &boot,
        me,
        AlliedSetup {
            accounts,
            params,
            discovery: discovery_params(),
            seed: ctx.seed(),
            lan,
            resolver: Some(resolver),
            joining: kit.joining,
            advertise: Vec::new(),
        },
        &spec.data_dir,
        socket,
        time,
        spawn,
    )?;
    if spec.crash_at == Some(CrashPoint::AfterCommitBeforeReceipt) {
        node.mail
            .handle
            .arm_crash_after_commit()
            .map_err(|e| format!("arming the crash point: {e}"))?;
    }
    let handle = node.mail.handle.clone();
    let run = {
        let mut st = lock(&state);
        st.runs += 1;
        let run = st.runs;
        st.running.insert(
            spec.name.clone(),
            Running {
                node: node.clone(),
                me: id,
                run,
            },
        );
        // A new run's refusal log starts empty.
        st.refusals.entry(spec.name.clone()).or_default().1 = 0;
        run
    };
    let _stop = StopNode {
        state: state.clone(),
        name: spec.name.clone(),
        node: node.clone(),
        run,
    };
    // Discovery dials the kit contacts and every allied node it learns of.
    // mm-node routes only by static next hops until the link-state routes
    // of design §10.2 land: reach each allied node through any other when
    // its own link is down. The router never picks a node already on the
    // item's path.
    let mut routed: BTreeSet<[u8; 32]> = BTreeSet::new();
    loop {
        if !joined.load(Ordering::Relaxed) && node.discovery.first_contact().is_some() {
            joined.store(true, Ordering::Release);
            // The review the first session started may have run before
            // the flag: the allied nodes resolve now.
            node.discovery.review();
        }
        let allied: BTreeSet<[u8; 32]> = node
            .mesh
            .nodes()
            .into_iter()
            .map(|n| n.id)
            .filter(|n| *n != id)
            .collect();
        if allied != routed {
            for dest in &allied {
                let via = allied
                    .iter()
                    .filter(|n| *n != dest)
                    .map(|n| PeerId(*n))
                    .collect();
                let _ = handle.set_route(PeerId(*dest), via);
            }
            routed = allied;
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

/// Every refusal the node `name` logged over all its runs, in order. One
/// that dropped out of the node's bounded log before it was read counts
/// with code 0, which no check accepts.
fn refusals(
    state: &Mutex<NodesState>,
    name: &str,
    run: u64,
    handle: &NodeHandle,
) -> Result<Vec<u64>, Error> {
    let log = handle.refusals().map_err(|e| e.to_string())?;
    let mut st = lock(state);
    if st.running.get(name).is_none_or(|r| r.run != run) {
        return Err("the node restarted".into());
    }
    let seen = st.refusals.entry(name.to_owned()).or_default();
    read_refusals(seen, &log);
    Ok(seen.0.clone())
}

/// Adds to `seen` (every refusal so far, and how many of this run's log
/// were read) what `log` holds beyond them.
fn read_refusals(seen: &mut (Vec<u64>, u64), log: &mm_node::RefusalLog) {
    let (lost, new) = log.since(seen.1);
    seen.0.extend(std::iter::repeat_n(0, lost as usize));
    seen.0.extend(new.into_iter().map(u64::from));
    seen.1 = log.total();
}

/// The messages each device has queued, by the run's draft, so that the
/// run's retry of a send asks for the message already queued and never
/// queues a second copy.
///
/// The client queues a message for good at once and seals it whenever the
/// recipients' keys are held, at a later sync if need be ([`Client::send`]);
/// the adapter's send waits only a few seconds for that seal. A run that
/// sends again after "not sealed", or after a reply that came too late,
/// would otherwise queue one more copy each time, and every copy goes out
/// once the keys arrive, some of them in a later phase of the run. Every
/// draft the run sends carries a random marker, so the same draft from the
/// same device is always such a retry. Kept across the device's restarts,
/// as its database is.
#[derive(Default)]
pub(crate) struct Queued(Mutex<Vec<(String, Draft, mm_client::LocalId)>>);

impl Queued {
    /// `client`'s local id for `draft` from `device`: the one it queued for
    /// the same draft before, or one queued now.
    pub(crate) fn queue(
        &self,
        client: &mut Client,
        device: &str,
        draft: &Draft,
    ) -> Result<mm_client::LocalId, String> {
        let before = lock(&self.0)
            .iter()
            .find(|(d, x, _)| d == device && x == draft)
            .map(|(_, _, id)| *id);
        if let Some(id) = before {
            tracing::info!(
                device,
                local = id.0,
                "send retried: waiting on the message already queued"
            );
            return Ok(id);
        }
        // Only the device's own thread sends for it, so nothing queues the
        // same draft between the look above and the note below.
        let id = client
            .send(&client_draft(draft))
            .map_err(|e| e.to_string())?;
        lock(&self.0).push((device.to_owned(), draft.clone(), id));
        Ok(id)
    }
}

/// The client's draft for the run's.
fn client_draft(d: &Draft) -> mm_client::Draft {
    mm_client::Draft {
        id: None,
        to: d.to.join(", "),
        cc: d.cc.join(", "),
        bcc: d.bcc.join(", "),
        subject: d.subject.clone(),
        body: String::from_utf8_lossy(&d.body).into_owned(),
        in_reply_to: None,
        read_receipt: d.want_read_receipt,
        certified_read: d.certified_read,
        updated_ms: now_ms(),
        attachments: d
            .attachments
            .iter()
            .map(|(name, data)| mm_client::Attachment {
                name: name.clone(),
                mime: "application/octet-stream".into(),
                data: data.clone(),
            })
            .collect(),
    }
}

#[cfg(test)]
mod queued_tests {
    use mm_client::testing::{FakeNode, ManualClock, SeededRng, TestCrypto, unique};
    use mm_client::{ClientParts, KeyVault, MemoryVault, OutboxState, Params};

    use super::*;

    /// A device that cannot seal yet: the recipient has published no keys,
    /// so its message waits in the outbox, as one does in the run while a
    /// joining node's directory has not reached the sender.
    #[test]
    fn a_send_retried_under_a_slow_seal_goes_out_once() {
        let node = FakeNode::new();
        node.add_user("alice@north");
        node.simulate_devices("alice@north");
        let clock = ManualClock::new(1_800_000_000_000);
        let dir = std::env::temp_dir().join(format!(
            "mm-accept-queued-{}-{}",
            std::process::id(),
            unique()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = MemoryVault::default();
        let parts = ClientParts {
            node: Box::new(node.link("alice@north")),
            crypto: Box::new(TestCrypto::new(
                "alice@north",
                Box::new(clock.clone()),
                Box::new(SeededRng::new(7)),
            )),
            clock: Box::new(clock.clone()),
            rng: Box::new(SeededRng::new(8)),
            params: Params::default(),
        };
        let mut a = Client::open(
            &dir.join("client.db"),
            "alice@north",
            &vault as &dyn KeyVault,
            parts,
        )
        .unwrap();
        let queued = Queued::default();
        let draft = |n: u32| Draft {
            to: vec!["bob@south".into()],
            subject: format!("note {n}"),
            body: format!("note {n}\nmm-accept-{n:016x}\n").into_bytes(),
            want_read_receipt: true,
            ..Draft::default()
        };
        let sync = |a: &mut Client| {
            for _ in 0..5 {
                a.sync_now().unwrap();
            }
        };

        // Each message sent, then sent again three times, as the run's
        // loops do while it comes back "not sealed".
        let mut ids = Vec::new();
        let mut retried = Vec::new();
        for n in 0..2 {
            let id = queued.queue(&mut a, "A1", &draft(n)).unwrap();
            for _ in 0..3 {
                sync(&mut a);
                assert!(
                    matches!(
                        a.message(id).unwrap().outbox,
                        Some(OutboxState::AwaitingKeys { .. })
                    ),
                    "Bob's keys are not held yet"
                );
                retried.push((id, queued.queue(&mut a, "A1", &draft(n)).unwrap()));
            }
            ids.push(id);
        }
        assert_ne!(ids[0], ids[1], "another draft is another message");

        // Bob's keys arrive: what was queued goes out, one copy each.
        node.add_user("bob@south");
        sync(&mut a);
        assert!(a.list(Folder::Outbox).unwrap().is_empty());
        assert_eq!(
            (
                a.list(Folder::Sent).unwrap().len(),
                node.filed_for("bob@south")
            ),
            (2, 2),
            "(copies sent, copies filed for Bob) of two messages"
        );
        for id in &ids {
            let msg_id = a.message(*id).unwrap().msg_id.expect("sealed");
            assert_eq!(node.times_filed(&msg_id, "bob@south"), 1);
        }
        // Each retry named the message it retried.
        for (id, again) in retried {
            assert_eq!(again, id);
        }
        // The same draft from another device is that device's own message.
        assert_ne!(queued.queue(&mut a, "A1b", &draft(0)).unwrap(), ids[0]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod alias_tests {
    use super::*;

    fn id(b: u8) -> Vec<u8> {
        vec![b; 32]
    }

    /// The sealing device names the message by the id `send` returned;
    /// nothing read later moves a variant to another id.
    #[test]
    fn a_messages_variants_keep_the_id_send_returned() {
        let a = MsgAliases::default();
        let (main, bcc) = (id(1), id(2));
        let run = a.record("B2", 7, &main, [main.clone(), bcc.clone()]);
        assert_eq!(run, MsgId(main.clone()));
        assert_eq!(a.message_of(&bcc), run);
        // Not a variant of any message sent: itself.
        assert_eq!(a.message_of(&id(9)), MsgId(id(9)));

        // Another device of the sender holds the Sent copies under the
        // Bcc variant's id, which arrived there first.
        let other = a.record("B2b", 3, &bcc, [bcc.clone(), main.clone()]);
        assert_eq!(other, run);
        assert_eq!(a.message_of(&main), run);
        assert_eq!(a.message_of(&bcc), run);

        // Status 9 before anything went out: every variant is sealed
        // again, and the message's own id changes with them.
        let (main2, bcc2) = (id(3), id(4));
        let again = a.record("B2", 7, &main2, [main2.clone(), bcc2.clone()]);
        assert_eq!(again, run);
        assert_eq!(a.message_of(&main2), run);
        assert_eq!(a.message_of(&bcc2), run);
    }
}

#[cfg(test)]
mod file_recipient_tests {
    use mm_core::types::DisclosedWrap;
    use mm_crypto::evidence::Content;

    use super::*;

    fn mailbox(b: u8) -> MailboxId {
        MailboxId([b; 16])
    }

    fn report_on(recipients: &[(MailboxId, u8)]) -> Report {
        Report {
            msg_id: mm_core::MessageId([1; 32]),
            envelopes: Vec::new(),
            origin: Kid([2; 32]),
            envelope_hlc: 0,
            content: Content::NotDisclosed,
            sender: None,
            recipients: recipients
                .iter()
                .map(|(mailbox, home)| RecipientReport {
                    mailbox: *mailbox,
                    home: Kid([*home; 32]),
                    accept: Oid([*home; 32]),
                    eid: Oid([3; 32]),
                    accepted_at: 0,
                    origin: Check::Passed,
                    commitment: Check::Passed,
                    reseal: Check::NotChecked("no wrap secret disclosed for this mailbox"),
                    addressed: Check::Passed,
                    node_conflict: false,
                    devices: Vec::new(),
                    rejections: Vec::new(),
                })
                .collect(),
            bounces: Vec::new(),
            problems: Vec::new(),
        }
    }

    fn file(wraps: &[MailboxId]) -> EvidenceBundle {
        EvidenceBundle {
            statements: Vec::new(),
            certificates: Vec::new(),
            revocations: Vec::new(),
            envelopes: Vec::new(),
            sealed_body: Vec::new(),
            cek: None,
            wraps: wraps
                .iter()
                .map(|m| DisclosedWrap {
                    mailbox: *m,
                    rs: [4; 32],
                    key_bundle: Oid([5; 32]),
                })
                .collect(),
            capsules: Vec::new(),
            list_hashes: None,
            committed: Vec::new(),
        }
    }

    /// A sender whose recipient rotated its keys since a variant it sealed
    /// before it kept the sealed-to records exports a file with no wrap
    /// secret. That file is still read, for the one recipient the verifier
    /// reports on: on the node that accepted it, and on a namesake's too.
    #[test]
    fn a_file_without_a_wrap_is_read_for_its_one_recipient() {
        let (a, b) = (mailbox(0xa), mailbox(0xb));
        let found = |wraps: &[MailboxId], reported: &[(MailboxId, u8)]| {
            file_recipient(&file(wraps), &report_on(reported)).map_err(|e| e.to_string())
        };
        assert_eq!(found(&[], &[(a, 1)]), Ok(a));
        assert_eq!(found(&[], &[(a, 1), (a, 2)]), Ok(a));
        // A disclosed wrap names the recipient, whatever else is reported.
        assert_eq!(found(&[b], &[(a, 1)]), Ok(b));
        assert_eq!(found(&[b], &[]), Ok(b));
        // With no wrap, a file must name exactly one recipient.
        assert!(found(&[], &[]).is_err());
        assert!(found(&[], &[(a, 1), (b, 1)]).is_err());
    }
}

#[cfg(test)]
mod timeout_tests {
    use super::*;

    /// In the run, a node's op-13 calls wait longer than a peer holds an
    /// op 13 for its trust sync (§7.3): a BUSY answer is never taken for
    /// no answer, which would end the key's offers on that link after
    /// `key_sends` of them.
    #[test]
    fn the_runs_op13_calls_outwait_a_peers_hold() {
        let node = node_params(crate::scenario::REFUSAL_HOST_LIMIT);
        let configured = discovery_params().request_timeout;
        let t = mm_mail::allied::op13_timeout(&node, configured);
        assert!(t > node.sync_hold(), "{t:?} vs {:?}", node.sync_hold());
        // Not only through the raise in the wiring: the run asks for it.
        assert!(configured > node.sync_hold(), "{configured:?}");
    }
}

#[cfg(test)]
mod refusal_tests {
    use super::*;

    fn log(dropped: u64, codes: &[u32]) -> mm_node::RefusalLog {
        mm_node::RefusalLog {
            dropped,
            codes: codes.iter().copied().collect(),
        }
    }

    #[test]
    fn refusals_read_twice_are_counted_once_and_lost_ones_show() {
        let mut seen = (Vec::new(), 0);
        read_refusals(&mut seen, &log(0, &[0x10, 0x11]));
        read_refusals(&mut seen, &log(0, &[0x10, 0x11]));
        assert_eq!(seen.0, [0x10, 0x11]);
        // Three more; the log dropped three entries, the two read and
        // one new one that was never read.
        read_refusals(&mut seen, &log(3, &[0x10, 0x11]));
        assert_eq!(seen.0, [0x10, 0x11, 0, 0x10, 0x11]);
        // A restarted node's log starts over.
        seen.1 = 0;
        read_refusals(&mut seen, &log(0, &[0x11]));
        assert_eq!(seen.0, [0x10, 0x11, 0, 0x10, 0x11, 0x11]);
    }
}

impl NodeImpl for MailNodes {
    fn disarm_crash(&self, spec: &NodeSpec) -> Result<bool, Error> {
        let r = lock(&self.state)
            .running
            .get(&spec.name)
            .cloned()
            .ok_or("the node is not running")?;
        Ok(r.node
            .mail
            .handle
            .disarm_crash_after_commit()
            .map_err(|e| e.to_string())?)
    }

    fn set_disk_full(&self, spec: &NodeSpec, full: bool) -> Result<(), Error> {
        let r = lock(&self.state)
            .running
            .get(&spec.name)
            .cloned()
            .ok_or("the node is not running")?;
        r.node
            .mail
            .handle
            .set_disk_full(full)
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn check_stores(&self, spec: &NodeSpec) -> Result<(), Error> {
        let r = lock(&self.state)
            .running
            .get(&spec.name)
            .cloned()
            .ok_or("the node is not running")?;
        r.node
            .mail
            .handle
            .check_store()
            .map_err(|e| format!("node store: {e}"))?;
        r.node
            .mail
            .core
            .check_store()
            .map_err(|e| format!("mail store: {e}"))?;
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
        let (core, shared, msg) = (r.node.mail.core.clone(), self.shared.clone(), msg.clone());
        // The acceptance of an Envelope of `msg` that passed this node (as
        // origin, it signed it).
        let pick: mm_node::LoseFilter = Arc::new(move |meta: &mm_node::ItemMeta| {
            meta.accepts.iter().any(|e| {
                core.message_of_envelope(e)
                    .is_some_and(|m| shared.message_of(&m.0) == msg)
            })
        });
        r.node
            .mail
            .handle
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
        let (running, ids, others) = {
            let s = lock(&self.state);
            (
                s.running.get(&spec.name).cloned(),
                s.ids.clone(),
                s.others.clone(),
            )
        };
        let shared = self.shared.clone();
        let state = self.state.clone();
        let name = spec.name.clone();
        Box::pin(async move {
            let r = running.ok_or("the node is not running")?;
            let mut names: HashMap<[u8; 32], String> = others;
            names.extend(ids.into_iter().map(|(name, id)| (id, name)));
            let name_of = |id: &[u8; 32], wire: &str| {
                names
                    .get(id)
                    .cloned()
                    .unwrap_or_else(|| wire.to_ascii_uppercase())
            };
            let allied: BTreeSet<String> = r
                .node
                .mesh
                .nodes()
                .into_iter()
                .filter(|n| n.id != r.me)
                .map(|n| name_of(&n.id, &n.name))
                .collect();
            let handle = &r.node.mail.handle;
            let core = &r.node.mail.core;
            // A store that can't be read leaves both empty, which fails the
            // rogue checks alone, not every check that inspects the node.
            let (trust_held, trust_peers) = trust_held(&r.node.trust).unwrap_or_else(|e| {
                tracing::warn!(node = %name, "reading the trust store: {e}");
                Default::default()
            });
            let stats = handle.stats().map_err(|e| e.to_string())?;
            let first_contact = r.node.discovery.first_contact().map(|f| Contact {
                peer: name_of(&f.peer.0, &f.peer.to_string()),
                via: match f.via {
                    mm_discovery::ContactSource::Kit => ContactSource::Kit,
                    mm_discovery::ContactSource::Record => ContactSource::PeerRecord,
                    mm_discovery::ContactSource::Beacon => ContactSource::Beacon,
                    mm_discovery::ContactSource::Inbound => ContactSource::Inbound,
                },
            });
            Ok(NodeView {
                allied,
                state_fingerprint: core.fingerprint(),
                trust_held,
                trust_peers,
                origin_copies: handle
                    .origin_copies()
                    .map_err(|e| e.to_string())?
                    .try_into()
                    .unwrap_or(usize::MAX),
                filed: shared.aliases.filings(core.filings()),
                refusals: refusals(&state, &name, r.run, handle)?
                    .into_iter()
                    .map(|code| Refusal { code })
                    .collect(),
                hosts_blocked: stats.hosts_blocked,
                first_contact,
                relayed_receipts: core
                    .relayed_receipts(handle.held_receipts().map_err(|e| e.to_string())?)
                    .into_iter()
                    .map(|(msg, bytes)| StoredReceipt {
                        msg: msg.map(|m| shared.message_of(&m.0)),
                        bytes,
                    })
                    .collect(),
                acceptances_dropped: messages_of(
                    core,
                    &shared,
                    handle.acceptances_dropped().map_err(|e| e.to_string())?,
                ),
                acceptances_resent: messages_of(
                    core,
                    &shared,
                    handle.acceptances_resent().map_err(|e| e.to_string())?,
                ),
                busy_answers: handle.busy_answers().map_err(|e| e.to_string())?,
                refused_writes: handle.refused_writes().map_err(|e| e.to_string())?,
                crash_point_reached: handle.crash_point_reached().map_err(|e| e.to_string())?,
                time: match r.node.mail.time.time_state() {
                    TimeState::Synced { .. } => TimeStatus::Synced,
                    TimeState::Loose { .. } => TimeStatus::Loose,
                    TimeState::Unsynced => TimeStatus::Unsynced,
                },
                time_settled: r.node.mail.time.settled(),
                hlc_ms: core.hlc_ms(),
                mesh_offset_ms: r.node.mail.time.offset_ms(),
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
            let counts = r
                .node
                .mail
                .handle
                .state_counts()
                .map_err(|e| e.to_string())?;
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

/// The user's MEKs from its founding kit, epochs 1, 2, ... in order: the
/// newest is the current one, which the device publishes.
fn meks_of(kit: &DeviceKit) -> Result<Vec<MailboxKey>, Error> {
    if kit.mek_seeds.is_empty() {
        return Err(format!("{}'s kit holds no mailbox key", kit.device).into());
    }
    Ok(kit
        .mek_seeds
        .iter()
        .zip(1..)
        .map(|(seed, epoch)| MailboxKey {
            epoch,
            secret: KemSecretKey::from_bytes(**seed),
        })
        .collect())
}

fn secrets_of(kit: &DeviceKit) -> Result<DeviceSecrets, Error> {
    Ok(DeviceSecrets {
        address: kit.address.clone(),
        mailbox: MailboxId(kit.mailbox_id),
        home: Kid(kit.home_node.0),
        uik: SigningKey::from_seed(&kit.uik_seed),
        device: SigningKey::from_seed(&kit.device_seed),
        device_kem: KemSecretKey::from_bytes(*kit.device_kem_seed),
        device_name: kit.device.clone(),
        primary: true,
        meks: meks_of(kit)?,
    })
}

async fn run_client(
    workers: Arc<Mutex<HashMap<String, Worker>>>,
    shared: Arc<Shared>,
    ctx: NodeCtx,
    spec: ClientSpec,
) -> Result<(), Error> {
    let kit = DeviceKit::decode(&spec.kit)?;
    let mesh = MeshId(kit.mesh.0);
    let secrets = Arc::new(secrets_of(&kit)?);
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
            // On a constrained link the device keeps only its own node's
            // users and what it asks for (design §12.9): its contacts are
            // asked for here, as an app asks for those in its address book.
            for a in &missing {
                self.dir.want(a);
            }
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
            (&d.mislabel_mek_for, cheats::EntryCheat::MislabelledMek),
        ]
        .into_iter()
        .filter_map(|(a, c)| a.clone().map(|a| (a, c)))
        .collect();
        // The recipient's published MEKs, for the mislabelled one.
        let meks = d
            .mislabel_mek_for
            .iter()
            .map(|a| {
                let keys = lock(&self.shared.meks)
                    .iter()
                    .find(|(x, _)| x.eq_ignore_ascii_case(a))
                    .map(|(_, k)| k.clone())
                    .unwrap_or_default();
                (a.clone(), keys)
            })
            .collect();
        let kid = self.secrets.device.kid();
        let armed = !entries.is_empty() || d.forge_from.is_some();
        // Armed for this draft alone: whatever an earlier send left armed
        // goes, even for an honest draft.
        if armed {
            cheats::arm_seal(
                &kid,
                cheats::SealCheats {
                    entries,
                    meks,
                    forge_from: d.forge_from.clone(),
                },
            );
        } else {
            cheats::disarm_seal(&kid);
        }
        let sent = self.send_draft(d);
        // Not sealed yet, the message stays queued, and the client's next
        // sync may seal it before the run sends the draft again: the device
        // stays armed until its next send, so that seal cheats too. The
        // arming is the device's, not the message's: if the run gives up
        // on this draft (its case fails), whatever the device seals until
        // its next send cheats alike, and what is still queued then seals
        // as that send arms it.
        if sent.is_ok() {
            cheats::disarm_seal(&kid);
        }
        sent
    }

    fn send_draft(&mut self, d: &Draft) -> Result<MsgId, String> {
        let id = self
            .shared
            .queued
            .queue(&mut self.client, &self.secrets.device_name, d)?;
        // Sealed at once when every recipient's keys are held; otherwise
        // give the link a few seconds to fetch them.
        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            // Every variant, Bcc ones included, under the message's id.
            if let Some(msg) =
                self.shared
                    .aliases
                    .record_sent(&self.client, &self.secrets.device_name, id)?
            {
                return Ok(msg);
            }
            if Instant::now() > deadline {
                let detail = self.client.message(id).map_err(|e| e.to_string())?;
                // Still queued: the client seals it once the keys arrive,
                // and a send of the same draft waits on it again.
                return Err(format!(
                    "not sealed (queued; sending the same draft again waits on it): {}",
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
            // A certified message is opened first (design §11.5 step 2):
            // the client signs its status-2 receipt once, however often
            // this asks, and the sync passes below fetch K3.
            let detail = self.client.message(id).map_err(|e| e.to_string())?;
            if detail.certified == Some(mm_client::Certified::Waiting) {
                self.client.open_certified(id).map_err(|e| e.to_string())?;
            }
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
            // A certified message the user has not opened yet shows only a
            // notice that it is waiting (design §11.5), not the message:
            // it is not in the inbox until the certified open
            // ([`Draft::certified_read`]).
            if d.certified == Some(mm_client::Certified::Waiting) {
                continue;
            }
            let opened = d.locked_reason.is_none();
            let verified = d.signature == SignatureState::Verified;
            view.inbox.push(Received {
                msg: self.shared.message_of(&msg.0),
                from: d.from,
                visible_recipients: d.to.into_iter().chain(d.cc).collect(),
                subject: d.subject,
                body: d.body.into_bytes(),
                // Files fetched and opened so far (each arrives in chunks).
                attachments: d
                    .attachments
                    .iter()
                    .filter(|a| a.state == mm_client::AttachmentState::Ready)
                    .filter_map(|a| self.client.attachment(s.id, a.index).ok())
                    .map(|a| (a.name, a.data))
                    .collect(),
                decrypted: opened,
                key_commit_ok: opened,
                signature_ok: opened && verified,
                chain_ok: opened && verified,
                // A message the device refused shows as unverified, with
                // the status-3 reason code it sent (§11.4 step 7).
                unverified: d.rejected_code,
            });
        }
        let mut sent = self.client.list(Folder::Sent).map_err(|e| e.to_string())?;
        sent.extend(
            self.client
                .list(Folder::Outbox)
                .map_err(|e| e.to_string())?,
        );
        for s in sent {
            // Read again each time: a re-seal after a status-9 refusal
            // gives a variant a new id, which keeps its message's.
            let Some(msg) =
                self.shared
                    .aliases
                    .record_sent(&self.client, &self.secrets.device_name, s.id)?
            else {
                continue;
            };
            let mut receipts = Vec::new();
            let (mut rebuilt, mut changed, mut unchecked) = (0, false, false);
            for v in self.client.variants(s.id).map_err(|e| e.to_string())? {
                let held = self.client.receipts(&v).map_err(|e| e.to_string())?;
                receipts.extend(self.receipts(&v, &held));
                if let Some(r) = self.rebuild(&v, &held) {
                    rebuilt += r.bodies.len() as u32;
                    changed |= r.changed;
                    unchecked |= r.unchecked.is_some();
                }
            }
            // A Sent copy per variant on another device: one message.
            match view.sent.iter_mut().find(|x| x.msg == msg) {
                Some(x) => {
                    x.receipts.extend(receipts);
                    x.rebuilt_envelopes += rebuilt;
                    x.server_changed |= changed;
                    x.unchecked |= unchecked;
                }
                None => view.sent.push(Sent {
                    msg,
                    receipts,
                    rebuilt_envelopes: rebuilt,
                    server_changed: changed,
                    unchecked,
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
            (None, Some(copy)) => evidence::rebuild_sent_copy(
                &self.dir,
                &self.secrets.home,
                &self.secrets.mailbox,
                v,
                &copy,
                held,
            ),
            (None, None) => Ok(None),
        };
        match rebuilt {
            // A copy its node sent without the list stays unchecked and is
            // not kept: once the device can fetch the list's chunks (not
            // built), a later look may settle it.
            Ok(Some(r)) if r.unchecked.is_some() => Some(r),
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
                    (Some(sub), _) => evidence::export(
                        &self.secrets,
                        &self.dir,
                        &v,
                        sub,
                        &sv.sealed_to,
                        &held,
                        &mailbox,
                    ),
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
                    StatementKind::CertifiedOpen => (
                        ReceiptKind::ReadReceipt,
                        Some(2),
                        None,
                        statement::<ReadReceipt>(&r.statement, &limits)
                            .is_some_and(|x| x.delivery.is_some_and(|d| has(&deliveries, &d))),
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
                    signed_ms: signed_ms(&r.statement, &limits),
                    stamp_ms: r.stamp.as_deref().and_then(|s| signed_ms(s, &limits)),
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

/// The milliseconds of a signed statement's HLC, read without checking
/// its signature (the client checked it when it took the receipt). `None`
/// for bytes that are no signed statement, such as a sealed capsule.
fn signed_ms(bytes: &[u8], limits: &Limits) -> Option<u64> {
    let hlc = SignedObject::decode(bytes, limits)
        .ok()?
        .header(limits)
        .ok()?
        .hlc;
    Some(hlc >> 16)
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
        let report = mm_crypto::evidence::verify(&bundle, &facts.mesh, &facts.dir, &limits)
            .map_err(|e| format!("verifier: {e}"))?;
        let mailbox = file_recipient(&bundle, &report)?;
        Ok(verdict_of(&report, &bundle, &mailbox, &limits))
    }
}

/// The recipient an evidence file is for: the one whose wrap it discloses,
/// or, in a file that discloses none (its sender no longer holds the key
/// the wrap was sealed to), the one recipient it reports on, on any number
/// of nodes.
fn file_recipient(bundle: &EvidenceBundle, report: &Report) -> Result<MailboxId, Error> {
    if let Some(w) = bundle.wraps.first() {
        return Ok(w.mailbox);
    }
    let mut reported = report.recipients.iter().map(|r| r.mailbox);
    let first = reported.next().ok_or("the file names no recipient")?;
    if reported.any(|m| m != first) {
        return Err("the file discloses no wrap and reports on several recipients".into());
    }
    Ok(first)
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
