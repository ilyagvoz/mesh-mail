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
//!   half second and taking commands from the run.
//!
//! What the test mesh derives rather than being handed (the founding kit
//! carries no such keys): each node's release key from its identity seed,
//! and each user's mailbox key (MEK, epoch 1) from the identity seed its
//! devices share. A real enrolment hands the MEK between devices (§12.5).
//!
//! A message with Bcc recipients is several variants, each with its own
//! `msg_id` (§11.2); nodes and clients share a [`MsgAliases`], so the run
//! sees each message under the one id that `send` returned.
//!
//! Not built yet, so declared nowhere: attachments (a draft's attachments
//! are left out and logged; the content checks catch it), evidence and the
//! fault hooks. The rogues are in [`crate::rogue`].
//!
//! Device renewal: [`ClientImpl::renew_device`] and
//! [`ClientView::device_cert`] are built (design §11.4, v1.4 rows 30 and
//! 31), and so is certified read (a draft's `certified_read`, and the
//! certified open at display, design §11.5), but
//! [`crate::sut::Part::DeviceRenewal`] is not declared: its check also
//! needs the evidence export and verifier with `grant_certs`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mm_admission::kit::NodeBootstrap;
use mm_admission::net::Clock as AdmissionClock;
use mm_admission::{ClockState, DialTarget};
use mm_client::{Client, DirectoryRecord, FileVault, Folder, SignatureState, StatementKind};
use mm_core::ids::{Kid, MailboxId, MeshId, Oid};
use mm_core::object::{ObjectType, SignedObject};
use mm_core::params::Limits;
use mm_core::types::{
    AcceptReceipt, Bounce, DeliveryReceipt, ReadReceipt, ReleaseReceipt, SubmissionReceipt,
};
use mm_crypto::keys::MailboxKey;
use mm_crypto::{KemSecretKey, Signer as _, SigningKey, receipt};
use mm_discovery::{DiscoveryParams, Lan, Resolver};
use mm_mail::allied::{AlliedNode, AlliedSetup, start_allied_node};
use mm_mail::client::{ClientDirectory, DeviceSecrets, LinkConfig};
use mm_mail::node::{Account, MeshTrust, NodeIdentity};
use mm_mail::wiring;
use mm_net::PeerId;
use mm_net::cbor::Value;
use mm_net::link::LinkClass;
use mm_node::{NodeHandle, NodeParams, Spawner};
use mm_testkit::{NodeCtx, Proto};
use sha2::{Digest, Sha256};

use crate::admission::{AdmissionAdmin, DeviceKit};
use crate::lan::PortLan;
use crate::sut::{
    Admin, Backlog, BoxFut, ClientImpl, ClientSpec, ClientView, Contact, ContactSource, Draft,
    Error, Filing, Founding, MsgId, NodeImpl, NodeSpec, NodeView, Plan, Receipt, ReceiptKind,
    Received, Refusal, Sent, StoredReceipt,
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

/// The test mesh's MEK for a user (see the module notes).
fn mek_seed(uik_seed: &[u8; 32]) -> [u8; 32] {
    derive(b"MM1-ACCEPTANCE-MEK\0", uik_seed)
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
pub struct MailNodes {
    state: Arc<Mutex<NodesState>>,
    aliases: MsgAliases,
}

impl std::fmt::Debug for MailNodes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailNodes").finish_non_exhaustive()
    }
}

impl MailNodes {
    /// Nodes whose views name each message by the id that `aliases` (shared
    /// with the [`MailClients`] of the same run) gives it.
    pub fn new(aliases: MsgAliases) -> Self {
        Self {
            state: Arc::default(),
            aliases,
        }
    }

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
fn node_params(refusal_host_limit: u32) -> NodeParams {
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
    let offset = spec.clock_offset_ms;
    let clock: AdmissionClock =
        Arc::new(move || (now_ms().saturating_add_signed(offset), ClockState::Synced));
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
    let params = node_params(spec.refusal_host_limit);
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
    let node = start_allied_node(
        &boot,
        me,
        AlliedSetup {
            accounts,
            params,
            discovery: discovery_params(),
            seed: ctx.seed(),
            clock,
            lan,
            resolver: Some(resolver),
            joining: kit.joining,
            advertise: Vec::new(),
        },
        &spec.data_dir,
        socket,
        Arc::new(OffsetClock(offset)),
        spawn,
    )?;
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
        let state = self.state.clone();
        let aliases = self.aliases.clone();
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
                origin_copies: handle
                    .origin_copies()
                    .map_err(|e| e.to_string())?
                    .try_into()
                    .unwrap_or(usize::MAX),
                filed: aliases.filings(core.filings()),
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
                        msg: msg.map(|m| aliases.message_of(&m.0)),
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
pub struct MailClients {
    workers: Arc<Mutex<HashMap<String, Worker>>>,
    aliases: MsgAliases,
}

impl MailClients {
    /// Devices that record the variants they seal in `aliases`, and name
    /// each message they hold by the id it gives.
    pub fn new(aliases: MsgAliases) -> Self {
        Self {
            workers: Arc::default(),
            aliases,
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
    aliases: MsgAliases,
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
                    aliases,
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
    /// Shared with the run's nodes: see [`MsgAliases`].
    aliases: MsgAliases,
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
                certified_read: d.certified_read,
                updated_ms: now_ms(),
            })
            .map_err(|e| e.to_string())?;
        // Sealed at once when every recipient's keys are held; otherwise
        // give the link a few seconds to fetch them.
        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            if let Some(msg) =
                self.aliases
                    .record_sent(&self.client, &self.secrets.device_name, id)?
            {
                return Ok(msg);
            }
            if Instant::now() > deadline {
                let detail = self.client.message(id).map_err(|e| e.to_string())?;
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
        // A Bcc recipient holds its own variant of the message.
        let id = self
            .client
            .list(Folder::Inbox)
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|m| {
                m.msg_id
                    .is_some_and(|x| self.aliases.message_of(&x.0) == *msg)
            })
            .map(|m| m.id)
            .ok_or("no such message in the inbox")?;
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
            let opened = d.locked_reason.is_none();
            let verified = d.signature == SignatureState::Verified;
            view.inbox.push(Received {
                msg: self.aliases.message_of(&msg.0),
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
            let Some(msg) =
                self.aliases
                    .record_sent(&self.client, &self.secrets.device_name, s.id)?
            else {
                continue;
            };
            let mut receipts = Vec::new();
            for v in self.client.variants(s.id).map_err(|e| e.to_string())? {
                let held = self.client.receipts(&v).map_err(|e| e.to_string())?;
                receipts.extend(self.receipts(&v, &held));
            }
            view.sent.push(Sent {
                msg,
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
        let aliases = self.aliases.clone();
        Box::pin(async move {
            let name = spec.name.clone();
            if let Err(e) = run_client(workers, aliases, ctx, spec).await {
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
