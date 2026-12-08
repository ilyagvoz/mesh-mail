//! The node's mail service: everything a node does for mail beyond moving
//! opaque items (design §11.3 origin, §11.4 filing and release, §11.5
//! stamps, §11.7 receipt routing, §12.1–12.2 mailbox logs, §20.1 the item
//! codec over the real formats).
//!
//! One [`MailCore`] per node. It is the node's [`ItemCodec`] (through
//! [`MailCodec`]), its [`Service`] for device operations and mesh-state
//! sync, and the [`DeviceGate`] that enrols devices.
//!
//! What crosses between nodes: Envelopes (t = 32) from the origin to each
//! destination, and ReceiptEnvelopes (t = 39) back to the origin carrying
//! AcceptReceipts, DeliveryReceipts with ReleaseReceipts, and stamped read
//! receipts. Directory records (the material of [`crate::proto::Material`])
//! flood between nodes as mesh state.

mod hlc;
pub mod store;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};
use std::time::{Duration, Instant};

use mm_core::MessageId;
use mm_core::ids::{Kid, MailboxId, MeshId, NodeId, Oid};
use mm_core::object::{Body, ObjectType, Seq, SignedObject, Statement};
use mm_core::params::Limits;
use mm_core::types::{
    AcceptReceipt, AttachmentInfo, BlobRef, Bounce, DeliveryReceipt, DeviceCert, Envelope, Grant,
    IncomingMail, KeyBundle, NodeKeys, ReadReceipt, ReadStatus, ReceiptEnvelope, ReceiptItem,
    ReceiptItemKind, ReleaseReceipt, SentCopy, Stamp, StampKind, Submission, SubmissionDest,
    SubmissionDests, SubmissionReceipt, Submit, UserCert, UserCertKind, Which,
};
use mm_crypto::kem::AnyKemPublicKey;
use mm_crypto::sig::{self, PublicKey, Signer, SigningKey, Verified};
use mm_crypto::{KemPublicKey, KemSecretKey, node as cnode, receipt as creceipt};
use mm_net::cbor::Value;
use mm_net::{PeerId, Request, Response, Session};
use mm_node::item::{ItemError, ItemId, ItemKind, ItemMeta, NotFiled};
use mm_node::{BoxFuture, Clock, ItemCodec, NodeHandle, Service, Spawner};
use rusqlite::Connection;
use sha2::{Digest, Sha256};

use crate::devauth::DeviceGate;
use crate::proto::{self, DirRecord, Material, NodeEntry, WireEntry, kind, op, status};
use hlc::Hlc;
use store::{DeviceRow, EscrowRow, MailStore, NewEntry, PutRemote};

const DAY_MS: u64 = 86_400_000;

/// `cert_skew_tolerance` (design §16, key 10), the tolerance of a synced
/// clock (§13.3).
const CERT_SKEW_TOLERANCE_MS: u64 = 3_600_000;

/// The largest Submission frame body accepted (inline bodies only).
const MAX_SUBMISSION: usize = 256 * 1024;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn read<T>(l: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(|e| e.into_inner())
}

/// Which nodes are allied, and their identity keys. The admission layer
/// supplies the real one; [`StaticTrust`] is a fixed list.
pub trait MeshTrust: Send + Sync + 'static {
    /// The identity key of node `id` if it is allied now.
    fn node_key(&self, id: &NodeId) -> Option<PublicKey>;
    /// Every allied node, this one included.
    fn nodes(&self) -> Vec<NodeEntry>;
}

/// A fixed set of allied nodes.
#[derive(Clone, Debug, Default)]
pub struct StaticTrust {
    nodes: Vec<NodeEntry>,
}

impl StaticTrust {
    pub fn new(nodes: Vec<NodeEntry>) -> Self {
        Self { nodes }
    }
}

impl MeshTrust for StaticTrust {
    fn node_key(&self, id: &NodeId) -> Option<PublicKey> {
        self.nodes
            .iter()
            .find(|n| n.id == id.0)
            .and_then(|n| PublicKey::from_bytes(&n.key).ok())
    }

    fn nodes(&self) -> Vec<NodeEntry> {
        self.nodes.clone()
    }
}

/// An account this node hosts (made by the node's admin tools).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub local: String,
    pub mailbox: MailboxId,
    /// The user's identity key (UIK): it signs the user's DeviceCerts and
    /// KeyBundles.
    pub uik_pk: [u8; 32],
}

/// The node's keys and name.
pub struct NodeIdentity {
    /// The node's name as addresses carry it (`user@name`).
    pub name: String,
    pub mesh: MeshId,
    pub signing: SigningKey,
    /// The release key and its epoch (design §8.2 NodeKeys `release_pk`).
    pub release: KemSecretKey,
    pub release_epoch: u64,
}

impl fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeIdentity")
            .field("name", &self.name)
            .field("id", &self.signing.kid())
            .finish_non_exhaustive()
    }
}

impl NodeIdentity {
    pub fn id(&self) -> NodeId {
        self.signing.kid()
    }
}

/// Why a device request failed: a status code for the response.
#[derive(Debug)]
struct Refuse(u64, String);

impl From<rusqlite::Error> for Refuse {
    fn from(e: rusqlite::Error) -> Self {
        // A full disk kept nothing of the write: the device or node asking
        // is told to come back, as for any busy node.
        let code = if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) {
            status::BUSY
        } else {
            status::INTERNAL
        };
        Refuse(code, format!("store: {e}"))
    }
}

impl From<proto::WireError> for Refuse {
    fn from(e: proto::WireError) -> Self {
        Refuse(status::BAD_REQUEST, e.to_string())
    }
}

/// Status 13: the mailbox's uploads that no message names yet hold all
/// its `upload_quota` allows (§11.6 item 8). The device submits what it
/// has uploaded, or waits for an upload it left to be collected.
fn over_quota() -> Refuse {
    Refuse(
        status::QUOTA_EXCEEDED,
        "the mailbox's unsent uploads are at their quota".into(),
    )
}

fn invalid(why: impl fmt::Display) -> Refuse {
    Refuse(status::INVALID_OBJECT, why.to_string())
}

/// After filing an item failed: `Ok` when it can never be filed (it does
/// not verify or open here), so nothing is owed for it; else the failure,
/// for the node to try again.
fn owed_unless_invalid(r: Refuse) -> Result<(), Refuse> {
    if r.0 == status::INVALID_OBJECT {
        Ok(())
    } else {
        Err(r)
    }
}

/// Counters for tests and the harness.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MailStats {
    pub submissions: u64,
    pub envelopes_filed: u64,
    pub releases: u64,
    pub stamps: u64,
    pub receipts_filed: u64,
}

/// The mail service of one node.
pub struct MailCore {
    me: NodeIdentity,
    limits: Limits,
    accounts: BTreeMap<MailboxId, Account>,
    store: Mutex<MailStore>,
    trust: Arc<dyn MeshTrust>,
    clock: Arc<dyn Clock>,
    spawn: Spawner,
    hlc: Mutex<Hlc>,
    node: OnceLock<NodeHandle>,
    devices: RwLock<HashSet<[u8; 32]>>,
    /// Live sessions to neighbour nodes, for flooding directory records,
    /// each with its outbox (see [`Neighbour`]).
    sessions: Mutex<Vec<Neighbour>>,
    /// This node's signed NodeKeys (its release key) and their window.
    /// Signed anew once [`NODE_KEYS_MARGIN_MS`] or less remain, so a node
    /// left running never publishes keys near or past their end. `None`
    /// from a first start until mesh time is settled (design v1.4 row 48):
    /// the node signs nothing before, and publishes no local record.
    node_keys: RwLock<Option<HeldKeys>>,
    /// Every account holds its UserCert: what a start held back before
    /// mesh time settled has been signed (row 48), and is not looked for
    /// again.
    certs_signed: AtomicBool,
    /// Held while NodeKeys are renewed, so two callers renew once. Its
    /// retry wait runs on the monotonic clock, not mesh time: a step back
    /// of the mesh's clock would hold the retry for the whole step.
    renewing: Mutex<Renewing>,
    /// A save of new NodeKeys failed, and what the store holds could not
    /// be read or may not go out: they may be kept at the raised versions,
    /// or not. No local record goes out until what the store holds, or a
    /// later save, settles it. Written under the store's lock,
    /// with [`Renewing::in_doubt`].
    keys_in_doubt: AtomicBool,
    /// Each node's newest release key seen in a checked record (and this
    /// node's own), for sealing ReceiptEnvelopes to it (§11.7).
    release_keys: RwLock<HashMap<NodeId, (u64, KemPublicKey)>>,
    /// The message of each Envelope that passed this node, until its
    /// `ttl`: a relay sees it in clear, and it names an acceptance's
    /// message for [`MailCore::relayed_receipts`].
    envelope_msgs: Mutex<HashMap<ItemId, (MessageId, u64)>>,
    /// Envelopes this node originated that are not settled yet: the node
    /// could not queue them, or they are addressed here and this service
    /// could not file them. Nobody re-offers them, and the device does not
    /// repeat its Submit once it reads the SubmissionReceipt in its log, so
    /// every Pull tries them again until it works (and, should the process
    /// stop first, [`MailCore::attach`] does at the next start).
    pending_local: Mutex<HashMap<Oid, Vec<u8>>>,
    /// The start's pass over every stored submission is owed (see
    /// [`MailCore::requeue_stored`]): the node started before its mesh time
    /// settled, when its clock could not judge which mail is live (design
    /// v1.4 row 48). Run once the time settles.
    requeue_owed: AtomicBool,
    /// Chunk lists of device uploads not whole yet, per mailbox and root
    /// (ChunkPut, design §11.6 item 4). Kept apart from the node's own
    /// store until whole and checked against the root, so a list that
    /// names someone else's chunk ids gives no way in to them, and none
    /// mixes with a fetch of the same root from a neighbour.
    uploads: Mutex<HashMap<(MailboxId, [u8; 32]), PendingUpload>>,
    stats: Mutex<MailStats>,
    /// Held while a pass of [`MailCore::retry_release_sends`] runs.
    retrying: Mutex<()>,
    /// A pass was asked for while another ran: it runs again after.
    retry_wanted: std::sync::atomic::AtomicBool,
    /// A checked record brought a release key not held before.
    key_learned: std::sync::atomic::AtomicBool,
    /// Failures and interleavings that tests inject.
    #[cfg(test)]
    faults: tests::Faults,
}

impl fmt::Debug for MailCore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailCore")
            .field("me", &self.me)
            .finish_non_exhaustive()
    }
}

impl MailCore {
    /// Opens `data_dir/mail.db` and signs a UserCert for each account that
    /// has none yet, and NodeKeys if none are kept that still serve. With a
    /// `clock` not settled yet (design v1.4 row 48: mesh time before its
    /// first decision), it signs none of them: they are signed once it is,
    /// at the first record read or device sync after.
    pub fn open(
        me: NodeIdentity,
        accounts: Vec<Account>,
        data_dir: &Path,
        trust: Arc<dyn MeshTrust>,
        clock: Arc<dyn Clock>,
        spawn: Spawner,
    ) -> Result<Arc<Self>, String> {
        std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
        // The acceptance run's full disk wraps SQLite's file layer: in
        // place before the store opens its files.
        #[cfg(feature = "fault-hooks")]
        mm_faultdisk::install()?;
        let mut store = MailStore::open(&data_dir.join("mail.db")).map_err(|e| e.to_string())?;
        let limits = Limits::default();
        let now = clock.now_ms();
        // Row 48: an HLC that took a far-off clock's time could never come
        // back, so nothing is signed with one before the time settles.
        let settled = clock.settled();
        let mut hlc = Hlc::open(&data_dir.join("mail.hlc")).map_err(|e| format!("clock: {e}"))?;
        // The NodeKeys every local record carries are signed once and kept,
        // like the UserCerts below. Signed again at each start, they would
        // change this node's records at the same version, and its peers,
        // which replace a record only by a higher version, would keep the
        // old copy: the mesh state would never converge again (design §9).
        let kept = store
            .meta(NODE_KEYS)
            .map_err(|e| e.to_string())?
            .filter(|b| node_keys_hold(b, &me, now, &limits));
        let node_keys = match kept {
            Some(b) => Some(b),
            None if !settled => None,
            None => {
                let hlc_now = hlc.tick(now).map_err(|e| format!("clock: {e}"))?;
                let b = sign_node_keys(&me, hlc_now, now).map_err(|e| e.to_string())?;
                // A store that already signed UserCerts has published
                // records with other NodeKeys (or, made before the keys were
                // kept, with keys signed at an earlier start): new keys need
                // a higher version, so peers take the records that carry
                // them (sent at each node session's start).
                let mut published = false;
                for a in &accounts {
                    published |= store
                        .user_cert(&a.mailbox)
                        .map_err(|e| e.to_string())?
                        .is_some();
                }
                let bump: Vec<(MailboxId, u64)> = if published {
                    accounts.iter().map(|a| (a.mailbox, 0)).collect()
                } else {
                    Vec::new()
                };
                store
                    .save_node_keys(NODE_KEYS, &b, &bump)
                    .map_err(|e| e.to_string())?;
                Some(b)
            }
        };
        let node_keys = node_keys
            .map(|b| HeldKeys::new(b, &limits).ok_or("kept NodeKeys unreadable"))
            .transpose()?;
        for a in accounts.iter().filter(|_| settled) {
            if store
                .user_cert(&a.mailbox)
                .map_err(|e| e.to_string())?
                .is_none()
            {
                let at = hlc.tick(now).map_err(|e| format!("clock: {e}"))?;
                let cert = new_user_cert(&me, at, a).map_err(|e| e.to_string())?;
                store
                    .set_user_cert(&a.mailbox, &cert.to_bytes())
                    .map_err(|e| e.to_string())?;
            }
        }
        // Devices enrolled before certificates were kept per `oid` (design
        // v1.4 row 30) bring their enrolled certificate along.
        for kid in store.device_kids().map_err(|e| e.to_string())? {
            if let Some(row) = store.device(&kid).map_err(|e| e.to_string())?
                && let Ok(obj) = SignedObject::decode(&row.cert, &limits)
            {
                store
                    .put_device_cert(&obj.oid(), &kid, &row.mailbox, &row.cert)
                    .map_err(|e| e.to_string())?;
            }
        }
        let devices = store
            .device_kids()
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|k| k.0)
            .collect();
        let mut release_keys = HashMap::new();
        release_keys.insert(me.id(), (me.release_epoch, me.release.public_key()));
        // Stored records were checked when they came in.
        for (_, _, material) in store.remotes().map_err(|e| e.to_string())? {
            if let Ok(m) = Material::decode(&material)
                && let Some((node, epoch, pk)) = release_key_of(&m.node_keys, &limits)
            {
                keep_newest(&mut release_keys, node, epoch, pk);
            }
        }
        Ok(Arc::new(Self {
            me,
            limits,
            accounts: accounts.into_iter().map(|a| (a.mailbox, a)).collect(),
            store: Mutex::new(store),
            trust,
            clock,
            spawn,
            hlc: Mutex::new(hlc),
            node: OnceLock::new(),
            devices: RwLock::new(devices),
            sessions: Mutex::new(Vec::new()),
            node_keys: RwLock::new(node_keys),
            certs_signed: AtomicBool::new(false),
            renewing: Mutex::new(Renewing::default()),
            keys_in_doubt: AtomicBool::new(false),
            release_keys: RwLock::new(release_keys),
            envelope_msgs: Mutex::new(HashMap::new()),
            pending_local: Mutex::new(HashMap::new()),
            requeue_owed: AtomicBool::new(false),
            uploads: Mutex::new(HashMap::new()),
            stats: Mutex::new(MailStats::default()),
            retrying: Mutex::new(()),
            retry_wanted: Default::default(),
            key_learned: Default::default(),
            #[cfg(test)]
            faults: tests::Faults::default(),
        }))
    }

    /// Hands the core its running node (once, right after the node starts),
    /// and queues again the Envelopes of every stored submission, so a
    /// crash between storing a submission and queuing it loses nothing:
    /// at once if the node's time is settled, else once it settles (see
    /// [`Self::requeue_stored`]).
    pub fn attach(&self, node: NodeHandle) {
        let _ = self.node.set(node);
        self.requeue_owed.store(true, Ordering::SeqCst);
        if self.clock.settled() {
            self.requeue_stored();
        }
        // A crash or a failure after a release was stored left its
        // receipts unsent.
        self.retry_release_sends();
    }

    /// The pass over every stored submission that a start left owed: a
    /// no-op if none is, or while the time is not settled (design v1.4
    /// row 48). Which stored mail is
    /// still live is judged by the node's time. Read before it settles, a
    /// clock a day ahead would leave out live mail that nobody else holds
    /// (the device does not send it again), and one a day behind would put
    /// back mail long expired, to be bounced. So the pass waits: until
    /// then the node sends what its own queue kept across the restart, as
    /// always, and only mail a crash took out of that queue waits with it.
    /// Runs once per start, as before: one that fails is tried again at
    /// the next start.
    fn requeue_stored(&self) {
        if !self.clock.settled() || !self.requeue_owed.swap(false, Ordering::SeqCst) {
            return;
        }
        let stored = self.store().submission_envelopes();
        let result = match stored {
            Ok(s) => self.requeue_unknown(s),
            Err(e) => Err(e.into()),
        };
        if let Err(Refuse(_, why)) = result {
            tracing::warn!(node = %self.me.name, "cannot queue stored submissions: {why}");
        }
    }

    /// Queues again the Envelopes among `stored` that have not expired and
    /// that the node has never seen, or has forgotten: one it holds, filed
    /// or knows as delivered is not sent again.
    ///
    /// An Envelope addressed here that the node filed but this service did
    /// not (the node commits its filing before it calls the codec, so a
    /// crash or a failure between the two leaves it so) is filed now: no
    /// origin re-offers mail that this node originated itself.
    ///
    /// Before mesh time settles nothing is judged (design v1.4 row 48).
    /// `stored` is then of stored submissions, which the start's pass
    /// ([`Self::requeue_stored`]) reads once the time settles, so after
    /// this call: that pass covers them.
    fn requeue_unknown(&self, stored: Vec<Vec<u8>>) -> Result<(), Refuse> {
        let Some(node) = self.node.get() else {
            return Err(Refuse(status::INTERNAL, "node not attached".into()));
        };
        if !self.clock.settled() {
            return Ok(());
        }
        let now = self.clock.now_ms();
        let mut lost = Vec::new();
        let mut unfiled = Vec::new();
        for env in stored {
            let Ok(obj) = SignedObject::decode(&env, &self.limits) else {
                continue;
            };
            let parsed = obj.parse::<Envelope>(&self.limits).ok();
            let live = parsed.as_ref().is_some_and(|e| e.body.ttl > now);
            let to_me = parsed.as_ref().is_some_and(|e| e.body.dest == self.me.id());
            let eid = ItemId(obj.oid().0);
            let held = node
                .lookup(&eid)
                .map_err(|e| Refuse(status::INTERNAL, e.to_string()))?;
            if matches!(held, mm_node::Held::Unknown) {
                if live {
                    lost.push(env);
                }
            } else if to_me && self.store().filed_envelope(&obj.oid())?.is_none() {
                unfiled.push((obj.oid(), env));
            }
        }
        let mut first = Ok(());
        for (eid, env) in unfiled {
            tracing::info!(node = %self.me.name, "filing an Envelope the node filed alone");
            if let Err(e) = self.file_local(&eid, &env)
                && first.is_ok()
            {
                first = Err(e);
            }
        }
        if !lost.is_empty() {
            tracing::info!(node = %self.me.name, n = lost.len(), "queuing stored Envelopes again");
        }
        let queued = self.queue(&lost);
        if queued.is_err() {
            self.keep_pending(&lost);
        }
        first.and(queued)
    }

    pub fn id(&self) -> NodeId {
        self.me.id()
    }

    pub fn name(&self) -> &str {
        &self.me.name
    }

    pub fn stats(&self) -> MailStats {
        *lock(&self.stats)
    }

    /// The milliseconds of the last HLC the service used (design §13.1):
    /// a node another's far-ahead clock dragged forward shows here, since
    /// an HLC never moves back, and so does one that dated by its own
    /// far-off clock before its mesh time settled (row 48). `None` before
    /// the first.
    pub fn hlc_ms(&self) -> Option<u64> {
        Some(lock(&self.hlc).last_ms()).filter(|&ms| ms > 0)
    }

    fn store(&self) -> MutexGuard<'_, MailStore> {
        lock(&self.store)
    }

    /// Runs SQLite's integrity check on the mail store: `Ok` if sound.
    pub fn check_store(&self) -> Result<(), String> {
        self.store().integrity_check()
    }

    /// The next HLC, persisted first when the design asks (§13.1). BUSY
    /// while mesh time is not settled (row 48): the device, or the pass
    /// that retries, tries again.
    fn tick(&self) -> Result<u64, Refuse> {
        if !self.clock.settled() {
            return Err(Refuse(
                status::BUSY,
                "mesh time is not settled yet (design v1.4 row 48)".into(),
            ));
        }
        lock(&self.hlc)
            .tick(self.clock.now_ms())
            .map_err(|e| Refuse(status::INTERNAL, format!("clock: {e}")))
    }

    /// The next HLC where waiting would lose something: a counter-only
    /// tick while mesh time is not settled, never ahead of the last time
    /// used (row 48). BUSY at a first start, which has no time used to
    /// date at: a counter alone would date it at 1970.
    fn tick_now(&self) -> Result<u64, Refuse> {
        if self.clock.settled() {
            return self.tick();
        }
        let mut hlc = lock(&self.hlc);
        if hlc.last_ms() == 0 {
            return Err(Refuse(
                status::BUSY,
                "mesh time is not settled yet (design v1.4 row 48)".into(),
            ));
        }
        hlc.tick_logical()
            .map_err(|e| Refuse(status::INTERNAL, format!("clock: {e}")))
    }

    fn sign<B: Body>(&self, hlc: u64, body: B) -> Result<SignedObject, Refuse> {
        sign_with(&self.me.signing, &self.me.mesh, hlc, body)
            .map_err(|e| Refuse(status::INTERNAL, format!("signing: {e}")))
    }

    fn address(&self, mailbox: &MailboxId) -> Option<String> {
        self.accounts
            .get(mailbox)
            .map(|a| format!("{}@{}", a.local, self.me.name))
    }

    /// The mail address of each local mailbox.
    pub fn addresses(&self) -> BTreeMap<MailboxId, String> {
        self.accounts
            .keys()
            .filter_map(|m| Some((*m, self.address(m)?)))
            .collect()
    }

    /// Every filing so far, in order, as (message id, mail address).
    pub fn filings(&self) -> Vec<(MessageId, String)> {
        let rows = self.store().filings().unwrap_or_default();
        rows.into_iter()
            .map(|(m, mb)| {
                let addr = self
                    .address(&mb)
                    .unwrap_or_else(|| format!("unknown mailbox {:02x?}", &mb.0[..4]));
                (m, addr)
            })
            .collect()
    }

    /// A fingerprint of this node's mesh state (design §9): the allied
    /// nodes and every directory record it holds, local and learned.
    /// The ReceiptEnvelopes among `held` (a node's held receipts) that
    /// this node holds as a relay: neither signed by it nor addressed to
    /// it. Each comes with the message of the Envelope it accepts, when it
    /// is an acceptance of one that passed this node.
    pub fn relayed_receipts(
        self: &Arc<Self>,
        held: Vec<Vec<u8>>,
    ) -> Vec<(Option<MessageId>, Vec<u8>)> {
        let codec = MailCodec::new(self.clone());
        let me = PeerId(self.me.id().0);
        let msgs = lock(&self.envelope_msgs);
        held.into_iter()
            .filter_map(|bytes| {
                let meta = codec.parse(&bytes).ok()?;
                if meta.kind != ItemKind::Receipt || meta.origin == me || meta.dest == me {
                    return None;
                }
                let msg = meta
                    .accepts
                    .first()
                    .and_then(|eid| msgs.get(eid))
                    .map(|(m, _)| *m);
                Some((msg, bytes))
            })
            .collect()
    }

    /// The message of Envelope `eid`, if it passed this node (and its
    /// `ttl` has not been swept).
    pub fn message_of_envelope(&self, eid: &ItemId) -> Option<MessageId> {
        lock(&self.envelope_msgs).get(eid).map(|(m, _)| *m)
    }

    /// Notes the message of an Envelope that passed this node, and drops
    /// notes past their `ttl`.
    fn note_envelope(&self, eid: ItemId, msg: MessageId, ttl: u64) {
        let mut msgs = lock(&self.envelope_msgs);
        if msgs.len() >= 4096 {
            let now = self.clock.now_ms();
            msgs.retain(|_, (_, t)| *t > now);
        }
        msgs.insert(eid, (msg, ttl));
    }

    pub fn fingerprint(&self) -> Vec<u8> {
        let mut h = Sha256::new();
        h.update(b"MM1-STATE\0");
        let mut nodes: Vec<[u8; 32]> = self.trust.nodes().iter().map(|n| n.id).collect();
        nodes.sort();
        for n in nodes {
            h.update(n);
        }
        for (addr, version, material) in self.records() {
            h.update((addr.len() as u32).to_be_bytes());
            h.update(addr.as_bytes());
            h.update(version.to_be_bytes());
            h.update(Sha256::digest(&material));
        }
        h.finalize().to_vec()
    }

    // ----- directory -----

    /// Signs new NodeKeys once the held ones would not be reused at a
    /// start either ([`NODE_KEYS_MARGIN_MS`] or less left, or not begun);
    /// saves them with every local record's version raised, in one
    /// transaction, and sends the records to the neighbours, in one batch.
    /// Runs before any local record is read, so a node left running never
    /// publishes keys near or past their end. After a failure it waits
    /// [`RENEW_RETRY_MS`], on the monotonic clock, before it tries again.
    /// While a failed save is in doubt, each call first reads what the
    /// store holds, and sends the records again if that settles it with
    /// other keys.
    fn renew_node_keys(&self) {
        // Row 48: nothing is signed before mesh time settles; not a failed
        // renewal, so no retry wait either.
        if !self.clock.settled() {
            return;
        }
        let now = self.clock.now_ms();
        let settled = || {
            read(&self.node_keys).as_ref().is_some_and(|k| k.serve(now))
                && !self.keys_in_doubt.load(Ordering::SeqCst)
        };
        if settled() {
            return;
        }
        let (renewed, changed) = {
            let mut r = lock(&self.renewing);
            let mono = self.mono_now();
            // In doubt, what the store holds settles it, with no write:
            // later saves may keep failing (a full disk, say), though the
            // store already holds keys that can go out.
            let adopted = r.in_doubt.is_some() && self.settle_kept_keys(&self.store(), &mut r);
            if settled() || r.retry_at.is_some_and(|t| mono < t) {
                (None, adopted)
            } else {
                let mut changed = adopted;
                let renewed = self.save_new_node_keys(now, &mut r, &mut changed);
                // A failure (a full disk, say) is not tried again at every
                // read of a record, which a device's Lookups could repeat.
                r.retry_at = renewed
                    .is_err()
                    .then(|| mono + Duration::from_millis(RENEW_RETRY_MS));
                (Some(renewed), changed)
            }
        };
        let settled_only = changed && !matches!(renewed, Some(Ok(())));
        match renewed {
            Some(Ok(())) => {
                tracing::info!(node = %self.me.name, "NodeKeys signed (renewed, or held back at start)");
            }
            Some(Err(Refuse(_, why))) => {
                tracing::warn!(node = %self.me.name, "cannot renew NodeKeys: {why}");
            }
            None => {}
        }
        if settled_only {
            tracing::info!(node = %self.me.name, "NodeKeys in doubt settled from the store");
        }
        if changed {
            self.flood_local_records();
        }
    }

    /// Signs new NodeKeys and saves them with every local record's version
    /// raised, in one transaction; sets `changed` if the keys held change.
    fn save_new_node_keys(
        &self,
        now: u64,
        r: &mut Renewing,
        changed: &mut bool,
    ) -> Result<(), Refuse> {
        let hlc = self.tick()?;
        let keys = sign_node_keys(&self.me, hlc, now).map_err(invalid)?;
        let held =
            HeldKeys::new(keys, &self.limits).ok_or_else(|| invalid("new NodeKeys unreadable"))?;
        let mut store = self.store();
        let versions = self
            .accounts
            .keys()
            .map(|m| Ok((*m, store.version(m)?)))
            .collect::<Result<Vec<(MailboxId, u64)>, rusqlite::Error>>()?;
        // In doubt, each version goes above the one its record may have
        // gone out at, though a rollback took the store below it.
        let bump = r.in_doubt.as_ref().unwrap_or(&versions);
        if let Err(e) = store.save_node_keys(NODE_KEYS, &held.bytes, bump) {
            // A commit can report a failure though it may have landed (a
            // sync error after the write). Kept apart from what the store
            // holds, the old keys could go out at the raised versions, which
            // peers would keep. So what the store holds decides; while it
            // cannot tell, no local record goes out. The versions records
            // last went out at are those before the first save in doubt.
            r.in_doubt.get_or_insert(versions);
            self.keys_in_doubt.store(true, Ordering::SeqCst);
            *changed |= self.settle_kept_keys(&store, r);
            if read(&self.node_keys).as_ref().map(|k| &k.bytes) != Some(&held.bytes) {
                return Err(e.into());
            }
            tracing::warn!(
                node = %self.me.name,
                "NodeKeys saved though the commit reported: {e}"
            );
            return Ok(());
        }
        *self.node_keys.write().unwrap_or_else(|e| e.into_inner()) = Some(held);
        r.in_doubt = None;
        self.keys_in_doubt.store(false, Ordering::SeqCst);
        *changed = true;
        Ok(())
    }

    /// Settles a doubt from what `store` (held by the caller) keeps: holds
    /// the kept keys, if they may go out at the kept versions and are this
    /// node's own, and lets local records out again. Under the store's
    /// lock, like every read of a record, so none pairs a version with
    /// other keys. Whether the keys held changed.
    fn settle_kept_keys(&self, store: &MailStore, r: &mut Renewing) -> bool {
        let Some(sent) = &r.in_doubt else {
            return false;
        };
        // None held yet (a first start, row 48): any kept keys are new.
        let old = read(&self.node_keys)
            .as_ref()
            .map(|k| k.bytes.clone())
            .unwrap_or_default();
        let Some(kept) = store.kept_node_keys(NODE_KEYS, &old, sent) else {
            return false;
        };
        let changed = kept != old;
        if changed {
            if !own_node_keys(&kept, &self.me, &self.limits) {
                tracing::warn!(node = %self.me.name, "kept NodeKeys are not this node's own");
                return false;
            }
            let Some(held) = HeldKeys::new(kept, &self.limits) else {
                return false;
            };
            *self.node_keys.write().unwrap_or_else(|e| e.into_inner()) = Some(held);
        }
        r.in_doubt = None;
        self.keys_in_doubt.store(false, Ordering::SeqCst);
        changed
    }

    /// The monotonic clock, for waits that a step of the mesh's clock must
    /// not stretch or cut (tests move it ahead).
    fn mono_now(&self) -> Instant {
        let now = Instant::now();
        #[cfg(test)]
        let now = now
            + Duration::from_millis(
                self.faults
                    .mono_ahead_ms
                    .load(std::sync::atomic::Ordering::SeqCst),
            );
        now
    }

    /// Sends every local record to the neighbours.
    fn flood_local_records(&self) {
        self.flood(self.local_records());
    }

    /// Signs what a start held back while mesh time was not settled
    /// (design v1.4 row 48), once it is: UserCerts first, then NodeKeys
    /// (or new ones near their end, as before), and sends the records
    /// that now carry them. A no-op once done.
    fn sign_held_back(&self) {
        if self.certs_signed.load(Ordering::SeqCst) {
            self.renew_node_keys();
            return;
        }
        if !self.clock.settled() {
            return;
        }
        let certs = self.sign_missing_user_certs();
        let had_keys = read(&self.node_keys).is_some();
        // Floods the records itself when it signs.
        self.renew_node_keys();
        if certs && had_keys {
            self.flood_local_records();
        }
    }

    /// Signs the UserCert of each account that has none (held back at a
    /// start, row 48). Whether any was stored.
    fn sign_missing_user_certs(&self) -> bool {
        let missing: Vec<&Account> = {
            let store = self.store();
            self.accounts
                .values()
                // A read that fails is looked at again below.
                .filter(|a| !matches!(store.user_cert(&a.mailbox), Ok(Some(_))))
                .collect()
        };
        let mut stored = false;
        let mut failed = false;
        for a in missing {
            let signed = self.tick().and_then(|hlc| {
                let cert = new_user_cert(&self.me, hlc, a).map_err(invalid)?;
                let store = self.store();
                // Another caller may have signed it meanwhile.
                if store.user_cert(&a.mailbox)?.is_some() {
                    return Ok(false);
                }
                store.set_user_cert(&a.mailbox, &cert.to_bytes())?;
                Ok(true)
            });
            match signed {
                Ok(s) => stored |= s,
                Err(Refuse(_, why)) => {
                    failed = true;
                    tracing::warn!(node = %self.me.name, "cannot sign a UserCert: {why}");
                }
            }
        }
        if !failed {
            self.certs_signed.store(true, Ordering::SeqCst);
        }
        stored
    }

    fn local_material(&self, mailbox: &MailboxId) -> Result<Option<(u64, Material)>, Refuse> {
        self.sign_held_back();
        // Under the store's lock, which a renewal holds from its save until
        // it settled the doubt: a reader that waited on it sees the doubt.
        let store = self.store();
        if self.keys_in_doubt.load(Ordering::SeqCst) {
            return Err(Refuse(
                status::INTERNAL,
                "whether new NodeKeys were saved is not known yet".into(),
            ));
        }
        let Some(user_cert) = store.user_cert(mailbox)? else {
            return Ok(None);
        };
        let Some((_, key_bundle)) = store.bundle(mailbox)? else {
            return Ok(None);
        };
        let device_certs = store.devices_of(mailbox)?;
        if device_certs.is_empty() {
            return Ok(None);
        }
        let version = store.version(mailbox)?;
        // Read under the store's lock, which a renewal holds while it saves
        // new keys with their versions: a record never pairs a new version
        // with the old keys.
        let Some(node_keys) = read(&self.node_keys).as_ref().map(|k| k.bytes.clone()) else {
            return Ok(None);
        };
        let Some(address) = self.address(mailbox) else {
            return Ok(None);
        };
        Ok(Some((
            version,
            Material {
                address,
                mailbox: *mailbox,
                user_cert,
                device_certs,
                key_bundle,
                node_keys,
            },
        )))
    }

    /// Every directory record this node holds: (address, version, material).
    pub fn records(&self) -> Vec<(String, u64, Vec<u8>)> {
        let mut out: Vec<(String, u64, Vec<u8>)> = Vec::new();
        for mb in self.accounts.keys() {
            if let Ok(Some((v, m))) = self.local_material(mb) {
                out.push((m.address.clone(), v, m.encode()));
            }
        }
        out.extend(self.store().remotes().unwrap_or_default());
        out.sort();
        out
    }

    /// `material` at `version` with this node's seal (design v1.4 row 49).
    fn seal(&self, version: u64, material: Vec<u8>) -> DirRecord {
        let seal =
            self.me
                .signing
                .sign_bytes(&proto::seal_input(&self.me.mesh, version, &material));
        DirRecord {
            version,
            material,
            seal,
        }
    }

    /// This node's own users' records, sealed, as they go to a peer.
    fn local_records(&self) -> Vec<DirRecord> {
        self.accounts
            .keys()
            .filter_map(|mb| self.local_material(mb).ok().flatten())
            .map(|(v, m)| self.seal(v, m.encode()))
            .collect()
    }

    /// Every record that may go to a peer: this node's own, sealed, and
    /// those learned with their seals. One stored before versions were
    /// sealed stays here, for devices: a peer would refuse it.
    fn sealed_records(&self) -> Vec<DirRecord> {
        let mut out = self.local_records();
        match self.store().sealed_remotes() {
            Ok(remotes) => out.extend(remotes),
            Err(e) => tracing::warn!(
                node = %self.me.name,
                "cannot read the directory records to send on: {e}"
            ),
        }
        out
    }

    /// A record's key in an outbox ([`RecordKey`]). The home is the
    /// UserCert's signer, unchecked here: a record is checked before it
    /// is stored, and so before it is sent on.
    fn record_key(&self, rec: &DirRecord) -> RecordKey {
        Material::decode(&rec.material)
            .ok()
            .and_then(|m| {
                let uc = SignedObject::decode(&m.user_cert, &self.limits).ok()?;
                let home = uc.header(&self.limits).ok()?.signer;
                Some(RecordKey::Address(m.address, home))
            })
            .unwrap_or_else(|| RecordKey::Raw(rec.material.clone()))
    }

    /// Records with their keys, decoded once for every outbox they go to.
    fn keyed(&self, records: Vec<DirRecord>) -> Vec<(RecordKey, DirRecord)> {
        records
            .into_iter()
            .map(|r| (self.record_key(&r), r))
            .collect()
    }

    /// Lookup (op 33) as a LAN or WAN device asks it.
    #[cfg(test)]
    fn lookup(&self, addresses: &[String]) -> Vec<Vec<u8>> {
        self.lookup_lazy(addresses, &BTreeSet::new(), false)
    }

    /// Lookup (op 33). With no address and no `home`, every record this
    /// node holds (directory sync on LAN and WAN links). Otherwise the
    /// records of `addresses`, and with `home` every record of this node's
    /// own users too (the lazy sync of constrained and severe links, design
    /// §12.9). A record whose digest is in `have` is left out: the device
    /// holds it already.
    fn lookup_lazy(
        &self,
        addresses: &[String],
        have: &BTreeSet<[u8; 8]>,
        home: bool,
    ) -> Vec<Vec<u8>> {
        let all = self.records();
        let suffix = format!("@{}", self.me.name);
        let wanted = |addr: &String| {
            (addresses.is_empty() && !home)
                || addresses.contains(addr)
                || (home && addr.ends_with(&suffix))
        };
        all.into_iter()
            .filter(|(addr, _, m)| wanted(addr) && !have.contains(&proto::record_digest(m)))
            .map(|(_, _, m)| m)
            .collect()
    }

    /// The node whose address a record's UserCert binds: the UserCert
    /// is signed by an allied node, and the address is its local part at
    /// that node's name now, for its mailbox. That node's id and key.
    fn record_home(&self, m: &Material) -> Result<(NodeId, PublicKey, Verified<UserCert>), String> {
        let uc = SignedObject::decode(&m.user_cert, &self.limits).map_err(|e| e.to_string())?;
        let signer = uc.header(&self.limits).map_err(|e| e.to_string())?.signer;
        let node_key = self
            .trust
            .node_key(&signer)
            .ok_or("user certificate signer is not allied")?;
        let uc = sig::verify::<UserCert>(&uc, &node_key, &self.me.mesh, &self.limits)
            .map_err(|e| e.to_string())?;
        let node_name = self
            .trust
            .nodes()
            .into_iter()
            .find(|n| n.id == signer.0)
            .map(|n| n.name)
            .ok_or("unknown node")?;
        if m.address != format!("{}@{}", uc.body().local, node_name)
            || uc.body().mailbox != m.mailbox
        {
            return Err("address does not match its certificate".into());
        }
        Ok((signer, node_key, uc))
    }

    /// Checks a record learned from another node: its UserCert is signed
    /// by the allied node its address names, its DeviceCerts and KeyBundle
    /// by the user's identity key, its NodeKeys by the same node. What
    /// [`MailCore::check_record`] checks besides the seal.
    #[cfg(test)]
    fn check_material(&self, m: &Material) -> Result<(), String> {
        let (signer, node_key, uc) = self.record_home(m)?;
        self.check_parts(m, signer, &node_key, &uc)
    }

    /// [`MailCore::check_material`], and first the record's seal: its
    /// version and exact material are signed by the same node, the one its
    /// address names (design v1.4 row 49). No other node, allied or not,
    /// can raise a record's version. The home node, on success.
    fn check_record(&self, rec: &DirRecord, m: &Material) -> Result<NodeId, String> {
        let (signer, node_key, uc) = self.record_home(m)?;
        node_key
            .verify(
                &proto::seal_input(&self.me.mesh, rec.version, &rec.material),
                &rec.seal,
            )
            .map_err(|_| "the record's version is not sealed by its home node")?;
        self.check_parts(m, signer, &node_key, &uc)?;
        Ok(signer)
    }

    /// The rest of [`MailCore::check_material`], once the UserCert of
    /// `signer` (whose key is `node_key`) has checked.
    fn check_parts(
        &self,
        m: &Material,
        signer: NodeId,
        node_key: &PublicKey,
        uc: &Verified<UserCert>,
    ) -> Result<(), String> {
        let uik = PublicKey::from_bytes(&uc.body().uik_pk).map_err(|e| e.to_string())?;
        // A KEM key that may not be published refuses the record, as a
        // device would (design v1.4 row 34 (c)).
        for d in &m.device_certs {
            let d = SignedObject::decode(d, &self.limits).map_err(|e| e.to_string())?;
            let d = sig::verify::<DeviceCert>(&d, &uik, &self.me.mesh, &self.limits)
                .map_err(|e| e.to_string())?;
            publishable_kem(d.body().suite, &d.body().kem_pk).map_err(|e| e.to_string())?;
        }
        let kb = SignedObject::decode(&m.key_bundle, &self.limits).map_err(|e| e.to_string())?;
        let kb = sig::verify::<KeyBundle>(&kb, &uik, &self.me.mesh, &self.limits)
            .map_err(|e| e.to_string())?;
        publishable_kem(kb.body().suite, &kb.body().mek_pk).map_err(|e| e.to_string())?;
        let nk = SignedObject::decode(&m.node_keys, &self.limits).map_err(|e| e.to_string())?;
        // A release key that may not be published (of small order, or a
        // suite-2 key no sender can seal to) refuses the record (design
        // v1.4 row 34 (c)).
        let nk = mm_crypto::trust::verify_node_keys(&nk, node_key, &self.me.mesh, &self.limits)
            .map_err(|e| e.to_string())?;
        if let Some(pk) = suite_1_release_key(nk.body()) {
            let learned = keep_newest(
                &mut self.release_keys.write().unwrap_or_else(|e| e.into_inner()),
                signer,
                nk.body().epoch,
                pk,
            );
            if learned {
                self.key_learned
                    .store(true, std::sync::atomic::Ordering::Release);
            }
        }
        Ok(())
    }

    /// Takes in directory records from a neighbour; returns those that were
    /// new here, to pass on. Per address, a record replaces the one stored
    /// only at a higher version that its home node sealed. A record of
    /// another home node (the address's node name moved to another node)
    /// replaces it only once the stored one's node no longer holds that
    /// address: versions of two nodes do not compare. No record of an
    /// address at this node's own name is taken from another node: this
    /// node is that name's home, whoever else claims it.
    fn absorb(&self, records: &[DirRecord]) -> Vec<DirRecord> {
        let own_name = format!("@{}", self.me.name);
        let mut fresh = Vec::new();
        for rec in records {
            let Ok(m) = Material::decode(&rec.material) else {
                continue;
            };
            if self.accounts.contains_key(&m.mailbox) || m.address.ends_with(&own_name) {
                continue;
            }
            // A record held already, sealed, at this version or a higher
            // one (every session's first sync sends them all again): the
            // same material names the same home, so nothing would change.
            if let Ok(Some(held)) = self.store().remote(&m.address)
                && held.sealed.is_some()
                && held.material == rec.material
                && held.version >= rec.version
            {
                continue;
            }
            let home = match self.check_record(rec, &m) {
                Ok(home) => home,
                Err(why) => {
                    tracing::debug!(node = %self.me.name, "directory record refused: {why}");
                    continue;
                }
            };
            let put = self.store().put_remote(&m.address, &home, rec);
            let stored = match put {
                Ok(PutRemote::Stored) => true,
                Ok(PutRemote::OtherHome(old)) => {
                    // Checked without the store's lock, then replaced only
                    // if the stored record is still the one checked.
                    let stays = Material::decode(&old)
                        .is_ok_and(|o| o.address == m.address && self.record_home(&o).is_ok());
                    !stays
                        && self
                            .store()
                            .replace_remote(&m.address, &home, rec, &old)
                            .unwrap_or(false)
                }
                Ok(PutRemote::NotNewer) | Err(_) => false,
            };
            if stored {
                fresh.push(rec.clone());
            }
        }
        fresh
    }

    fn delta_request(records: &[DirRecord]) -> Request {
        Request::new(
            op::STATE_DELTA,
            Value::map([(
                0,
                Value::Array(records.iter().map(DirRecord::to_value).collect()),
            )]),
        )
    }

    /// Sends records to every live neighbour, each through its own outbox:
    /// see [`MailCore::send_records`]. A slow neighbour holds back only
    /// its own.
    fn flood(&self, records: Vec<DirRecord>) {
        self.flood_from(records, None);
    }

    /// As [`MailCore::flood`], to every neighbour but `source`, the one the
    /// records came from: it holds them at these versions already.
    fn flood_from(&self, records: Vec<DirRecord>, source: Option<PeerId>) {
        if records.is_empty() {
            return;
        }
        #[cfg(test)]
        lock(&self.faults.flooded).push(records.clone());
        let neighbours: Vec<Neighbour> = {
            let mut s = lock(&self.sessions);
            s.retain(|x| !x.session.is_closed());
            s.clone()
        };
        let records = self.keyed(records);
        for n in neighbours {
            if Some(n.session.peer()) != source {
                self.send_records(&n, &records);
            }
        }
    }

    /// Puts records in one neighbour's outbox, and starts its sender if
    /// none runs. The outbox holds one record per address, its newest
    /// version, so what waits for a slow link is bounded by the directory
    /// however many floods come meanwhile, and a record superseded while it
    /// waited never goes. Nor does one already sent to the neighbour on
    /// this session, at that version or newer.
    fn send_records(&self, n: &Neighbour, records: &[(RecordKey, DirRecord)]) {
        {
            let mut o = lock(&n.outbox);
            for (k, r) in records {
                o.put(k, r);
            }
        }
        self.drain(n);
    }

    /// Starts the neighbour's sender, unless one runs or nothing waits.
    ///
    /// The sender takes records from the outbox, oldest first, in
    /// STATE_DELTAs that fit the session's frame ([`Outbox::take`],
    /// [`delta_frame`]): the link's frame, made smaller where the link's
    /// rate could not carry it in half the time the receiver gives a
    /// request ([`MailCore::read_limit`]). It sends one at a time: each
    /// waits for the answer to the one before, so a slow link carries one
    /// batch at a time and no batch spends its time limit queued behind
    /// another. The frame and rate are read again before each batch, so a
    /// link reclassified or measured mid-way sizes what is left to suit.
    /// Each batch's limit comes from the link's rate ([`delta_timeout`]),
    /// and bounds the whole call.
    ///
    /// A batch is delivered once the neighbour answers OK; any other
    /// answer, or none, is a failure. A batch that fails while the session
    /// stays up is sent once more (a receiver keeps the highest version,
    /// so a repeat changes nothing); one that fails twice goes back in the
    /// outbox, behind what waits, and the sender pauses
    /// ([`DELTA_REQUEUE_WAIT`]). A record whose batch failed
    /// [`DELTA_MAX_ROUNDS`] times is dropped for this session
    /// ([`Outbox::retake`]). Once the session is gone, also during a
    /// pause, the outbox is dropped, as the next session's start sends
    /// every record.
    fn drain(&self, n: &Neighbour) {
        {
            let mut o = lock(&n.outbox);
            if o.draining || o.order.is_empty() {
                return;
            }
            o.draining = true;
        }
        let n = n.clone();
        let node = self.node.get().cloned();
        let read_limit = Self::read_limit(node.as_ref());
        #[cfg(test)]
        let sent = self.faults.sent.clone();
        (self.spawn)(Box::pin(async move {
            let s = &n.session;
            loop {
                let kbps = node
                    .as_ref()
                    .and_then(|h| h.link_rate(&s.peer()).ok().flatten());
                let frame = delta_frame(s.link().max_frame, kbps, read_limit);
                let keyed_batch = {
                    let mut o = lock(&n.outbox);
                    if s.is_closed() {
                        o.clear();
                        return;
                    }
                    let batch = o.take(frame);
                    if batch.is_empty() {
                        o.draining = false;
                        return;
                    }
                    batch
                };
                let batch: Vec<DirRecord> = keyed_batch.iter().map(|(_, r)| r.clone()).collect();
                let req = Self::delta_request(&batch);
                let timeout = delta_timeout(delta_frame_len(&batch), kbps, read_limit);
                let mut answered = false;
                for _ in 0..2 {
                    #[cfg(test)]
                    let (_sending, faked, pause) =
                        tests::Sending::start(&sent, s.id(), &batch, frame, kbps, timeout);
                    #[cfg(test)]
                    if !pause.is_zero() {
                        tokio::time::sleep(pause).await;
                    }
                    #[cfg(not(test))]
                    let faked: Option<
                        Result<Response, mm_net::session::CallError>,
                    > = None;
                    let answer = match faked {
                        Some(a) => a,
                        None => tokio::time::timeout(
                            timeout,
                            s.call(&req, mm_net::rpc::prio::STATE, timeout),
                        )
                        .await
                        .unwrap_or(Err(mm_net::session::CallError::Timeout)),
                    };
                    match answer {
                        Ok(r) if r.status == status::OK => {
                            answered = true;
                            break;
                        }
                        Ok(r) => {
                            tracing::debug!(peer = %s.peer(), "state delta: status {}", r.status);
                        }
                        Err(e) if e.is_connection_lost() || s.is_closed() => {
                            lock(&n.outbox).clear();
                            return;
                        }
                        Err(e) => {
                            tracing::debug!(peer = %s.peer(), "state delta: {e}");
                        }
                    }
                }
                if answered {
                    lock(&n.outbox).delivered(&keyed_batch);
                    continue;
                }
                // Back in the outbox, after a pause, so a peer that fails
                // at once is not asked again and again. A session that
                // closes meanwhile ends the pause, and the outbox with it.
                let dropped = lock(&n.outbox).retake(keyed_batch);
                if dropped > 0 {
                    tracing::info!(
                        peer = %s.peer(),
                        "state delta: {dropped} records failed {DELTA_MAX_ROUNDS} times, \
                         dropped for this session"
                    );
                }
                #[cfg(test)]
                let wait = lock(&sent).requeue_wait.unwrap_or(DELTA_REQUEUE_WAIT);
                #[cfg(not(test))]
                let wait = DELTA_REQUEUE_WAIT;
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = s.closed() => {
                        lock(&n.outbox).clear();
                        return;
                    }
                }
            }
        }));
    }

    /// How long a neighbour gives this node to send it a whole request,
    /// as best known: this node's own limit (the nodes of a mesh share
    /// their parameters), else the default.
    fn read_limit(node: Option<&NodeHandle>) -> Duration {
        node.and_then(|h| h.request_timeout().ok())
            .filter(|d| !d.is_zero())
            .unwrap_or(DELTA_READ_LIMIT)
    }

    fn publish_local(&self, mailbox: &MailboxId) {
        if let Ok(Some((v, m))) = self.local_material(mailbox) {
            self.flood(vec![self.seal(v, m.encode())]);
        }
    }

    // ----- origin (design §11.3) -----

    fn submit(&self, device: &Kid, body: &Value) -> Result<Value, Refuse> {
        let bytes = proto::bytes_at(body, 0, "submission")?;
        let submission = Submission::decode(&bytes, MAX_SUBMISSION, &self.limits)
            .map_err(|e| invalid(format!("submission: {e}")))?;
        let submit_oid = submission.submit.oid();
        // A submission already held is answered with its stored receipt
        // before any key check, so the device does not reseal it.
        // The store's guard is dropped before queuing: filing an Envelope
        // addressed here takes the store again.
        let stored = self.store().submission(&submit_oid)?;
        if let Some((receipt, envelopes)) = stored {
            self.requeue_unknown(envelopes.clone())?;
            self.file_here(&envelopes)?;
            return Ok(Value::map([(0, Value::bytes(receipt))]));
        }
        let dev = self
            .store()
            .device(device)?
            .ok_or_else(|| Refuse(status::FORBIDDEN, "device not enrolled".into()))?;
        let device_pk = crate::devauth::device_key(
            &SignedObject::decode(&dev.cert, &self.limits).map_err(invalid)?,
            &self.limits,
        )
        .ok_or_else(|| invalid("device certificate"))?;
        let submit =
            sig::verify::<Submit>(&submission.submit, &device_pk, &self.me.mesh, &self.limits)
                .map_err(|e| Refuse(status::INVALID_SIGNATURE, format!("Submit: {e}")))?;
        let s = submit.body();
        let SubmissionDests::Inline(dests) = &submission.dests else {
            return Err(Refuse(
                status::TOO_LARGE,
                "chunked destination lists".into(),
            ));
        };
        // Origin checks 2 and 3 (§11.3): lists, sizes, msg_id, the
        // Submit's fields and every list's wrap commitment.
        cnode::check_submission(&submission, s, dests, &self.limits).map_err(invalid)?;
        for d in dests {
            if d.node != self.me.id() && self.trust.node_key(&d.node).is_none() {
                return Err(Refuse(status::NOT_ALLIED, "destination not allied".into()));
            }
        }
        // Origin check 4 (§11.3): every attachment, the long body's
        // included, is whole here and matches its manifest. Missing chunks
        // are status 20: the device uploads the rest and submits again.
        self.check_attachments_held(&submission.attachments, &dev.mailbox)?;
        // The device rebuilds these bodies from its sent copy (§11.3
        // "Rebuilding the Envelopes"): every Envelope at one hlc, the
        // SubmissionReceipt's envelope_hlc. Taken before the claim below,
        // so a node whose time has not settled (row 48) refuses with BUSY
        // while the uploads are still the device's to collect.
        let hlc = self.tick()?;
        // The message names its uploads now: they leave the mailbox's
        // upload quota and are never collected. In one step with a last
        // look that each is still held, so a collection since the check
        // above is status 20 too, and the device uploads it again. Before
        // anything is stored: a submission is never kept whose files may
        // be collected.
        self.claim_attachments(&submission.attachments, &dev.mailbox)?;
        // The acceptance run's swapping origin (design §19.3 step 7, v1.4):
        // from here on it builds, signs for and files a list of its own.
        #[cfg(feature = "fault-hooks")]
        let swapped = self.swap_list_cheat(&s.msg_id, dests)?;
        #[cfg(feature = "fault-hooks")]
        let dests: &[SubmissionDest] = swapped.as_deref().unwrap_or(dests);
        let envelopes = cnode::envelopes(
            s,
            &submission.body_salt,
            &submission.key_commit,
            &submission.sealed_body,
            dests,
            &submission.attachments,
        )
        .into_iter()
        .map(|e| self.sign(hlc, e))
        .collect::<Result<Vec<_>, _>>()?;
        let dests_blob = self.put_dests(dests, &dev.mailbox)?;
        let receipt = self.sign(
            hlc,
            SubmissionReceipt {
                submit: submit_oid,
                msg_id: s.msg_id,
                eids: envelopes.iter().map(SignedObject::oid).collect(),
                sender_mailbox: dev.mailbox,
                device: *device,
                envelope_hlc: hlc,
            },
        )?;
        let sent_copy = SentCopy {
            msg_id: s.msg_id,
            body_salt: submission.body_salt,
            key_commit: submission.key_commit,
            sealed_body: submission.sealed_body.clone(),
            mek: submission.self_copy.mek,
            sealed: submission.self_copy.sealed.clone(),
            attachments: submission.attachments.clone(),
            submission_receipt: receipt.oid(),
            dests: dests_blob,
        };
        let env_bytes: Vec<Vec<u8>> = envelopes.iter().map(SignedObject::to_bytes).collect();
        let receipt_bytes = receipt.to_bytes();
        self.before_store();
        {
            let mut st = self.store();
            let tx = st.tx()?;
            // The check above and this insert are not one step: the same
            // submission from another session may have been stored since.
            // Under the lock, the stored one wins, and this call answers
            // and queues what is stored, not what it signed itself.
            if let Some((receipt, envelopes)) = store::submission(&tx, &submit_oid)? {
                drop(tx);
                drop(st);
                self.requeue_unknown(envelopes.clone())?;
                self.file_here(&envelopes)?;
                return Ok(Value::map([(0, Value::bytes(receipt))]));
            }
            store::put_submission(
                &tx,
                &submit_oid,
                &s.msg_id,
                &receipt_bytes,
                &env_bytes,
                &dev.mailbox,
                device,
            )?;
            store::append(
                &tx,
                &[
                    NewEntry {
                        mailbox: dev.mailbox,
                        kind: kind::SENT_COPY,
                        body: mm_core::cbor::encode(&sent_copy.to_value()),
                        dedup: s.msg_id.0.to_vec(),
                    },
                    NewEntry {
                        mailbox: dev.mailbox,
                        kind: kind::STATEMENT,
                        body: proto::statement_body(&submission.submit.to_bytes(), None),
                        dedup: submit_oid.0.to_vec(),
                    },
                    NewEntry {
                        mailbox: dev.mailbox,
                        kind: kind::STATEMENT,
                        body: proto::statement_body(&receipt_bytes, None),
                        dedup: receipt.oid().0.to_vec(),
                    },
                ],
                hlc,
            )?;
            tx.commit()?;
        }
        lock(&self.stats).submissions += 1;
        // The device marks its send submitted once it reads the receipt in
        // its log, so it may not repeat this call: what cannot be queued now
        // is kept for the next Pull.
        if let Err(e) = self.queue(&env_bytes) {
            self.keep_pending(&env_bytes);
            return Err(e);
        }
        self.file_here(&env_bytes)?;
        Ok(Value::map([(0, Value::bytes(receipt_bytes))]))
    }

    /// The swap-list cheat armed for `msg_id`, if any: `dests` with the
    /// armed mailbox's list replaced by one of this node's own making
    /// ([`crate::cheats::swapped_list`]), from the recipient's record and
    /// its home node's release key as this node holds them.
    #[cfg(feature = "fault-hooks")]
    fn swap_list_cheat(
        &self,
        msg_id: &MessageId,
        dests: &[SubmissionDest],
    ) -> Result<Option<Vec<SubmissionDest>>, Refuse> {
        let Some(mailbox) = crate::cheats::take_swap_list(&self.me.id(), msg_id) else {
            return Ok(None);
        };
        let fail = |why: String| Refuse(status::INTERNAL, format!("swap-list hook: {why}"));
        let m = self
            .records()
            .into_iter()
            .find_map(|(_, _, m)| Material::decode(&m).ok().filter(|x| x.mailbox == mailbox))
            .ok_or_else(|| fail("no record for the mailbox".into()))?;
        let uc =
            SignedObject::decode(&m.user_cert, &self.limits).map_err(|e| fail(e.to_string()))?;
        let home = uc
            .header(&self.limits)
            .map_err(|e| fail(e.to_string()))?
            .signer;
        let uik_pk = uc
            .parse::<UserCert>(&self.limits)
            .map_err(|e| fail(e.to_string()))?
            .body
            .uik_pk;
        let uik = PublicKey::from_bytes(&uik_pk)
            .map_err(|e| fail(e.to_string()))?
            .kid();
        let kb = SignedObject::decode(&m.key_bundle, &self.limits)
            .and_then(|o| o.parse::<KeyBundle>(&self.limits))
            .map_err(|e| fail(e.to_string()))?
            .body;
        let mek = KemPublicKey::from_slice(&kb.mek_pk).map_err(|e| fail(e.to_string()))?;
        let (release_epoch, release_pk) = self
            .release_keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&home)
            .cloned()
            .ok_or_else(|| fail("no release key for the mailbox's home".into()))?;
        let list = crate::cheats::swapped_list(
            &self.me.mesh,
            &mm_crypto::seal::Destination {
                node: home,
                release_epoch,
                release_pk,
            },
            msg_id,
            &mm_crypto::seal::Recipient {
                mailbox,
                uik,
                home,
                mek,
            },
            &self.limits,
        )
        .map_err(|e| fail(e.to_string()))?;
        let mut out = dests.to_vec();
        let at = out
            .iter()
            .position(|d| d.node == home)
            .ok_or_else(|| fail("the message has no list for the mailbox's home".into()))?;
        out[at] = list;
        Ok(Some(out))
    }

    /// Files each live Envelope among `envelopes` that is addressed here
    /// (if it is not filed yet), and fails the call if one still cannot be
    /// filed. The node commits its own filing before it hands the Envelope
    /// to this service, and a failure there is only logged (see
    /// [`Self::file_envelope`]), so this call tries once more itself. What
    /// still fails is kept for the next Pull ([`Self::settle_pending_local`]):
    /// the device marks its send submitted as soon as it reads the
    /// SubmissionReceipt in its log, so it does not repeat the Submit, and
    /// the INTERNAL answer only tells it the mail is not filed yet.
    fn file_here(&self, envelopes: &[Vec<u8>]) -> Result<(), Refuse> {
        let now = self.clock.now_ms();
        // Before mesh time settles `now` may be far off, and nothing is
        // judged expired by it (design v1.4 row 48): filing is refused
        // then (the HLC is BUSY), the mail is kept for the next Pull, and
        // the device is told it is not filed yet.
        let settled = self.clock.settled();
        let mut first = Ok(());
        for env in envelopes {
            let Ok(obj) = SignedObject::decode(env, &self.limits) else {
                continue;
            };
            let Ok(parsed) = obj.parse::<Envelope>(&self.limits) else {
                continue;
            };
            if parsed.body.dest != self.me.id() || (settled && parsed.body.ttl <= now) {
                continue;
            }
            // Filing is idempotent: one filed before files nothing more.
            if self.file_local(&obj.oid(), env).is_err() && first.is_ok() {
                first = Err(Refuse(
                    status::INTERNAL,
                    "mail for this node is not filed yet".into(),
                ));
            }
        }
        first
    }

    /// Files an Envelope this node originated and addressed to itself; one
    /// that fails is kept for [`Self::settle_pending_local`].
    fn file_local(&self, eid: &Oid, env: &[u8]) -> Result<(), Refuse> {
        let filed = self.try_file_envelope(eid, env).map(drop);
        if let Err(e) = &filed {
            tracing::warn!(node = %self.me.name, "local mail not filed yet: {}", e.1);
            self.keep_pending(&[env.to_vec()]);
        }
        filed
    }

    /// Keeps Envelopes of this node's own for [`Self::settle_pending_local`].
    fn keep_pending(&self, envelopes: &[Vec<u8>]) {
        let mut pending = lock(&self.pending_local);
        for env in envelopes {
            if let Ok(obj) = SignedObject::decode(env, &self.limits) {
                pending.insert(obj.oid(), env.clone());
            }
        }
    }

    /// Queues or files again every Envelope kept by [`Self::keep_pending`],
    /// and forgets those now settled. Runs on every Pull, so local mail is
    /// filed (and other mail on its way) by the time any device syncs,
    /// without a restart, and once when mesh time settles. Before then it
    /// does nothing (design v1.4 row 48): a clock a day ahead would forget
    /// live mail here as expired.
    fn settle_pending_local(&self) {
        if !self.clock.settled() {
            return;
        }
        let kept: Vec<(Oid, Vec<u8>)> = lock(&self.pending_local)
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        if kept.is_empty() {
            return;
        }
        let _ = self.requeue_unknown(kept.iter().map(|(_, env)| env.clone()).collect());
        for (eid, env) in kept {
            if self.settled(&eid, &env) {
                lock(&self.pending_local).remove(&eid);
            }
        }
    }

    /// Whether nothing is left to do for a kept Envelope: it has expired,
    /// or the node holds it and, if it is addressed here, it is filed.
    fn settled(&self, eid: &Oid, env: &[u8]) -> bool {
        let Some(e) = SignedObject::decode(env, &self.limits)
            .ok()
            .and_then(|o| o.parse::<Envelope>(&self.limits).ok())
        else {
            return true;
        };
        if e.body.ttl <= self.clock.now_ms() {
            return true;
        }
        let Some(node) = self.node.get() else {
            return false;
        };
        match node.lookup(&ItemId(eid.0)) {
            Ok(mm_node::Held::Unknown) | Err(_) => false,
            Ok(_) if e.body.dest == self.me.id() => {
                matches!(self.store().filed_envelope(eid), Ok(Some(_)))
            }
            Ok(_) => true,
        }
    }

    /// Origin check 4 (§11.3) for a Submission's attachments, which a
    /// device of `mailbox` uploaded with ChunkPut: each is complete here,
    /// pinned for that mailbox (so its other devices can fetch it after
    /// the Envelopes have left), with the chunk count and size the
    /// Submission states.
    fn check_attachments_held(
        &self,
        attachments: &[AttachmentInfo],
        mailbox: &MailboxId,
    ) -> Result<(), Refuse> {
        let node = self
            .node
            .get()
            .ok_or_else(|| Refuse(status::INTERNAL, "node not attached".into()))?;
        let internal = |e: mm_node::NodeError| Refuse(status::INTERNAL, e.to_string());
        for a in attachments {
            // One read, so a stale upload collected meanwhile is seen
            // as gone (status 20, upload again), never as held for
            // another mailbox (status 8, final).
            let (held, mine, uploading) = node.blob_view(&a.root, &mailbox.0).map_err(internal)?;
            match held {
                // This mailbox's upload, not finished yet.
                Some(_) if uploading && !mine => {
                    return Err(Refuse(
                        status::CHUNKS_MISSING,
                        "an attachment is not wholly uploaded yet".into(),
                    ));
                }
                // Held, but not uploaded from this mailbox: uploading again
                // would not help, so this is final.
                Some(_) if !mine => {
                    return Err(invalid("an attachment was not uploaded from this mailbox"));
                }
                Some(st) if st.complete() => {
                    if (st.count, st.chunk_size) != (a.count, a.chunk_size) {
                        return Err(invalid(
                            "an attachment's chunk count or size differs from what was uploaded",
                        ));
                    }
                }
                _ => {
                    return Err(Refuse(
                        status::CHUNKS_MISSING,
                        "an attachment is not wholly uploaded yet".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Ends the staging of a Submission's attachments, which
    /// [`Self::check_attachments_held`] found pinned for `mailbox`: from
    /// now on a message names them (§11.6 item 8).
    fn claim_attachments(
        &self,
        attachments: &[AttachmentInfo],
        mailbox: &MailboxId,
    ) -> Result<(), Refuse> {
        if attachments.is_empty() {
            return Ok(());
        }
        let node = self
            .node
            .get()
            .ok_or_else(|| Refuse(status::INTERNAL, "node not attached".into()))?;
        let roots: Vec<[u8; 32]> = attachments.iter().map(|a| a.root).collect();
        if node
            .claim_uploads(&roots, &mailbox.0)
            .map_err(|e| Refuse(status::INTERNAL, e.to_string()))?
        {
            Ok(())
        } else {
            Err(Refuse(
                status::CHUNKS_MISSING,
                "an attachment is not wholly uploaded yet".into(),
            ))
        }
    }

    /// ChunkPut (op 22): a device uploads a chunked object, a page of its
    /// manifest and pieces of its chunks at a time, resuming at byte
    /// offsets (design §11.6 items 4 and 5). The manifest is gathered
    /// apart until whole and checked against the root; only then does it
    /// reach the node's store. A chunk counts as held for the upload only
    /// once the mailbox sent its bytes itself, even when the node holds it
    /// already for another object (chunks are shared by id), and the
    /// object is pinned for the mailbox, so its devices may read it, only
    /// once every chunk came from it. Every answer says what is held, so a
    /// device that lost its link asks again with an empty request and
    /// goes on from there. An object held here that the mailbox neither
    /// pinned nor is uploading is answered as an unknown root: knowing a
    /// root, or chunk ids, gives no way in to someone else's file, nor
    /// tells what the node holds.
    ///
    /// Request `{0: root, 1: manifest page {0: start, 1: [chunk id]}
    /// (until the manifest is whole), 2: [{0: index, 1: offset, 2: data,
    /// 3: last}], 3: count, 4: chunk_size}`. The count and chunk size are
    /// the uploader's word: the root fixes the ids and their count, and
    /// the Submission that names the root must state the same (origin
    /// check 4). Answer `{0: bitmap of chunks held whole, 1: manifest ids
    /// held, 2: [{0: index, 1: bytes held}] of chunks begun, 3: complete}`.
    ///
    /// Until a message names it, an upload is staged (§11.6 item 8): what
    /// such uploads of the mailbox's devices take together is bounded by
    /// the node's `upload_quota`, and a chunk list or piece past it is
    /// refused with status 13 (an upload once begun has its room held, so
    /// it is never refused halfway); and an upload that has made no
    /// progress for `upload_grace` (no chunk list or piece taken) is
    /// collected, so the device uploads it again if it still wants it. A
    /// call that only asks what is held is no progress: devices that wait
    /// on each other's room would otherwise keep their halves for ever.
    fn chunk_put(&self, device: &Kid, body: &Value) -> Result<Value, Refuse> {
        let node = self
            .node
            .get()
            .ok_or_else(|| Refuse(status::INTERNAL, "node not attached".into()))?;
        let dev = self
            .store()
            .device(device)?
            .ok_or_else(|| Refuse(status::FORBIDDEN, "device not enrolled".into()))?;
        let root: [u8; 32] = proto::fixed_at(body, 0, "root")?;
        let object = mm_node::chunks::ChunkRef {
            root,
            count: proto::u64_at(body, 3, "chunk count")?,
            chunk_size: proto::u64_at(body, 4, "chunk size")?,
        };
        let refused = |e: mm_node::NodeError| match e {
            mm_node::NodeError::Item(e) => invalid(e),
            mm_node::NodeError::Store(e) if e.message().contains("does not match its root") => {
                invalid(e)
            }
            e => Refuse(status::INTERNAL, e.to_string()),
        };
        let page = match body.get(1).filter(|v| !matches!(v, Value::Null)) {
            Some(page) => Some((
                proto::u64_at(page, 0, "manifest start")?,
                proto::array_at(page, 1, "manifest ids")?
                    .iter()
                    .map(|v| {
                        v.as_bytes()
                            .and_then(|b| <[u8; 32]>::try_from(b).ok())
                            .ok_or(proto::WireError("manifest id"))
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            )),
            None => None,
        };
        if node.blob_state(&root).map_err(refused)?.is_some() {
            // An object held here that this mailbox did not upload
            // (another's upload, or one fetched for another mailbox) is
            // neither shown nor changed: the answer is the one for an
            // unknown root, so a probe learns nothing.
            if !node.blob_pinned(&root, &dev.mailbox.0).map_err(refused)?
                && !node
                    .blob_uploading(&root, &dev.mailbox.0)
                    .map_err(refused)?
            {
                return Ok(put_answer(&mm_node::BlobState::default()));
            }
        } else {
            // Not held yet: the chunk list is gathered here, apart from the
            // node's store, and goes there only whole and checked against
            // the root. Until then the answer says how much of the list is
            // here and nothing of any chunk.
            let Some(ids) = self.gather_upload(node, &dev.mailbox, &object, page)? else {
                let have = lock(&self.uploads)
                    .get(&(dev.mailbox, root))
                    .map_or(0, |u| u.ids.len() as u64);
                return Ok(put_answer(&mm_node::BlobState {
                    manifest_have: have,
                    count: object.count,
                    chunk_size: object.chunk_size,
                    ..mm_node::BlobState::default()
                }));
            };
            if mm_node::chunks::merkle_root(&ids) != root {
                return Err(invalid("the upload's chunk list does not match its root"));
            }
            // This mailbox's upload, staged, and pinned for it once it has
            // sent every chunk's bytes. Taken before the list goes in, and
            // checked against the quota in the same step, so another device
            // of the mailbox that began meanwhile is counted.
            if !node
                .begin_upload(&object, &dev.mailbox.0)
                .map_err(refused)?
            {
                return Err(over_quota());
            }
            // The node may hold pages of this root's list for the same
            // count already, from a fetch whose item stated it (kept aside
            // while another count was fetched, design §11.6 item 4): a
            // page at 0 is then ignored. The list is checked, so it goes
            // on where those pages end; if they were wrong, the root check
            // discards them, and the whole list goes in on its own. A fetch
            // may add or discard pages between two calls, so a few tries.
            let mut info = node.put_manifest_page(&object, 0, &ids).map_err(refused)?;
            for _ in 0..3 {
                if info.complete {
                    break;
                }
                let rest = ids.get(info.have as usize..).unwrap_or_default();
                info = match node.put_manifest_page(&object, info.have, rest) {
                    Err(mm_node::NodeError::Store(e))
                        if e.message().contains("does not match its root") =>
                    {
                        node.put_manifest_page(&object, 0, &ids).map_err(refused)?
                    }
                    r => r.map_err(refused)?,
                };
            }
            if !info.complete {
                return Err(Refuse(
                    status::INTERNAL,
                    "the upload's chunk list was not kept".into(),
                ));
            }
        }
        let mailbox = &dev.mailbox.0;
        let pinned = node.blob_pinned(&root, mailbox).map_err(refused)?;
        if let Some(pieces) = body.get(2).and_then(Value::as_array) {
            for p in pieces {
                let index = proto::u64_at(p, 0, "piece index")?;
                let offset = proto::u64_at(p, 1, "piece offset")?;
                let data = proto::bytes_at(p, 2, "piece data")?;
                let last = p.get(3).and_then(Value::as_bool).unwrap_or(false);
                if pinned {
                    node.put_piece(&root, index, offset, &data, last)
                        .map_err(refused)?;
                } else if node
                    .put_owned_piece(&root, index, offset, &data, last, mailbox)
                    .map_err(refused)?
                    == mm_node::store::OwnedPiece::OverQuota
                {
                    return Err(over_quota());
                }
            }
        }
        let st = if pinned || node.finish_upload(&root, mailbox).map_err(refused)? {
            node.blob_state(&root)
        } else {
            node.owned_blob_state(&root, mailbox)
        }
        .map_err(refused)?
        .unwrap_or_default();
        Ok(put_answer(&st))
    }

    /// Adds a page of a device upload's chunk list (see
    /// [`Self::chunk_put`]): taken where the list held so far ends, and
    /// ignored elsewhere, as the node does. Returns the whole list once
    /// it has `object.count` ids, and forgets it here then. A mailbox has
    /// at most [`MAX_UPLOADS_PER_MAILBOX`] lists under way; a new one
    /// past that drops its oldest.
    fn gather_upload(
        &self,
        node: &NodeHandle,
        mailbox: &MailboxId,
        object: &mm_node::chunks::ChunkRef,
        page: Option<(u64, Vec<[u8; 32]>)>,
    ) -> Result<Option<Vec<[u8; 32]>>, Refuse> {
        let Some((start, ids)) = page else {
            return Ok(None);
        };
        node.check_chunking(object).map_err(|e| match e {
            mm_node::NodeError::Item(e) => invalid(e),
            e => Refuse(status::INTERNAL, e.to_string()),
        })?;
        let internal = |e: mm_node::NodeError| Refuse(status::INTERNAL, e.to_string());
        // A new upload's chunk list is refused before it is gathered when
        // the room the upload may need is not left in the mailbox's quota:
        // the device learns at once, and sends nothing more.
        if !node
            .upload_staged(&object.root, &mailbox.0)
            .map_err(internal)?
            && !node.upload_fits(object, &mailbox.0).map_err(internal)?
        {
            lock(&self.uploads).remove(&(*mailbox, object.root));
            return Err(over_quota());
        }
        let key = (*mailbox, object.root);
        let mut uploads = lock(&self.uploads);
        let next = uploads.values().map(|u| u.order + 1).max().unwrap_or(0);
        let up = uploads.entry(key).or_insert_with(|| PendingUpload {
            count: object.count,
            chunk_size: object.chunk_size,
            ids: Vec::new(),
            order: next,
        });
        if (up.count, up.chunk_size) != (object.count, object.chunk_size) {
            // Begun again with another chunking: the list starts over.
            *up = PendingUpload {
                count: object.count,
                chunk_size: object.chunk_size,
                ids: Vec::new(),
                order: next,
            };
        }
        if start == up.ids.len() as u64 {
            let room = (up.count - start) as usize;
            up.ids.extend(ids.into_iter().take(room));
        }
        if up.ids.len() as u64 >= up.count {
            return Ok(uploads.remove(&key).map(|u| u.ids));
        }
        let mine: Vec<([u8; 32], u64)> = uploads
            .iter()
            .filter(|((mb, _), _)| mb == mailbox)
            .map(|((_, r), u)| (*r, u.order))
            .collect();
        if mine.len() > MAX_UPLOADS_PER_MAILBOX
            && let Some((oldest, _)) = mine
                .iter()
                .filter(|(r, _)| *r != object.root)
                .min_by_key(|(_, t)| *t)
        {
            uploads.remove(&(*mailbox, *oldest));
        }
        Ok(None)
    }

    /// Stores a Submission's destination list as a chunked blob, for the
    /// sent copy (§12.1 kind 6), kept for the sender's mailbox, whose
    /// devices fetch it.
    fn put_dests(&self, dests: &[SubmissionDest], sender: &MailboxId) -> Result<BlobRef, Refuse> {
        let node = self
            .node
            .get()
            .ok_or_else(|| Refuse(status::INTERNAL, "node not attached".into()))?;
        let bytes = mm_core::cbor::encode(&SubmissionDest::list_value(dests));
        let internal = |e: mm_node::NodeError| Refuse(status::INTERNAL, e.to_string());
        let r = node.put_blob(&bytes).map_err(internal)?;
        node.pin_blob(&r.root, &sender.0).map_err(internal)?;
        Ok(BlobRef {
            root: r.root,
            count: r.count,
            total: bytes.len() as u64,
        })
    }

    /// Hands items to the node to route (or file, if addressed here).
    /// Every item is tried; the first failure is returned.
    fn queue(&self, items: &[Vec<u8>]) -> Result<(), Refuse> {
        #[cfg(test)]
        if !items.is_empty() && tests::take(&self.faults.queue) {
            return Err(Refuse(status::INTERNAL, "injected queue failure".into()));
        }
        let Some(node) = self.node.get() else {
            return Err(Refuse(status::INTERNAL, "node not attached".into()));
        };
        let mut first = Ok(());
        for item in items {
            if let Err(e) = node.submit_local(item) {
                tracing::warn!(node = %self.me.name, "cannot queue an item: {e}");
                if first.is_ok() {
                    first = Err(Refuse(
                        status::INTERNAL,
                        format!("cannot queue an item: {e}"),
                    ));
                }
            }
        }
        first
    }

    /// Sends receipt items to `origin` in ReceiptEnvelopes, or files them
    /// here when this node is the origin.
    fn send_receipts(
        &self,
        origin: &NodeId,
        ttl: u64,
        items: Vec<ReceiptItem>,
    ) -> Result<(), Refuse> {
        #[cfg(test)]
        if tests::take(&self.faults.send_receipts) {
            return Err(Refuse(
                status::NOT_FOUND,
                "no release key for that node".into(),
            ));
        }
        if *origin == self.me.id() {
            return self.file_receipt_items(&items);
        }
        let envelopes = self.receipt_envelopes(origin, ttl, &items, None, self.tick()?)?;
        self.queue(
            &envelopes
                .iter()
                .map(SignedObject::to_bytes)
                .collect::<Vec<_>>(),
        )
    }

    /// ReceiptEnvelopes to `dest` carrying `items`, at most 32 each, sealed
    /// and padded to `dest`'s release key (§11.7). `accepts` (key 22) names
    /// the Envelope whose acceptance they carry; only the first names it,
    /// since any one that names it ends the origin's re-offers, and the
    /// first is the one handed back after the others are queued.
    fn receipt_envelopes(
        &self,
        dest: &NodeId,
        ttl: u64,
        items: &[ReceiptItem],
        accepts: Option<Oid>,
        hlc: u64,
    ) -> Result<Vec<SignedObject>, Refuse> {
        let (epoch, pk) = self
            .release_keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(dest)
            .cloned()
            .ok_or_else(|| Refuse(status::NOT_FOUND, "no release key for that node".into()))?;
        items
            .chunks(mm_core::types::receipts::MAX_RECEIPT_ITEMS)
            .enumerate()
            .map(|(i, batch)| {
                let sealed = cnode::seal_receipt_items(
                    &mut mm_crypto::OsRng,
                    &self.me.mesh,
                    dest,
                    epoch,
                    &pk,
                    batch,
                    &self.limits,
                )
                .map_err(|e| Refuse(status::INTERNAL, e.to_string()))?;
                self.sign(
                    hlc,
                    ReceiptEnvelope {
                        dest: *dest,
                        ttl,
                        release_epoch: epoch,
                        suite: 1,
                        sealed,
                        accepts: accepts.filter(|_| i == 0),
                    },
                )
            })
            .collect()
    }

    // ----- destination (design §11.4) -----

    /// Files an Envelope addressed here. Returns the ReceiptEnvelope to
    /// route back to its origin (`None` when the origin is this node, whose
    /// sender's log gets the acceptances directly, or when the Envelope can
    /// never be filed); a list of more than 32 entries needs more than one,
    /// and the others are queued. Idempotent: an Envelope filed before gets
    /// its stored ReceiptEnvelopes again, byte for byte. A failure that may
    /// pass (a store error, mesh time not settled) is returned, so the node
    /// keeps the acceptance owed and hands the Envelope over again.
    fn file_envelope(&self, eid: &ItemId, bytes: &[u8]) -> Result<Option<Vec<u8>>, Refuse> {
        self.try_file_envelope(&Oid(eid.0), bytes)
            .or_else(|Refuse(code, why)| {
                tracing::warn!(node = %self.me.name, code, "filing failed: {why}");
                // No origin re-offers mail this node originated: keep it
                // to file again on the next Pull.
                let mine = SignedObject::decode(bytes, &self.limits)
                    .and_then(|o| o.header(&self.limits))
                    .is_ok_and(|h| h.signer == self.me.id());
                if mine {
                    self.keep_pending(&[bytes.to_vec()]);
                }
                owed_unless_invalid(Refuse(code, why)).map(|()| None)
            })
    }

    fn try_file_envelope(&self, eid: &Oid, bytes: &[u8]) -> Result<Option<Vec<u8>>, Refuse> {
        #[cfg(test)]
        if tests::take(&self.faults.file_envelope) {
            return Err(Refuse(status::INTERNAL, "injected filing failure".into()));
        }
        let obj = SignedObject::decode(bytes, &self.limits).map_err(invalid)?;
        let origin = obj.header(&self.limits).map_err(invalid)?.signer;
        // Bound first, so the store is not held while the node queues: the
        // node calls in here holding its own store (lock order: node store,
        // then this one).
        let stored = self.store().filed_envelope(eid)?;
        if let Some(stored) = stored {
            return self.filed_before(&origin, &stored);
        }
        let origin_key = if origin == self.me.id() {
            self.me.signing.public_key()
        } else {
            self.trust
                .node_key(&origin)
                .ok_or_else(|| invalid("origin not allied"))?
        };
        let env = sig::verify::<Envelope>(&obj, &origin_key, &self.me.mesh, &self.limits)
            .map_err(invalid)?;
        let e = env.body();
        let env_hlc = env.header().hlc;
        let mut items = Vec::new();
        let mut escrows = Vec::new();
        let mut entries = Vec::new();
        let hlc = self.tick()?;
        // §11.4 step 2: open the list, then check its wrap commitment;
        // either failing files nothing and signs one Bounce.
        let opened = if e.release_epoch == self.me.release_epoch {
            cnode::open_recipient_list(
                &self.me.release,
                &self.me.mesh,
                &self.me.id(),
                &e.msg_id,
                e.release_epoch,
                &e.rcpts_sealed,
                &self.limits,
            )
            .map_err(|_| cnode::ListBounce::CannotOpen.reason())
            .and_then(|list| {
                cnode::check_wraps(&list, &e.wraps)
                    .map(|filings| (list, filings))
                    .map_err(cnode::ListBounce::reason)
            })
        } else {
            Err(3)
        };
        self.before_store();
        {
            let mut st = self.store();
            let tx = st.tx()?;
            // The same Envelope may have been filed since the check above
            // (the node and a restart's pass can both hand it here): the
            // stored filing wins, so no Bounce is signed twice.
            if let Some(stored) = store::filed_envelope(&tx, eid)? {
                drop(tx);
                drop(st);
                return self.filed_before(&origin, &stored);
            }
            match opened {
                Err(reason) => {
                    let b = self.sign(
                        hlc,
                        Bounce {
                            msg_id: e.msg_id,
                            eid: *eid,
                            mailbox: None,
                            reason,
                            detail: Default::default(),
                        },
                    )?;
                    items.push(ReceiptItem {
                        msg_id: e.msg_id,
                        kind: ReceiptItemKind::Bounce,
                        data: b.to_bytes(),
                        stamp: None,
                        mailbox: None,
                    });
                }
                Ok((list, filings)) => {
                    for (entry, filing) in list.iter().zip(filings) {
                        if !self.accounts.contains_key(&entry.mailbox) {
                            let b = self.sign(
                                hlc,
                                Bounce {
                                    msg_id: e.msg_id,
                                    eid: *eid,
                                    mailbox: Some(entry.mailbox),
                                    reason: 2,
                                    detail: Default::default(),
                                },
                            )?;
                            items.push(ReceiptItem {
                                msg_id: e.msg_id,
                                kind: ReceiptItemKind::Bounce,
                                data: b.to_bytes(),
                                stamp: None,
                                mailbox: Some(entry.mailbox),
                            });
                            continue;
                        }
                        if store::has_escrow(&tx, &e.msg_id, &entry.mailbox)? {
                            continue;
                        }
                        // The acceptance run's swapped-K2 case: a node
                        // framing the sender files a K2 of its own.
                        #[cfg(feature = "fault-hooks")]
                        let swapped =
                            crate::cheats::take_swap_k2(&self.me.id(), &e.msg_id, &entry.mailbox)
                                .then(|| {
                                    let mut x = entry.clone();
                                    x.k2 = crate::cheats::SWAPPED;
                                    x
                                });
                        #[cfg(feature = "fault-hooks")]
                        let (entry, filing) = match &swapped {
                            Some(x) => (x, cnode::file_entry(x).map_err(invalid)?),
                            None => (entry, filing),
                        };
                        let seq = store::next_seq(&tx, &entry.mailbox)?;
                        let accept = self.sign(
                            hlc,
                            AcceptReceipt {
                                eid: *eid,
                                msg_id: e.msg_id,
                                mailbox: entry.mailbox,
                                wrap_hash: filing.wrap_hash,
                                origin,
                                envelope_hlc: env_hlc,
                                mailbox_seq: seq,
                            },
                        )?;
                        let incoming = IncomingMail {
                            accept: accept.clone(),
                            body_salt: e.body_salt,
                            key_commit: e.key_commit,
                            sealed_body: e.body.clone(),
                            mek: entry.mek,
                            enc1: entry.enc1.clone(),
                            ct1: entry.ct1.clone(),
                            kw: entry.kw,
                            attachments: e.attachments.clone(),
                            k3_required: filing.h3.is_some(),
                            origin,
                            h2: filing.h2,
                            h3: filing.h3,
                        };
                        let filed = store::append(
                            &tx,
                            &[NewEntry {
                                mailbox: entry.mailbox,
                                kind: kind::INCOMING,
                                body: mm_core::cbor::encode(&incoming.to_value()),
                                dedup: incoming_dedup(&e.msg_id),
                            }],
                            hlc,
                        )?;
                        // The AcceptReceipt names the seq the mail is filed
                        // at. An entry already filed under its dedup key
                        // would leave it naming no mail: file nothing then.
                        if filed != [seq] {
                            return Err(Refuse(
                                status::INTERNAL,
                                "incoming mail not filed at its accepted seq".into(),
                            ));
                        }
                        let row = EscrowRow {
                            eid: *eid,
                            accept_oid: accept.oid(),
                            wrap_hash: filing.wrap_hash,
                            k2: zeroize::Zeroizing::new(entry.k2),
                            k3: entry.k3.map(zeroize::Zeroizing::new),
                            origin,
                        };
                        store::put_escrow(&tx, &e.msg_id, &entry.mailbox, &row)?;
                        escrows.push(entry.mailbox);
                        items.push(ReceiptItem {
                            msg_id: e.msg_id,
                            kind: ReceiptItemKind::Statement,
                            data: accept.to_bytes(),
                            stamp: None,
                            mailbox: Some(entry.mailbox),
                        });
                        entries.push(entry.mailbox);
                    }
                }
            }
            // The attachments' chunks are here (the node files an item
            // only once they are): keep them for each mailbox the message
            // was filed in, whose devices fetch them from here (§11.6
            // item 6).
            if !entries.is_empty() && !e.attachments.is_empty() {
                let node = self
                    .node
                    .get()
                    .ok_or_else(|| Refuse(status::INTERNAL, "node not attached".into()))?;
                // Best effort: the node has filed the item already, so a
                // failure here is logged rather than undoing the filing.
                for mb in &entries {
                    for a in &e.attachments {
                        if let Err(why) = node.pin_blob(&a.root, &mb.0) {
                            tracing::warn!("keeping an attachment for a mailbox: {why}");
                        }
                    }
                }
            }
            if origin == self.me.id() {
                // The sender's log gets the acceptances in the filing's
                // own transaction: a repeat of a filed Envelope returns
                // early, so acceptances filed after the commit would be
                // lost to a crash or a failure in between.
                let filed = self.receipt_entries(&tx, &items)?;
                if !filed.is_empty() {
                    store::append(&tx, &filed, hlc)?;
                }
                store::put_filed_envelope(&tx, eid, &[])?;
                tx.commit()?;
                drop(st);
                let mut stats = lock(&self.stats);
                stats.envelopes_filed += 1;
                stats.receipts_filed += filed.len() as u64;
                return Ok(None);
            }
            let envelopes: Vec<Vec<u8>> = self
                .receipt_envelopes(&origin, e.ttl, &items, Some(*eid), hlc)?
                .iter()
                .map(SignedObject::to_bytes)
                .collect();
            store::put_filed_envelope(&tx, eid, &join_stored(&envelopes))?;
            tx.commit()?;
            drop(st);
            lock(&self.stats).envelopes_filed += 1;
            self.hand_back(envelopes)
        }
    }

    /// The answer for an Envelope filed before: its stored ReceiptEnvelopes
    /// again (none when this node is its origin).
    fn filed_before(&self, origin: &NodeId, stored: &[u8]) -> Result<Option<Vec<u8>>, Refuse> {
        if *origin == self.me.id() {
            return Ok(None);
        }
        self.hand_back(split_stored(stored))
    }

    /// The first ReceiptEnvelope to hand back to the node; any others are
    /// queued.
    fn hand_back(&self, mut envelopes: Vec<Vec<u8>>) -> Result<Option<Vec<u8>>, Refuse> {
        if envelopes.is_empty() {
            return Ok(None);
        }
        let first = envelopes.remove(0);
        // The others are queued first, and the first goes back only if
        // they all were: it names the Envelope in `accepts`, so once it is
        // routed the origin stops offering the Envelope, and nothing would
        // prompt this node to queue the others again. On a failure none
        // goes back: the node keeps the acceptance owed and hands the
        // Envelope over again (as does an origin's re-offer), and the
        // repeat hands back the stored copies again.
        if !envelopes.is_empty()
            && let Err(Refuse(code, why)) = self.queue(&envelopes)
        {
            tracing::warn!(node = %self.me.name, "acceptance held back: {why}");
            return Err(Refuse(code, why));
        }
        Ok(Some(first))
    }

    /// Files the items of a ReceiptEnvelope addressed here (this node is
    /// the messages' origin) into their senders' logs. The node checked
    /// its signature when it parsed it; here its items are opened with
    /// this node's release key (§11.7). Statements a node signs must be
    /// signed by the ReceiptEnvelope's signer; a device's statements are
    /// checked by the sender's devices, which hold the keys.
    ///
    /// A failure that may pass (a store error, mesh time not settled) is
    /// returned, so the node keeps the ReceiptEnvelope and hands it over
    /// again; one that can never be filed is logged and dropped.
    fn file_receipts(&self, bytes: &[u8]) -> Result<(), Refuse> {
        self.open_receipts(bytes)
            .and_then(|items| self.file_receipt_items(&items))
            .or_else(|Refuse(code, why)| {
                tracing::warn!(node = %self.me.name, code, "receipts not filed: {why}");
                owed_unless_invalid(Refuse(code, why))
            })
    }

    fn open_receipts(&self, bytes: &[u8]) -> Result<Vec<ReceiptItem>, Refuse> {
        let obj = SignedObject::decode(bytes, &self.limits).map_err(invalid)?;
        let signer = obj.header(&self.limits).map_err(invalid)?.signer;
        let re = obj
            .parse::<ReceiptEnvelope>(&self.limits)
            .map_err(invalid)?;
        let r = re.body;
        if r.dest != self.me.id() || r.release_epoch != self.me.release_epoch {
            return Err(invalid("not sealed to this node's release key"));
        }
        let items = cnode::open_receipt_items(
            &self.me.release,
            &self.me.mesh,
            &self.me.id(),
            r.release_epoch,
            &r.sealed,
            &self.limits,
        )
        .map_err(invalid)?;
        let signer_key = if signer == self.me.id() {
            Some(self.me.signing.public_key())
        } else {
            self.trust.node_key(&signer)
        };
        let Some(signer_key) = signer_key else {
            return Err(invalid("ReceiptEnvelope signer not allied"));
        };
        Ok(items
            .into_iter()
            .filter(|item| {
                item.kind == ReceiptItemKind::ReadCapsule
                    || node_statement_ok(&item.data, &signer_key, &self.me.mesh, &self.limits)
            })
            .collect())
    }

    /// Design §10.5: this node, the origin of Envelope `eid`, saw its copy
    /// expire with no acceptance. It signs a Bounce with reason 1 (TTL
    /// expired), keeps it, and files it in its sender's log, where the
    /// sender's devices read it like any other Bounce. Asked again (the
    /// node's expiry rolled back, or it crashed), it files the Bounce it
    /// kept, so the sender gets exactly one. Returns the sender's mailbox,
    /// the Bounce's oid and bytes; `None` when the Envelope is not one this
    /// node signed for its own users, or cannot be read.
    ///
    /// The node calls this holding its own store, which is the lock order
    /// everywhere: node store, then this core's store.
    pub fn ttl_bounce(&self, eid: &Oid, bytes: &[u8]) -> Option<([u8; 16], Oid, Vec<u8>)> {
        let obj = SignedObject::decode(bytes, &self.limits).ok()?;
        // Only an Envelope this node signed itself: its own user's copy.
        let key = self.me.signing.public_key();
        let env = sig::verify::<Envelope>(&obj, &key, &self.me.mesh, &self.limits).ok()?;
        let env = env.body();
        let (sender, _) = self.store().origin_of(&env.msg_id).ok()??;
        let kept = self.store().ttl_bounce(eid).ok()?;
        let data = match kept {
            Some(data) => data,
            None => {
                // The expiry sweep drops the item after this, so it cannot
                // wait for mesh time to settle (row 48).
                let b = self
                    .sign(
                        self.tick_now().ok()?,
                        Bounce {
                            msg_id: env.msg_id,
                            eid: *eid,
                            mailbox: None,
                            reason: 1,
                            detail: Default::default(),
                        },
                    )
                    .ok()?;
                self.store().keep_ttl_bounce(eid, &b.to_bytes()).ok()?
            }
        };
        let b = SignedObject::decode(&data, &self.limits).ok()?;
        self.file_receipt_items_by(
            &[ReceiptItem {
                msg_id: env.msg_id,
                kind: ReceiptItemKind::Bounce,
                data: data.clone(),
                stamp: None,
                mailbox: None,
            }],
            Self::tick_now,
        )
        .ok()?;
        Some((sender.0, b.oid(), data))
    }

    fn file_receipt_items(&self, items: &[ReceiptItem]) -> Result<(), Refuse> {
        self.file_receipt_items_by(items, Self::tick)
    }

    /// As [`Self::file_receipt_items`], with the log's hlc from `tick`.
    fn file_receipt_items_by(
        &self,
        items: &[ReceiptItem],
        tick: fn(&Self) -> Result<u64, Refuse>,
    ) -> Result<(), Refuse> {
        let mut st = self.store();
        let tx = st.tx()?;
        let new = self.receipt_entries(&tx, items)?;
        if !new.is_empty() {
            let hlc = tick(self)?;
            store::append(&tx, &new, hlc)?;
            tx.commit()?;
            lock(&self.stats).receipts_filed += new.len() as u64;
        }
        Ok(())
    }

    /// The log entries that file `items` in their senders' logs (items for
    /// messages that did not start here are skipped).
    fn receipt_entries(
        &self,
        conn: &Connection,
        items: &[ReceiptItem],
    ) -> Result<Vec<NewEntry>, Refuse> {
        #[cfg(test)]
        if tests::take(&self.faults.receipt_entries) {
            return Err(Refuse(status::INTERNAL, "injected receipt failure".into()));
        }
        let mut new = Vec::new();
        for item in items {
            let Some((sender, _)) = store::origin_of(conn, &item.msg_id)? else {
                continue;
            };
            let stamp = item.stamp.as_ref().map(SignedObject::to_bytes);
            match item.kind {
                ReceiptItemKind::Statement | ReceiptItemKind::Bounce => {
                    let oid = SignedObject::decode(&item.data, &self.limits)
                        .map_err(invalid)?
                        .oid();
                    new.push(NewEntry {
                        mailbox: sender,
                        kind: kind::STATEMENT,
                        body: proto::statement_body(&item.data, stamp.as_deref()),
                        dedup: oid.0.to_vec(),
                    });
                }
                ReceiptItemKind::ReadCapsule => {
                    let Some(stamp) = stamp else { continue };
                    new.push(NewEntry {
                        mailbox: sender,
                        kind: kind::READ_CAPSULE,
                        body: proto::capsule_body(&item.msg_id, &item.data, &stamp),
                        dedup: creceipt::digest(&item.data).to_vec(),
                    });
                }
            }
        }
        Ok(new)
    }

    // ----- release (design §11.4) -----

    fn release(&self, device: &Kid, body: &Value) -> Result<Value, Refuse> {
        let dev = self
            .store()
            .device(device)?
            .ok_or_else(|| Refuse(status::FORBIDDEN, "device not enrolled".into()))?;
        let cert = SignedObject::decode(&dev.cert, &self.limits).map_err(invalid)?;
        let device_pk =
            crate::devauth::device_key(&cert, &self.limits).ok_or_else(|| invalid("cert"))?;
        let account = self
            .accounts
            .get(&dev.mailbox)
            .ok_or_else(|| Refuse(status::FORBIDDEN, "no such account here".into()))?;
        let mut out = Vec::new();
        for d in proto::array_at(body, 0, "delivery receipts")? {
            let bytes = d.as_bytes().ok_or(proto::WireError("delivery receipt"))?;
            let (msg_id, result) = match self.release_one(device, &dev, &device_pk, account, bytes)
            {
                Ok((m, g)) => (m, Ok(g)),
                Err((m, Refuse(code, why))) => {
                    tracing::debug!(node = %self.me.name, code, "release refused: {why}");
                    (m, Err(code))
                }
            };
            out.push(Value::map([
                (0, Value::bytes(msg_id.0)),
                (
                    1,
                    result
                        .as_ref()
                        .map_or(Value::Null, |g| Value::bytes(g.clone())),
                ),
                (
                    2,
                    Value::Uint(*result.as_ref().err().unwrap_or(&status::OK)),
                ),
            ]));
        }
        Ok(Value::map([(0, Value::Array(out))]))
    }

    fn release_one(
        &self,
        device: &Kid,
        dev: &DeviceRow,
        device_pk: &PublicKey,
        account: &Account,
        bytes: &[u8],
    ) -> Result<(MessageId, Vec<u8>), (MessageId, Refuse)> {
        let none = MessageId([0; 32]);
        let obj = SignedObject::decode(bytes, &self.limits).map_err(|e| (none, invalid(e)))?;
        let delivery = sig::verify::<DeliveryReceipt>(&obj, device_pk, &self.me.mesh, &self.limits)
            .map_err(|e| (none, Refuse(status::INVALID_SIGNATURE, e.to_string())))?;
        let d = delivery.body();
        let m = d.msg_id;
        if d.mailbox != dev.mailbox {
            return Err((
                m,
                Refuse(status::FORBIDDEN, "not this device's mailbox".into()),
            ));
        }
        let cached = self
            .store()
            .release(&m, &d.mailbox, device, Which::K2 as u8)
            .map_err(|e| (m, e.into()))?;
        let key = (m, d.mailbox, *device, Which::K2 as u8);
        if let Some(g) = cached {
            // A repeat: the device did not get the grant, or the receipts
            // may not have been queued before a failure or a crash. Send
            // them again; the origin files each once.
            self.resend_release_receipts(&key, d, &obj, &g)
                .map_err(|e| (m, e))?;
            return Ok((m, g.grant));
        }
        let row = self
            .store()
            .escrow(&m, &d.mailbox)
            .map_err(|e| (m, e.into()))?
            .ok_or((m, Refuse(status::NOT_FOUND, "nothing escrowed".into())))?;
        if row.accept_oid != d.accept || row.wrap_hash != d.wrap_hash {
            return Err((m, invalid("receipt does not match the filing")));
        }
        self.before_store();
        // The first release, in one transaction under the store's lock: the
        // certificate is chosen from those stored when it starts, at the
        // `hlc` its ReleaseReceipt carries, and kept with the grant (design
        // §11.4, "Which certificate a release uses", v1.4 rows 30 and 31).
        // A PublishKeys that stores a renewal waits for the lock, so it
        // lands wholly before this release or wholly after it.
        let (grant_bytes, to_origin) = {
            let mut st = self.store();
            let tx = st.tx().map_err(|e| (m, e.into()))?;
            // A release of the same delivery from another session may have
            // been stored since the check above: the stored grant wins, and
            // this call answers as a repeat does. It sends the stored
            // receipts too, since the other call's send may yet fail while
            // this answer reaches the device.
            if let Some(g) = store::release(&tx, &m, &d.mailbox, device, Which::K2 as u8)
                .map_err(|e| (m, e.into()))?
            {
                drop(tx);
                drop(st);
                self.resend_release_receipts(&key, d, &obj, &g)
                    .map_err(|e| (m, e))?;
                return Ok((m, g.grant));
            }
            let held = store::device_certs(&tx, device).map_err(|e| (m, e.into()))?;
            let hlc = self.tick().map_err(|e| (m, e))?;
            let cert = self
                .choose_cert(account, device_pk, &held, hlc, delivery.header().hlc)
                .ok_or((
                    m,
                    Refuse(
                        status::EXPIRED,
                        "no certificate of this device is valid now".into(),
                    ),
                ))?;
            self.during_release();
            let release = cnode::release_grant(&row.k2, Which::K2, d, device, &cert, &self.me.mesh)
                .map_err(|e| (m, Refuse(status::INTERNAL, e.to_string())))?;
            let rr = cnode::release_receipt(obj.oid(), d, *device, Which::K2, &release);
            let rr = self.sign(hlc, rr).map_err(|e| (m, e))?;
            // The acceptance run's cheating home node: the device gets a
            // wrong K2, under a ReleaseReceipt that matches it, and the
            // origin gets that receipt or (two releases) the correct one.
            #[cfg(feature = "fault-hooks")]
            let (release, rr, to_origin) =
                match crate::cheats::take_release(&self.me.id(), &m, &d.mailbox) {
                    None => (release, rr.clone(), rr),
                    Some(cheat) => {
                        let wrong = cnode::release_grant(
                            &crate::cheats::JUNK,
                            Which::K2,
                            d,
                            device,
                            &cert,
                            &self.me.mesh,
                        )
                        .map_err(|e| (m, Refuse(status::INTERNAL, e.to_string())))?;
                        let wrong_rr =
                            cnode::release_receipt(obj.oid(), d, *device, Which::K2, &wrong);
                        let wrong_rr = self.sign(hlc, wrong_rr).map_err(|e| (m, e))?;
                        let to_origin = match cheat {
                            crate::cheats::ReleaseCheat::WrongK2 => wrong_rr.clone(),
                            crate::cheats::ReleaseCheat::TwoReleases => rr,
                        };
                        (wrong, wrong_rr, to_origin)
                    }
                };
            #[cfg(not(feature = "fault-hooks"))]
            let to_origin = rr.clone();
            let grant = Grant {
                msg_id: m,
                mailbox: d.mailbox,
                which: Which::K2,
                enc: release.grant.enc.clone(),
                ct: release.grant.ct.clone(),
                release: rr.clone(),
            };
            let grant_bytes = mm_core::cbor::encode(&grant.to_value());
            // The DeliveryReceipt is kept with the grant: a repeat sends
            // this one to the origin, whatever bytes the repeat carries, and
            // the K3 grant reuses its nonce (§11.5 step 2).
            store::put_release(
                &tx,
                &m,
                &d.mailbox,
                device,
                Which::K2 as u8,
                &grant_bytes,
                &obj.to_bytes(),
            )
            .map_err(|e| (m, e.into()))?;
            // Marked as unsent in the same transaction: a crash before the
            // send below leaves the mark, and the retry sends them.
            store::put_release_send(&tx, &key).map_err(|e| (m, e.into()))?;
            tx.commit().map_err(|e| (m, e.into()))?;
            (grant_bytes, to_origin)
        };
        lock(&self.stats).releases += 1;
        #[cfg(test)]
        if tests::take(&self.faults.stop_after_release) {
            return Err((m, Refuse(status::INTERNAL, "injected stop".into())));
        }
        // Once the grant is stored, the device gets it whatever becomes of
        // this send (§11.4: flush, answer, then send): a failure here is
        // the node's to retry, not the device's, and must not read to the
        // device as a refusal of its mail.
        let item = |data: Vec<u8>| ReceiptItem {
            msg_id: m,
            kind: ReceiptItemKind::Statement,
            data,
            stamp: None,
            mailbox: Some(d.mailbox),
        };
        self.send_release(
            &key,
            &row.origin,
            vec![item(obj.to_bytes()), item(to_origin.to_bytes())],
        );
        Ok((m, grant_bytes))
    }

    /// Checks a DeviceCert held for one of `account`'s devices: signed by
    /// the account's identity key, for its mailbox. Validity in time is the
    /// caller's to judge.
    fn held_cert(&self, account: &Account, bytes: &[u8]) -> Option<Verified<DeviceCert>> {
        let uik = PublicKey::from_bytes(&account.uik_pk).ok()?;
        let obj = SignedObject::decode(bytes, &self.limits).ok()?;
        let cert = sig::verify::<DeviceCert>(&obj, &uik, &self.me.mesh, &self.limits).ok()?;
        (cert.body().mailbox == account.mailbox).then_some(cert)
    }

    /// The certificate a first release seals to (design §11.4, "Which
    /// certificate a release uses", v1.4 row 30): of the DeviceCerts held
    /// for the device that carry the key that signed the DeliveryReceipt,
    /// are signed by its account's identity key, are of a suite this node
    /// can seal to, and are valid at the ReleaseReceipt's `hlc` (with no
    /// tolerance if any is, else within `cert_skew_tolerance`, §13.3), the
    /// newest: greatest header `hlc`, then `not_before`, then `oid`. A node
    /// that is not allied now keeps to certificates also valid at the
    /// DeliveryReceipt's `hlc` (row 18).
    ///
    /// Not judged here, for want of the records: revocations of the device
    /// key or the identity key (this node keeps none yet), a previous
    /// identity key within `uik_overlap` (an account holds one), and the
    /// Charter's suite list (suite 1 is the only one built).
    fn choose_cert(
        &self,
        account: &Account,
        device_pk: &PublicKey,
        held: &[Vec<u8>],
        release_hlc: u64,
        delivery_hlc: u64,
    ) -> Option<Verified<DeviceCert>> {
        let allied = self.trust.node_key(&self.me.id()).is_some();
        let certs: Vec<Verified<DeviceCert>> = held
            .iter()
            .filter_map(|b| self.held_cert(account, b))
            .filter(|c| {
                let b = c.body();
                b.device_pk == device_pk.to_bytes()
                    && mm_crypto::Suite::from_code(b.suite)
                        .and_then(mm_crypto::Suite::require_usable)
                        .is_ok()
                    && mm_crypto::kem::AnyKemPublicKey::from_suite_bytes(b.suite, &b.kem_pk).is_ok()
            })
            .collect();
        let at = hlc::ms(release_hlc);
        let delivered = (!allied).then_some(hlc::ms(delivery_hlc));
        newest_valid(certs, at, delivered, CERT_SKEW_TOLERANCE_MS)
    }

    // ----- certified read (design §11.5 step 2) -----

    /// OpenRelease (op 25): a status-2 ReadReceipt in, the K3 grant out,
    /// sealed to the certificate chosen at the delivery's first K2 release
    /// (key 23 of its which-2 ReleaseReceipt), whatever certificates the
    /// device holds now and whether or not that one has since expired
    /// (design §11.4, "Fixed once"). A repeat returns the same grant.
    fn open_release(&self, device: &Kid, body: &Value) -> Result<Value, Refuse> {
        let dev = self
            .store()
            .device(device)?
            .ok_or_else(|| Refuse(status::FORBIDDEN, "device not enrolled".into()))?;
        let enrolled = SignedObject::decode(&dev.cert, &self.limits).map_err(invalid)?;
        let device_pk =
            crate::devauth::device_key(&enrolled, &self.limits).ok_or_else(|| invalid("cert"))?;
        let account = self
            .accounts
            .get(&dev.mailbox)
            .ok_or_else(|| Refuse(status::FORBIDDEN, "no such account here".into()))?;
        let bytes = proto::bytes_at(body, 0, "receipt")?;
        let obj = SignedObject::decode(&bytes, &self.limits).map_err(invalid)?;
        let read = sig::verify::<ReadReceipt>(&obj, &device_pk, &self.me.mesh, &self.limits)
            .map_err(|e| Refuse(status::INVALID_SIGNATURE, e.to_string()))?;
        let r = read.body();
        if r.status != ReadStatus::CertifiedOpen {
            return Err(invalid("not a status-2 ReadReceipt"));
        }
        let delivery_oid = r
            .delivery
            .ok_or_else(|| invalid("the receipt names no delivery"))?;
        let m = r.msg_id;
        let mailbox = dev.mailbox;
        let key = (m, mailbox, *device, Which::K3 as u8);
        let cached = self
            .store()
            .release(&m, &mailbox, device, Which::K3 as u8)?;
        if let Some(g) = cached {
            self.resend_k3_receipts(&key, &obj, &g);
            return Ok(Value::map([(0, Value::bytes(g.grant))]));
        }
        let k2 = self
            .store()
            .release(&m, &mailbox, device, Which::K2 as u8)?
            .ok_or_else(|| {
                Refuse(
                    status::NOT_FOUND,
                    "K2 was not released to this device".into(),
                )
            })?;
        let k2_release = self.stored_release(&k2.grant)?;
        if k2_release.predecessor != delivery_oid {
            return Err(Refuse(
                status::FORBIDDEN,
                "the receipt names another delivery".into(),
            ));
        }
        let row = self
            .store()
            .escrow(&m, &mailbox)?
            .ok_or_else(|| Refuse(status::NOT_FOUND, "nothing escrowed".into()))?;
        let k3 = row
            .k3
            .clone()
            .ok_or_else(|| Refuse(status::NOT_FOUND, "not a certified message".into()))?;
        // The K3 grant reuses the delivery's nonce (§11.5 step 2): the
        // DeliveryReceipt kept with the K2 grant.
        let delivery_bytes = k2.delivery.ok_or_else(|| {
            Refuse(
                status::NOT_FOUND,
                "the delivery of this release is not kept".into(),
            )
        })?;
        let dobj = SignedObject::decode(&delivery_bytes, &self.limits).map_err(invalid)?;
        let delivery =
            sig::verify::<DeliveryReceipt>(&dobj, &device_pk, &self.me.mesh, &self.limits)
                .map_err(|e| Refuse(status::INTERNAL, format!("kept delivery: {e}")))?;
        let d = delivery.body();
        // The certificate chosen at the first release, by its signature
        // alone: it may have expired since, and it is still the one.
        let cert = self
            .held_cert(account, &k2_release.cert.to_bytes())
            .ok_or_else(|| {
                Refuse(
                    status::INTERNAL,
                    "the first release's certificate does not verify".into(),
                )
            })?;
        self.before_store();
        let grant_bytes = {
            let mut st = self.store();
            let tx = st.tx()?;
            if let Some(g) = store::release(&tx, &m, &mailbox, device, Which::K3 as u8)? {
                drop(tx);
                drop(st);
                self.resend_k3_receipts(&key, &obj, &g);
                return Ok(Value::map([(0, Value::bytes(g.grant))]));
            }
            let hlc = self.tick()?;
            let release = cnode::release_grant(&k3, Which::K3, d, device, &cert, &self.me.mesh)
                .map_err(|e| Refuse(status::INTERNAL, e.to_string()))?;
            let rr = cnode::release_receipt(obj.oid(), d, *device, Which::K3, &release);
            let rr = self.sign(hlc, rr)?;
            let grant = Grant {
                msg_id: m,
                mailbox,
                which: Which::K3,
                enc: release.grant.enc.clone(),
                ct: release.grant.ct.clone(),
                release: rr,
            };
            let grant_bytes = mm_core::cbor::encode(&grant.to_value());
            // Kept with the status-2 receipt it answers, as a K2 grant is
            // with its DeliveryReceipt, so a held send sends that one.
            store::put_release(
                &tx,
                &m,
                &mailbox,
                device,
                Which::K3 as u8,
                &grant_bytes,
                &bytes,
            )?;
            // Marked as unsent in the same transaction, as for K2.
            store::put_release_send(&tx, &key)?;
            tx.commit()?;
            grant_bytes
        };
        lock(&self.stats).releases += 1;
        #[cfg(test)]
        if tests::take(&self.faults.stop_after_release) {
            return Err(Refuse(status::INTERNAL, "injected stop".into()));
        }
        // The grant is stored: the device gets it whatever becomes of the
        // send, which is held for the node's retry if it fails.
        let stored = store::StoredRelease {
            grant: grant_bytes,
            delivery: Some(bytes),
        };
        let items = self.release_items(&key, &stored)?;
        self.send_release(&key, &row.origin, items);
        Ok(Value::map([(0, Value::bytes(stored.grant))]))
    }

    /// The ReleaseReceipt body of a stored grant.
    fn stored_release(&self, grant_bytes: &[u8]) -> Result<ReleaseReceipt, Refuse> {
        mm_core::cbor::decode(grant_bytes, self.limits.max_object_bytes)
            .ok()
            .and_then(|v| Grant::from_value(&v, &self.limits).ok())
            .and_then(|g| g.release.parse::<ReleaseReceipt>(&self.limits).ok())
            .map(|r| r.body)
            .ok_or_else(|| Refuse(status::INTERNAL, "stored grant does not decode".into()))
    }

    /// Sends a K3 release's status-2 ReadReceipt and ReleaseReceipt to the
    /// origin again, in clear (§11.5 step 2), on a repeat OpenRelease; the
    /// origin files each once. A row that does not keep the receipt its
    /// ReleaseReceipt answers (one stored before it was kept, which holds
    /// the DeliveryReceipt there) keeps the repeat's, when it is that one.
    /// A failed send is held for the node's retry, and the device gets its
    /// grant whatever becomes of this: a fault here is the node's.
    fn resend_k3_receipts(
        &self,
        key: &store::ReleaseKey,
        read: &SignedObject,
        stored: &store::StoredRelease,
    ) {
        if let Err(Refuse(code, why)) = self.try_resend_k3_receipts(key, read, stored) {
            tracing::warn!(node = %self.me.name, code, "K3 receipts held for a retry: {why}");
            if let Err(e) = self.store().hold_release_send(key) {
                tracing::warn!(node = %self.me.name, "cannot mark a release's receipts: {e}");
            }
        }
    }

    fn try_resend_k3_receipts(
        &self,
        key: &store::ReleaseKey,
        read: &SignedObject,
        stored: &store::StoredRelease,
    ) -> Result<(), Refuse> {
        let Some(row) = self.store().escrow(&key.0, &key.1)? else {
            return Ok(());
        };
        let mut stored = stored.clone();
        if self.answered(&stored)?.is_none()
            && Self::answered_delivery(&stored, &self.limits)? == read.oid()
        {
            let bytes = read.to_bytes();
            self.store().put_release_answer(key, &bytes)?;
            stored.delivery = Some(bytes);
        }
        let items = self.release_items(key, &stored)?;
        self.send_release(key, &row.origin, items);
        Ok(())
    }

    /// The receipt a stored release keeps that its ReleaseReceipt answers:
    /// `None` when the row keeps none, or another one.
    fn answered(&self, stored: &store::StoredRelease) -> Result<Option<Vec<u8>>, Refuse> {
        let answers = Self::answered_delivery(stored, &self.limits)?;
        Ok(stored
            .delivery
            .clone()
            .filter(|b| SignedObject::decode(b, &self.limits).is_ok_and(|o| o.oid() == answers)))
    }

    // ----- device certificates (design §8.5 op 28, §11.4) -----

    /// PublishKeys (op 28): each object's result, in order. A DeviceCert of
    /// one of the session's user's devices is stored (its `oid` is the key,
    /// so a repeat is status 12); while its `not_before` is later than the
    /// node's HLC the answer is status 23 (not yet valid) in place of
    /// success, on a repeat too, though it is stored (design v1.4 row 31).
    /// A KeyBundle is stored as at enrolment. Revocations are not taken
    /// here yet (status 22), so no Stamp is returned.
    fn publish_keys(&self, device: &Kid, body: &Value) -> Result<Value, Refuse> {
        let dev = self
            .store()
            .device(device)?
            .ok_or_else(|| Refuse(status::FORBIDDEN, "device not enrolled".into()))?;
        let account = self
            .accounts
            .get(&dev.mailbox)
            .ok_or_else(|| Refuse(status::FORBIDDEN, "no such account here".into()))?;
        let objects = proto::array_at(body, 0, "objects")?;
        if objects.len() > 64 {
            return Err(Refuse(status::TOO_LARGE, "at most 64 objects".into()));
        }
        let mut results = Vec::with_capacity(objects.len());
        let mut changed = false;
        for o in objects {
            let code = match o.as_bytes() {
                Some(b) => match self.publish_one(account, b) {
                    Ok((code, c)) => {
                        changed |= c;
                        code
                    }
                    Err(Refuse(code, why)) => {
                        tracing::debug!(node = %self.me.name, code, "published object refused: {why}");
                        code
                    }
                },
                None => status::BAD_REQUEST,
            };
            results.push(Value::Uint(code));
        }
        if changed {
            let _ = self.store().bump_version(&account.mailbox);
            self.publish_local(&account.mailbox);
        }
        Ok(Value::map([
            (0, Value::Array(results)),
            (1, Value::Array(Vec::new())),
        ]))
    }

    /// One published object: its result, and whether the account's
    /// directory record changed.
    fn publish_one(&self, account: &Account, bytes: &[u8]) -> Result<(u64, bool), Refuse> {
        let obj = SignedObject::decode(bytes, &self.limits).map_err(invalid)?;
        let uik = PublicKey::from_bytes(&account.uik_pk).map_err(invalid)?;
        match obj.t() {
            ObjectType::DeviceCert => {
                let cert = sig::verify::<DeviceCert>(&obj, &uik, &self.me.mesh, &self.limits)
                    .map_err(|e| Refuse(status::INVALID_SIGNATURE, e.to_string()))?;
                let c = cert.body();
                if c.mailbox != account.mailbox {
                    return Err(Refuse(
                        status::FORBIDDEN,
                        "a certificate for another mailbox".into(),
                    ));
                }
                let device_pk = PublicKey::from_bytes(&c.device_pk).map_err(invalid)?;
                mm_crypto::kem::AnyKemPublicKey::from_suite_bytes(c.suite, &c.kem_pk)
                    .map_err(|e| Refuse(status::UNSUPPORTED_SUITE, e.to_string()))?;
                // A tick, not a read: once op 28 answers success, the HLC
                // (persisted, §13.1) has reached `not_before`, so no later
                // release is dated before it, even if the wall clock steps
                // back (row 31 (4)).
                let now = hlc::ms(self.tick()?);
                if c.not_after < now {
                    return Err(Refuse(
                        status::EXPIRED,
                        "the certificate has expired".into(),
                    ));
                }
                let kid = device_pk.kid();
                // A device enrolled under another mailbox is not this
                // account's to certify: the UIK signature proves only that
                // the publisher made the certificate, not that the device
                // key is theirs.
                if self
                    .store()
                    .device(&kid)?
                    .is_some_and(|row| row.mailbox != account.mailbox)
                {
                    return Err(Refuse(
                        status::FORBIDDEN,
                        "the device is enrolled under another mailbox".into(),
                    ));
                }
                let new =
                    self.store()
                        .put_device_cert(&obj.oid(), &kid, &account.mailbox, bytes)?;
                // The directory's copy of an enrolled device follows its
                // newest certificate that is valid now.
                let changed = self.store().device(&kid)?.is_some()
                    && self.keep_newest_device_cert(account, &kid, &cert)?;
                let code = if c.not_before > now {
                    status::NOT_YET_VALID
                } else if new {
                    status::OK
                } else {
                    status::DUPLICATE
                };
                Ok((code, changed))
            }
            ObjectType::KeyBundle => {
                let kb = sig::verify::<KeyBundle>(&obj, &uik, &self.me.mesh, &self.limits)
                    .map_err(|e| Refuse(status::INVALID_SIGNATURE, e.to_string()))?;
                publishable_kem(kb.body().suite, &kb.body().mek_pk)
                    .map_err(|e| Refuse(status::UNSUPPORTED_SUITE, e.to_string()))?;
                let new = self
                    .store()
                    .put_bundle(&account.mailbox, kb.body().epoch, bytes)?;
                Ok((if new { status::OK } else { status::DUPLICATE }, new))
            }
            _ => Err(Refuse(
                status::POLICY_REFUSED,
                "this node takes DeviceCerts and KeyBundles only".into(),
            )),
        }
    }

    /// Makes `cert` the device's enrolled certificate (the one the
    /// directory carries) if it is newer than the stored one and valid
    /// now, or the stored one is not; true if it did. A device row never
    /// changes mailbox: a certificate for a device enrolled under another
    /// mailbox is refused.
    fn keep_newest_device_cert(
        &self,
        account: &Account,
        kid: &Kid,
        cert: &Verified<DeviceCert>,
    ) -> Result<bool, Refuse> {
        let now = self.clock.now_ms();
        let valid_now = |nb: u64, na: u64| nb <= now && now <= na;
        let store = self.store();
        let row = store.device(kid)?;
        if row.as_ref().is_some_and(|r| r.mailbox != account.mailbox) {
            return Err(Refuse(
                status::FORBIDDEN,
                "the device is enrolled under another mailbox".into(),
            ));
        }
        let stored = row
            .and_then(|old| SignedObject::decode(&old.cert, &self.limits).ok())
            .and_then(|old| old.parse::<DeviceCert>(&self.limits).ok())
            .map(|old| {
                (
                    old.header.hlc,
                    valid_now(old.body.not_before, old.body.not_after),
                )
            });
        let replace = stored.is_none_or(|(old_hlc, old_valid)| {
            old_hlc < cert.header().hlc
                && (valid_now(cert.body().not_before, cert.body().not_after) || !old_valid)
        });
        if !replace {
            return Ok(false);
        }
        let kem = cert
            .body()
            .kem_pk
            .as_slice()
            .try_into()
            .map_err(|_| Refuse(status::UNSUPPORTED_SUITE, "not a suite-1 KEM key".into()))?;
        Ok(store.put_device(
            kid,
            &DeviceRow {
                mailbox: account.mailbox,
                cert: cert.object().to_bytes(),
                kem,
            },
        )?)
    }

    /// Sends a stored release's DeliveryReceipt and ReleaseReceipt to the
    /// origin again. The repeat's DeliveryReceipt must match the filing,
    /// as a first release's must. What goes to the origin is the stored
    /// DeliveryReceipt, the one the stored ReleaseReceipt answers, so the
    /// origin gets it even when the first send was lost and the device has
    /// signed its receipt again since; a re-signed one is not a second
    /// delivery, and is not sent. A row stored before the store kept the
    /// DeliveryReceipt sends the repeat's only if it is the answered one,
    /// and keeps it from then on.
    ///
    /// Only a receipt that does not match the filing, or a stored grant
    /// that does not read, is refused: a failed send is held for the
    /// node's retry, and the device gets its grant.
    fn resend_release_receipts(
        &self,
        key: &store::ReleaseKey,
        d: &DeliveryReceipt,
        delivery: &SignedObject,
        stored: &store::StoredRelease,
    ) -> Result<(), Refuse> {
        let row = self.store().escrow(&key.0, &d.mailbox)?;
        let Some(row) = row else {
            return Ok(());
        };
        if row.accept_oid != d.accept || row.wrap_hash != d.wrap_hash {
            return Err(invalid("receipt does not match the filing"));
        }
        let mut stored = stored.clone();
        if stored.delivery.is_none()
            && Self::answered_delivery(&stored, &self.limits)? == delivery.oid()
        {
            // Kept before the send, or a held send would go without it;
            // a failure here fails the call, and the device repeats it.
            let bytes = delivery.to_bytes();
            self.store().fill_release_delivery(key, &bytes)?;
            stored.delivery = Some(bytes);
        }
        let items = self.release_items(key, &stored)?;
        self.send_release(key, &row.origin, items);
        Ok(())
    }

    /// The oid of the receipt that a stored grant's ReleaseReceipt answers:
    /// the DeliveryReceipt for K2, the status-2 ReadReceipt for K3.
    fn answered_delivery(stored: &store::StoredRelease, limits: &Limits) -> Result<Oid, Refuse> {
        Ok(Self::stored_grant(stored, limits)?
            .release
            .parse::<mm_core::types::ReleaseReceipt>(limits)
            .map_err(|e| Refuse(status::INTERNAL, format!("stored release: {e}")))?
            .body
            .predecessor)
    }

    fn stored_grant(stored: &store::StoredRelease, limits: &Limits) -> Result<Grant, Refuse> {
        mm_core::cbor::decode(&stored.grant, limits.max_object_bytes)
            .ok()
            .and_then(|v| Grant::from_value(&v, limits).ok())
            .ok_or_else(|| Refuse(status::INTERNAL, "stored grant does not decode".into()))
    }

    /// The receipt items of a stored release: the receipt its
    /// ReleaseReceipt answers (the DeliveryReceipt for K2, the status-2
    /// ReadReceipt for K3), when the row keeps it, and its ReleaseReceipt.
    fn release_items(
        &self,
        key: &store::ReleaseKey,
        stored: &store::StoredRelease,
    ) -> Result<Vec<ReceiptItem>, Refuse> {
        let grant = Self::stored_grant(stored, &self.limits)?;
        let answered = self.answered(stored)?;
        let item = |data: Vec<u8>| ReceiptItem {
            msg_id: key.0,
            kind: ReceiptItemKind::Statement,
            data,
            stamp: None,
            mailbox: Some(key.1),
        };
        let mut items = Vec::with_capacity(2);
        if let Some(original) = answered {
            items.push(item(original));
        }
        items.push(item(grant.release.to_bytes()));
        Ok(items)
    }

    /// Sends a release's receipts to its origin. Sent, nothing waits; not
    /// sent (the origin's release key is not known yet, or queuing
    /// failed), the release is held for [`MailCore::retry_release_sends`].
    /// Whether they were sent.
    fn send_release(
        &self,
        key: &store::ReleaseKey,
        origin: &NodeId,
        items: Vec<ReceiptItem>,
    ) -> bool {
        let sent = self.send_receipts(origin, self.clock.now_ms() + 30 * DAY_MS, items);
        let marked = match &sent {
            Ok(()) => self.store().release_sent(key),
            Err(Refuse(code, why)) => {
                tracing::warn!(
                    node = %self.me.name,
                    code,
                    "release receipts held for a retry: {why}"
                );
                self.store().hold_release_send(key)
            }
        };
        if let Err(e) = marked {
            tracing::warn!(node = %self.me.name, "cannot mark a release's receipts: {e}");
        }
        sent.is_ok()
    }

    /// Sends the receipts of every release still held (§11.4): at attach,
    /// on each device's Pull, and when a directory record brings a release
    /// key not held before. One pass at a time; a pass skips the rest of
    /// an origin whose send just failed.
    pub fn retry_release_sends(&self) {
        use std::sync::atomic::Ordering;
        self.retry_wanted.store(true, Ordering::Release);
        loop {
            // A pass already running runs again for this call.
            let pass = match self.retrying.try_lock() {
                Ok(g) => g,
                Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => return,
            };
            if !self.retry_wanted.swap(false, Ordering::AcqRel) {
                return;
            }
            self.retry_pass();
            drop(pass);
            if !self.retry_wanted.load(Ordering::Acquire) {
                return;
            }
        }
    }

    fn retry_pass(&self) {
        let held = self.store().release_sends();
        let held = match held {
            Ok(held) => held,
            Err(e) => {
                tracing::warn!(node = %self.me.name, "cannot read held releases: {e}");
                return;
            }
        };
        let mut failed = HashSet::new();
        for (key, origin) in held {
            if let Err(Refuse(_, why)) = self.retry_one(&key, origin, &mut failed) {
                tracing::warn!(node = %self.me.name, "cannot retry a release: {why}");
            }
        }
    }

    fn retry_one(
        &self,
        key: &store::ReleaseKey,
        origin: Option<NodeId>,
        failed: &mut HashSet<NodeId>,
    ) -> Result<(), Refuse> {
        let Some(origin) = origin else {
            // Its escrow row is gone: nothing left to send for.
            self.store().release_sent(key)?;
            return Ok(());
        };
        // An origin whose send just failed is not tried again this pass.
        if failed.contains(&origin) {
            return Ok(());
        }
        let (m, mailbox, device, which) = key;
        let stored = self.store().release(m, mailbox, device, *which)?;
        let Some(stored) = stored else {
            self.store().release_sent(key)?;
            return Ok(());
        };
        let items = match self.release_items(key, &stored) {
            Ok(items) => items,
            Err(e) => {
                // A stored grant that does not read never will.
                self.store().release_sent(key)?;
                return Err(e);
            }
        };
        if !self.send_release(key, &origin, items) {
            failed.insert(origin);
        }
        Ok(())
    }

    // ----- read receipts (design §11.5) -----

    fn send_receipt(&self, device: &Kid, body: &Value) -> Result<Value, Refuse> {
        let dev = self
            .store()
            .device(device)?
            .ok_or_else(|| Refuse(status::FORBIDDEN, "device not enrolled".into()))?;
        let msg_id = MessageId(proto::fixed_at(body, 0, "msg_id")?);
        let capsule = proto::opt_bytes_at(body, 1);
        let clear = proto::opt_bytes_at(body, 2);
        let (data, item_kind) = match (&capsule, &clear) {
            (Some(c), None) => (c.clone(), ReceiptItemKind::ReadCapsule),
            (None, Some(c)) => (c.clone(), ReceiptItemKind::Statement),
            _ => {
                return Err(Refuse(
                    status::BAD_REQUEST,
                    "one of capsule or clear".into(),
                ));
            }
        };
        let digest = creceipt::digest(&data);
        let cached = self.store().stamp(&digest)?;
        if let Some(stamp_bytes) = cached {
            // A repeat: the device did not get the stamp, or the receipt
            // may not have been queued before a failure or a crash. Send it
            // again; the origin files it once. The stamp is found by the
            // bytes' digest alone, so it must name this request's message
            // and mailbox.
            let stamp = self.stored_stamp(&stamp_bytes, &msg_id, &dev.mailbox)?;
            let row = self.store().escrow(&msg_id, &dev.mailbox)?;
            if let Some(row) = row {
                self.send_receipts(
                    &row.origin,
                    self.clock.now_ms() + 30 * DAY_MS,
                    vec![ReceiptItem {
                        msg_id,
                        kind: item_kind,
                        data,
                        stamp: Some(stamp),
                        mailbox: Some(dev.mailbox),
                    }],
                )?;
            }
            return Ok(Value::map([(0, Value::bytes(stamp_bytes))]));
        }
        let row = self
            .store()
            .escrow(&msg_id, &dev.mailbox)?
            .ok_or_else(|| Refuse(status::NOT_FOUND, "no such message here".into()))?;
        let stamp = self.sign(
            self.tick()?,
            Stamp {
                digest,
                msg_id: Some(msg_id),
                mailbox: dev.mailbox,
                kind: StampKind::Receipt,
            },
        )?;
        let stamp_bytes = stamp.to_bytes();
        self.before_store();
        {
            let mut st = self.store();
            let tx = st.tx()?;
            // The same bytes from another session may have been stamped
            // since the check above: the stored stamp wins, and this call
            // sends the receipt with it, as a repeat does (the origin files
            // it once).
            if let Some(stored) = store::stamp(&tx, &digest)? {
                drop(tx);
                drop(st);
                let stamp = self.stored_stamp(&stored, &msg_id, &dev.mailbox)?;
                self.send_receipts(
                    &row.origin,
                    self.clock.now_ms() + 30 * DAY_MS,
                    vec![ReceiptItem {
                        msg_id,
                        kind: item_kind,
                        data,
                        stamp: Some(stamp),
                        mailbox: Some(dev.mailbox),
                    }],
                )?;
                return Ok(Value::map([(0, Value::bytes(stored))]));
            }
            store::put_stamp(&tx, &digest, &stamp_bytes)?;
            tx.commit()?;
        }
        lock(&self.stats).stamps += 1;
        self.send_receipts(
            &row.origin,
            self.clock.now_ms() + 30 * DAY_MS,
            vec![ReceiptItem {
                msg_id,
                kind: item_kind,
                data,
                stamp: Some(stamp),
                mailbox: Some(dev.mailbox),
            }],
        )?;
        Ok(Value::map([(0, Value::bytes(stamp_bytes))]))
    }

    /// A stored Stamp, if it names `msg_id` and `mailbox`.
    fn stored_stamp(
        &self,
        bytes: &[u8],
        msg_id: &MessageId,
        mailbox: &MailboxId,
    ) -> Result<SignedObject, Refuse> {
        let stamp = SignedObject::decode(bytes, &self.limits).map_err(invalid)?;
        let body = stamp
            .parse::<Stamp>(&self.limits)
            .map_err(|e| Refuse(status::INTERNAL, format!("stored stamp: {e}")))?
            .body;
        if body.msg_id != Some(*msg_id) || body.mailbox != *mailbox {
            return Err(Refuse(
                status::FORBIDDEN,
                "these bytes were stamped for another message".into(),
            ));
        }
        Ok(stamp)
    }

    /// Runs a test's injected step right before a Submit, Release or
    /// SendReceipt stores its answer.
    #[cfg(test)]
    fn before_store(&self) {
        let step = lock(&self.faults.before_store).take();
        if let Some(step) = step {
            step();
        }
    }

    #[cfg(not(test))]
    fn before_store(&self) {}

    /// Runs a test's injected step inside a first release's transaction,
    /// after it read the device's certificates and before it commits.
    #[cfg(test)]
    fn during_release(&self) {
        let step = lock(&self.faults.during_release).take();
        if let Some(step) = step {
            step();
        }
    }

    #[cfg(not(test))]
    fn during_release(&self) {}

    // ----- pull (design §12.2) -----

    fn pull(&self, device: &Kid, body: &Value) -> Result<Value, Refuse> {
        let dev = self
            .store()
            .device(device)?
            .ok_or_else(|| Refuse(status::FORBIDDEN, "device not enrolled".into()))?;
        // Local mail not yet filed is filed before any log is read.
        self.settle_pending_local();
        // Keys near their end are renewed at each device's sync too, so
        // neighbours get the new records though nobody asks for them; and
        // what a start held back is signed once mesh time settles.
        self.sign_held_back();
        // Each device's sync also retries the receipts of releases whose
        // send failed: a queue failure has no other prompt.
        self.retry_release_sends();
        let fresh: [u8; 8] = Sha256::new()
            .chain_update(b"MM1-LOG-EPOCH\0")
            .chain_update(dev.mailbox.0)
            .chain_update(self.me.id().0)
            .finalize()[..8]
            .try_into()
            .expect("8 bytes");
        let store = self.store();
        let epoch = store.log_epoch(&dev.mailbox, fresh)?;
        let after = match body.get(0).and_then(Value::as_bytes) {
            Some(e) if e != epoch => {
                return Err(Refuse(status::CURSOR_EXPIRED, "new log epoch".into()));
            }
            Some(_) => proto::u64_at(body, 1, "seq")?,
            None => 0,
        };
        let max_bytes = u32::try_from(proto::u64_at(body, 2, "max_bytes")?).unwrap_or(u32::MAX);
        let max_items = u32::try_from(proto::u64_at(body, 3, "max_items")?).unwrap_or(u32::MAX);
        let (rows, mut more) = store.entries(&dev.mailbox, after, max_items, max_bytes)?;
        // A device that pulls on from a state it holds and asks for it
        // (key 4) gets the Sent copies of its own submissions in brief,
        // their msg_id alone: it sealed them, and holds the rest (design
        // §12.1). A device starting afresh gets them whole.
        // A DeviceAck may ride in the Pull (key 5) instead of an Ack call
        // of its own (design §12.2): it is taken as op 21 would take it.
        if let Some(ack) = body.get(5) {
            ack.as_bytes()
                .ok_or_else(|| invalid("ack is not a byte string"))?;
        }
        let brief = body.get(0).is_some() && body.get(4).and_then(Value::as_bool) == Some(true);
        // Key 6 names this device's own submissions whose Submit and
        // SubmissionReceipt it holds (it signed the one and was answered
        // the other): those come in brief, by their index in key 6.
        let own: Vec<MessageId> = match body.get(6) {
            None => Vec::new(),
            Some(v) => {
                let a = v.as_array().ok_or_else(|| invalid("own is not an array"))?;
                if a.len() > proto::MAX_PULL_OWN {
                    return Err(Refuse(
                        status::BAD_REQUEST,
                        "too many own submissions".into(),
                    ));
                }
                a.iter()
                    .map(|m| {
                        m.as_bytes()
                            .and_then(|b| b.try_into().ok())
                            .map(MessageId)
                            .ok_or_else(|| invalid("own msg_id"))
                    })
                    .collect::<Result<_, _>>()?
            }
        };
        // Each row's body as it goes out, and whether it is a whole Sent
        // copy (one sent in brief needs no list: its device sealed it).
        let rows: Vec<_> = rows
            .into_iter()
            .map(|(seq, kind, filed_hlc, body)| {
                let (body, whole_copy) = if brief && kind == kind::SENT_COPY {
                    match own_copy_in_brief(&store, device, &body) {
                        Some(b) => (b, false),
                        None => (body, true),
                    }
                } else if !own.is_empty() && kind == kind::STATEMENT {
                    let b =
                        own_statement_in_brief(&body, &own, device, &self.limits).unwrap_or(body);
                    (b, false)
                } else {
                    (body, kind == kind::SENT_COPY)
                };
                (seq, kind, filed_hlc, body, whole_copy)
            })
            .collect();
        // The node's own store is taken below (lock order: node store, then
        // this one).
        drop(store);
        let entries: Vec<WireEntry> = rows
            .into_iter()
            .map(|(seq, kind, filed_hlc, body, whole_copy)| {
                let dests = whole_copy.then(|| self.sent_copy_dests(&body)).flatten();
                WireEntry {
                    seq,
                    kind,
                    filed_hlc,
                    body,
                    dests,
                }
            })
            .collect();
        // A Sent copy's inline key-9 list counts against `max_bytes` too.
        let (entries, cut) = proto::within_page(entries, max_bytes);
        more |= cut;
        let last = entries.last().map_or(after, |e| e.seq);
        let entries = entries.iter().map(WireEntry::to_value).collect();
        Ok(Value::map([
            (0, Value::Array(entries)),
            (1, Value::bytes(epoch)),
            (2, Value::Uint(last)),
            (3, Value::Bool(more)),
            (4, Value::Array(vec![])),
        ]))
    }

    /// The key-9 list a Sent copy names (the Submission's key-4 list, kept
    /// as a chunked blob, §11.3 step 7), when this node holds it whole and
    /// it is at most [`proto::MAX_INLINE_DESTS`] bytes: a Pull carries it
    /// with the entry, so the sender's other devices can check it against
    /// the Submit and rebuild the Envelopes (§11.3 "Rebuilding the
    /// Envelopes") without fetching its chunks.
    ///
    /// A list this node cannot read whole is left out, and logged: the
    /// device then shows that it could not check the copy, not that this
    /// server changed it (`client::evidence::Unchecked`).
    fn sent_copy_dests(&self, body: &[u8]) -> Option<Vec<u8>> {
        let unread = |why: &str| {
            tracing::warn!(
                node = %self.me.name,
                "a Sent copy goes out without its recipient lists: {why}"
            );
            None
        };
        let Some(copy) = mm_core::cbor::decode(body, self.limits.max_envelope_bytes)
            .ok()
            .and_then(|v| SentCopy::from_value(&v, &self.limits).ok())
        else {
            return unread("the Sent copy does not parse");
        };
        if copy.dests.total > proto::MAX_INLINE_DESTS {
            return None;
        }
        let Some(node) = self.node.get() else {
            return unread("node not attached");
        };
        #[cfg(test)]
        if tests::take(&self.faults.dests_read) {
            return unread("injected read failure");
        }
        match node.blob(&copy.dests.root) {
            Ok(Some(bytes)) if bytes.len() as u64 == copy.dests.total => Some(bytes),
            Ok(Some(bytes)) => unread(&format!(
                "the stored list is {} bytes, not {}",
                bytes.len(),
                copy.dests.total
            )),
            Ok(None) => unread("the list is not held whole"),
            Err(e) => unread(&e.to_string()),
        }
    }

    fn device_request(&self, device: Kid, req: &Request) -> Result<Value, Refuse> {
        match req.op {
            op::PULL => self.pull(&device, &req.body),
            op::ACK => Ok(Value::Null),
            op::CHUNK_PUT => self.chunk_put(&device, &req.body),
            op::SUBMIT => self.submit(&device, &req.body),
            op::RELEASE => self.release(&device, &req.body),
            op::OPEN_RELEASE => self.open_release(&device, &req.body),
            op::PUBLISH_KEYS => self.publish_keys(&device, &req.body),
            op::SEND_RECEIPT => self.send_receipt(&device, &req.body),
            op::LOOKUP => {
                let addrs: Vec<String> = proto::array_at(&req.body, 0, "addresses")?
                    .iter()
                    .filter_map(|a| a.as_text().map(str::to_owned))
                    .collect();
                let have: BTreeSet<[u8; 8]> = req
                    .body
                    .get(1)
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|d| d.as_bytes().and_then(|b| b.try_into().ok()))
                            .collect()
                    })
                    .unwrap_or_default();
                if have.len() > proto::MAX_LOOKUP_HAVE {
                    return Err(Refuse(status::BAD_REQUEST, "too many held records".into()));
                }
                let home = req.body.get(2).and_then(Value::as_bool).unwrap_or(false);
                let records = Value::Array(
                    self.lookup_lazy(&addrs, &have, home)
                        .into_iter()
                        .map(Value::bytes)
                        .collect(),
                );
                // Key 3 names the trust feed the device holds (empty when
                // none): the feed comes along in key 1, or `true` when it
                // is the same, which saves a GetObjects round trip on each
                // refresh (design §12.9).
                let feed = match req.body.get(3) {
                    None => None,
                    Some(held) => {
                        let held = held.as_bytes().ok_or_else(|| invalid("feed digest"))?;
                        let nodes = Value::Array(
                            self.trust.nodes().iter().map(NodeEntry::to_value).collect(),
                        );
                        Some(if held == proto::feed_digest(&nodes) {
                            Value::Bool(true)
                        } else {
                            nodes
                        })
                    }
                };
                Ok(Value::map(
                    std::iter::once((0, records)).chain(feed.map(|n| (1, n))),
                ))
            }
            op::GET_OBJECTS => Ok(Value::map([(
                0,
                Value::Array(self.trust.nodes().iter().map(NodeEntry::to_value).collect()),
            )])),
            _ => Err(Refuse(status::UNKNOWN_OP, "unknown operation".into())),
        }
    }

    fn node_request(&self, peer: PeerId, req: &Request) -> Result<Value, Refuse> {
        match req.op {
            op::STATE_DELTA => {
                let mut records = Vec::new();
                let mut unsealed = 0usize;
                for r in proto::array_at(&req.body, 0, "records")? {
                    // A record without a seal (from a node that does not
                    // seal versions yet) is refused alone (row 49).
                    match DirRecord::from_value(r)? {
                        Some(rec) => records.push(rec),
                        None => unsealed += 1,
                    }
                }
                if unsealed > 0 {
                    tracing::info!(
                        node = %self.me.name,
                        "{unsealed} directory records refused: their versions are not sealed \
                         (a neighbour that does not seal record versions yet)"
                    );
                }
                let fresh = self.absorb(&records);
                if self
                    .key_learned
                    .swap(false, std::sync::atomic::Ordering::AcqRel)
                {
                    // A new release key: held receipts may wait for it.
                    self.retry_release_sends();
                }
                self.flood_from(fresh, Some(peer));
                Ok(Value::Null)
            }
            _ => Err(Refuse(status::UNKNOWN_OP, "unknown operation".into())),
        }
    }
}

/// A Sent copy's brief form, `{0: msg_id}`, if `device` submitted it.
fn own_copy_in_brief(store: &MailStore, device: &Kid, body: &[u8]) -> Option<Vec<u8>> {
    let v = Value::decode(body).ok()?;
    let msg_id = MessageId(proto::fixed_at(&v, 0, "sent copy msg_id").ok()?);
    let (_, submitter) = store.origin_of(&msg_id).ok()??;
    (submitter == *device).then(|| proto::brief_sent_copy(&msg_id))
}

/// A kind-2 body's brief form (design §12.1), if it holds `device`'s own
/// Submit or the SubmissionReceipt that answered it, for a msg_id in
/// `own`. The device named those msg_ids itself, so a brief tells it
/// nothing new.
fn own_statement_in_brief(
    body: &[u8],
    own: &[MessageId],
    device: &Kid,
    limits: &Limits,
) -> Option<Vec<u8>> {
    let (statement, stamp) = proto::read_statement_body(body).ok()?;
    if stamp.is_some() {
        return None;
    }
    let obj = SignedObject::decode(&statement, limits).ok()?;
    let (msg_id, which) = match obj.t() {
        ObjectType::Submit => {
            let s = obj.parse::<Submit>(limits).ok()?;
            (s.header.signer == *device).then_some((s.body.msg_id, proto::OWN_SUBMIT))?
        }
        ObjectType::SubmissionReceipt => {
            let r = obj.parse::<SubmissionReceipt>(limits).ok()?.body;
            (r.device == *device).then_some((r.msg_id, proto::OWN_SUBMISSION_RECEIPT))?
        }
        _ => return None,
    };
    let i = own.iter().position(|m| *m == msg_id)?;
    Some(proto::brief_own_statement(i, which))
}

/// A NodeKeys' signer, epoch and release key, read without checking its
/// signature (for records checked when they were stored).
fn release_key_of(node_keys: &[u8], limits: &Limits) -> Option<(NodeId, u64, KemPublicKey)> {
    let obj = SignedObject::decode(node_keys, limits).ok()?;
    let signer = obj.header(limits).ok()?.signer;
    let nk = obj.parse::<NodeKeys>(limits).ok()?.body;
    Some((signer, nk.epoch, suite_1_release_key(&nk)?))
}

/// Refuses a KEM key (a DeviceCert's or a KeyBundle's) that may not be
/// published, in a suite this build has: in suite 1 a 32-byte X25519 key
/// not of small order, in suite 2 an X-Wing key no sender can seal to
/// (design v1.4 row 34 (c)). Suites this build lacks are checked as
/// before, as `mm-crypto`'s certificate checks do.
fn publishable_kem(suite: u64, key: &[u8]) -> Result<(), mm_crypto::CryptoError> {
    match mm_crypto::Suite::from_code(suite) {
        Ok(s) if s.require_usable().is_ok() => {
            AnyKemPublicKey::from_suite_bytes(suite, key).map(|_| ())
        }
        _ => Ok(()),
    }
}

/// The release key of a NodeKeys record, if the record is of suite 1, the
/// only suite this node's mail path seals in, and the key may be published
/// (design v1.4 row 34 (c)): the key is read in the record's own suite, so
/// a 32-byte key in a record of another suite is never taken for an X25519
/// key, and a key of small order is never learned, even from a record
/// stored before the check.
fn suite_1_release_key(nk: &NodeKeys) -> Option<KemPublicKey> {
    match mm_crypto::trust::node_release_key(nk) {
        Ok(AnyKemPublicKey::One(pk)) => Some(pk),
        _ => None,
    }
}

fn keep_newest(
    keys: &mut HashMap<NodeId, (u64, KemPublicKey)>,
    node: NodeId,
    epoch: u64,
    pk: KemPublicKey,
) -> bool {
    let newer = keys.get(&node).is_none_or(|(e, _)| *e < epoch);
    if newer {
        keys.insert(node, (epoch, pk));
    }
    newer
}

/// Of `certs`, the newest valid at `at_ms` (and at `delivered_ms`, if
/// given): among those valid with no tolerance if any is, else among those
/// valid within `tolerance` (design §11.4, "Which certificate a release
/// uses"). Newest is the greatest header `hlc`, then `not_before`, then
/// `oid`, compared byte-wise.
fn newest_valid(
    certs: Vec<Verified<DeviceCert>>,
    at_ms: u64,
    delivered_ms: Option<u64>,
    tolerance: u64,
) -> Option<Verified<DeviceCert>> {
    let valid = |c: &Verified<DeviceCert>, tol: u64| {
        let b = c.body();
        let at =
            |t: u64| b.not_before <= t.saturating_add(tol) && t <= b.not_after.saturating_add(tol);
        at(at_ms) && delivered_ms.is_none_or(at)
    };
    let newest = |pool: Vec<Verified<DeviceCert>>| {
        pool.into_iter().max_by(|a, b| {
            (a.header().hlc, a.body().not_before, a.object().oid().0).cmp(&(
                b.header().hlc,
                b.body().not_before,
                b.object().oid().0,
            ))
        })
    };
    let (strict, rest): (Vec<_>, Vec<_>) = certs.into_iter().partition(|c| valid(c, 0));
    if !strict.is_empty() {
        return newest(strict);
    }
    newest(rest.into_iter().filter(|c| valid(c, tolerance)).collect())
}

/// The dedup key of incoming mail (kind 1) in a mailbox's log. Not the
/// bare msg_id: the sender's own sent copy (kind 6) is filed under that,
/// and mail to oneself files both in one mailbox. Its 33 bytes match no
/// other kind's 32-byte key. Rows from before this key keep the bare
/// msg_id; the escrow row filed with each stops a second filing of them.
fn incoming_dedup(msg_id: &MessageId) -> Vec<u8> {
    let mut key = Vec::with_capacity(33);
    key.push(kind::INCOMING);
    key.extend_from_slice(&msg_id.0);
    key
}

/// The ReceiptEnvelopes stored for a filed Envelope, as one CBOR array.
fn join_stored(envelopes: &[Vec<u8>]) -> Vec<u8> {
    mm_core::cbor::encode(&mm_core::cbor::Value::Array(
        envelopes
            .iter()
            .map(|e| mm_core::cbor::Value::Bytes(e.clone()))
            .collect(),
    ))
}

fn split_stored(stored: &[u8]) -> Vec<Vec<u8>> {
    mm_core::cbor::decode(stored, usize::MAX)
        .ok()
        .and_then(|v| match v {
            mm_core::cbor::Value::Array(a) => Some(
                a.into_iter()
                    .filter_map(|e| match e {
                        mm_core::cbor::Value::Bytes(b) => Some(b),
                        _ => None,
                    })
                    .collect(),
            ),
            _ => None,
        })
        .unwrap_or_default()
}

/// Whether a receipt item's statement, if it is one a node signs, is
/// signed by `key` (the ReceiptEnvelope's signer). Device statements pass.
fn node_statement_ok(data: &[u8], key: &PublicKey, mesh: &MeshId, limits: &Limits) -> bool {
    let Ok(obj) = SignedObject::decode(data, limits) else {
        return false;
    };
    match obj.t() {
        ObjectType::AcceptReceipt => sig::verify::<AcceptReceipt>(&obj, key, mesh, limits).is_ok(),
        ObjectType::Bounce => sig::verify::<Bounce>(&obj, key, mesh, limits).is_ok(),
        ObjectType::ReleaseReceipt => {
            sig::verify::<mm_core::types::ReleaseReceipt>(&obj, key, mesh, limits).is_ok()
        }
        _ => true,
    }
}

/// The `meta` key of this node's signed NodeKeys.
const NODE_KEYS: &str = "node_keys";

/// NodeKeys with this much or less left before `not_after` are not reused
/// at a start, and are renewed while the node runs.
const NODE_KEYS_MARGIN_MS: u64 = 30 * DAY_MS;

/// How long a running node waits after a failed renewal of its NodeKeys
/// before it tries again.
const RENEW_RETRY_MS: u64 = 60_000;

/// A live session to a neighbour node, and its outbox: the records to
/// send on it, from the session's start and every flood alike, which one
/// sender at a time drains ([`MailCore::drain`]). The outbox is the
/// session's own: one slow neighbour holds back no other.
#[derive(Clone)]
struct Neighbour {
    session: Session,
    outbox: Arc<Mutex<Outbox>>,
}

/// What a directory record is the newest of: its address and its home
/// node, the one whose UserCert binds the address (versions of two home
/// nodes do not compare: once an address's name passes to another node,
/// that node's record may come at a lower version), or, for bytes that do
/// not decode as a record, the bytes themselves.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum RecordKey {
    Address(String, NodeId),
    Raw(Vec<u8>),
}

/// Records waiting to go to one neighbour: one per key, its newest
/// version, in the order first queued.
#[derive(Debug, Default)]
struct Outbox {
    order: std::collections::VecDeque<RecordKey>,
    records: HashMap<RecordKey, DirRecord>,
    /// The newest version per key taken for the neighbour on this session,
    /// sent or in flight: it holds that one, or soon will, so an older or
    /// equal one is not sent again. A batch that fails is taken back.
    given: HashMap<RecordKey, u64>,
    /// Per key, the version whose batches failed, and how many times.
    failed: HashMap<RecordKey, (u64, u32)>,
    /// A sender drains this outbox now.
    draining: bool,
}

impl Outbox {
    /// Queues a record, unless one as new or newer for its key waits, or
    /// went to the neighbour: a newer one takes the older one's place in
    /// the queue.
    fn put(&mut self, key: &RecordKey, record: &DirRecord) {
        if self.given.get(key).is_some_and(|v| *v >= record.version) {
            return;
        }
        match self.records.get_mut(key) {
            Some(held) if held.version >= record.version => {}
            Some(held) => *held = record.clone(),
            None => {
                self.order.push_back(key.clone());
                self.records.insert(key.clone(), record.clone());
            }
        }
    }

    /// Takes the next STATE_DELTA's records, oldest first, so its frame
    /// stays within `frame` bytes ([`delta_frame_len`]): at least one, as a
    /// record too large for the frame goes alone (a receiver reads frames
    /// up to 1 MiB whatever the link). Empty when nothing waits.
    fn take(&mut self, frame: usize) -> Vec<(RecordKey, DirRecord)> {
        let mut out = Vec::new();
        let mut size = DELTA_FRAME_OVERHEAD;
        while let Some(key) = self.order.front() {
            let add = self.records[key].material.len() + DELTA_RECORD_OVERHEAD;
            if !out.is_empty() && size + add > frame {
                break;
            }
            size += add;
            let key = self.order.pop_front().expect("a key is queued");
            let r = self.records.remove(&key).expect("each key queued is held");
            let given = self.given.entry(key.clone()).or_insert(r.version);
            *given = (*given).max(r.version);
            out.push((key, r));
        }
        out
    }

    /// Notes a batch the neighbour took: its failures are forgotten.
    fn delivered(&mut self, batch: &[(RecordKey, DirRecord)]) {
        for (k, _) in batch {
            self.failed.remove(k);
        }
    }

    /// Queues again a batch the neighbour did not answer, behind what
    /// waits: a newer version queued meanwhile wins. A record whose
    /// batches failed [`DELTA_MAX_ROUNDS`] times at this version is
    /// dropped instead (a neighbour that cannot take it, or a link that
    /// cannot carry it in time, would have it sent for as long as the
    /// session lasts); a newer version, or the next session's start, still
    /// sends it. Returns how many were dropped.
    fn retake(&mut self, batch: Vec<(RecordKey, DirRecord)>) -> usize {
        let mut dropped = 0;
        for (k, r) in batch {
            let v = r.version;
            if self.given.get(&k) == Some(&v) {
                self.given.remove(&k);
            }
            let rounds = match self.failed.get_mut(&k) {
                Some(f) if f.0 == v => {
                    f.1 += 1;
                    f.1
                }
                _ => {
                    self.failed.insert(k.clone(), (v, 1));
                    1
                }
            };
            if rounds >= DELTA_MAX_ROUNDS {
                dropped += 1;
            } else {
                self.put(&k, &r);
            }
        }
        dropped
    }

    /// Drops what waits and what was sent, once the session is gone, and
    /// marks the sender stopped.
    fn clear(&mut self) {
        self.order.clear();
        self.records.clear();
        self.given.clear();
        self.failed.clear();
        self.draining = false;
    }
}

/// The largest STATE_DELTA frame sent on any link, whatever its class
/// allows: a quarter of the 1 MiB frame a receiver reads (LAN and WAN
/// links). Slower links send their own, smaller `max_frame`
/// (`mm_net::LinkSettings`): 64 KiB on Constrained links, 16 KiB on Severe.
const FLOOD_MAX_FRAME: usize = 256 * 1024;

/// Bytes a STATE_DELTA frame holds besides its records, at most: the
/// frame's length prefix (8), the request's map (1), op key and value
/// (1 + 9), body key (1), the body's map (1), its key (1) and the array's
/// head (9).
const DELTA_FRAME_OVERHEAD: usize = 32;

/// Bytes each record adds to a STATE_DELTA besides its material, at most:
/// its map (1), three keys (3), the version (9), the material's head (9),
/// and the seal (64) with its head (2).
const DELTA_RECORD_OVERHEAD: usize = 88;

/// The frame bytes a STATE_DELTA of `batch` takes, at most.
fn delta_frame_len(batch: &[DirRecord]) -> usize {
    DELTA_FRAME_OVERHEAD
        + batch
            .iter()
            .map(|r| r.material.len() + DELTA_RECORD_OVERHEAD)
            .sum::<usize>()
}

/// Splits records, in order, into the STATE_DELTA batches an outbox gives
/// for a link frame of `frame` bytes (each record under its own key).
#[cfg(test)]
fn flood_batches(records: Vec<DirRecord>, frame: usize) -> Vec<Vec<DirRecord>> {
    let mut o = Outbox::default();
    for (i, r) in records.into_iter().enumerate() {
        o.put(&RecordKey::Raw(i.to_be_bytes().to_vec()), &r);
    }
    std::iter::from_fn(|| Some(o.take(frame)).filter(|b| !b.is_empty()))
        .map(|b| b.into_iter().map(|(_, r)| r).collect())
        .collect()
}

/// How long a receiver gives a request to arrive whole, when the node's
/// own `request_timeout` is not to hand: its default.
const DELTA_READ_LIMIT: Duration = Duration::from_secs(60);

/// The link rate a STATE_DELTA's frame and limit assume when the node has
/// none for the peer (kbit/s): the slowest link the mesh is built for,
/// 9.6 kbit/s, as the node's own `assumed_rate_bytes_per_sec` (1200)
/// does. An unmeasured link may be that slow; a fast one only takes more,
/// smaller deltas until it is measured.
const DELTA_ASSUMED_KBPS: f64 = 9.6;

/// The link rate, in bytes a second, that `kbps` gives: the node's figure
/// for the peer, else [`DELTA_ASSUMED_KBPS`] (also for a figure that is
/// not a positive number), at least 1 kbit/s.
fn delta_rate(kbps: Option<f64>) -> f64 {
    kbps.filter(|k| k.is_finite() && *k > 0.0)
        .unwrap_or(DELTA_ASSUMED_KBPS)
        .max(1.0)
        * 1000.0
        / 8.0
}

/// The largest STATE_DELTA frame for a session: its link's `link_frame`,
/// at most [`FLOOD_MAX_FRAME`], and no more than the link carries at about
/// `kbps` in half of `read_limit`, the time the receiver gives a request
/// to arrive whole (it drops one that takes longer): the other half is
/// for the traffic that shares the link, and for a rate that was a guess.
fn delta_frame(link_frame: usize, kbps: Option<f64>, read_limit: Duration) -> usize {
    let carried = delta_rate(kbps) * read_limit.as_secs_f64() / 2.0;
    link_frame.min(FLOOD_MAX_FRAME).min(carried as usize)
}

/// The time limit of a STATE_DELTA of `frame` bytes on a link of about
/// `kbps` (the node's figure for the peer: its operator's
/// `link_rate_kbps`, else its own estimate), when the receiver gives a
/// request `read_limit` to arrive: that much, for the receiver to take
/// the records and answer, plus twice the transfer at that rate, as other
/// traffic shares the link and an estimate is a sample. At most twice
/// `read_limit`, which a frame sized by [`delta_frame`] stays within: a
/// longer wait is for a request the receiver has dropped, and a peer
/// that answers slowly cannot stretch it, and so the time its outbox
/// waits.
fn delta_timeout(frame: usize, kbps: Option<f64>, read_limit: Duration) -> Duration {
    let transfer = Duration::from_secs_f64(frame as f64 / delta_rate(kbps));
    (read_limit + 2 * transfer).min(2 * read_limit)
}

/// How long a neighbour's sender pauses after a batch failed twice, before
/// it goes on with the outbox (the failed batch now behind what waited):
/// half the time any request gets, so a peer that refuses at once is not
/// asked again and again, while records still reach one that recovers
/// without a new session. Short in tests.
const DELTA_REQUEUE_WAIT: Duration = if cfg!(test) {
    Duration::from_millis(20)
} else {
    Duration::from_secs(30)
};

/// How many times a record's batch may fail, twice each, before the
/// record is dropped for the session ([`Outbox::retake`]).
const DELTA_MAX_ROUNDS: u32 = 3;

/// Whether NodeKeys valid from `not_before` to `not_after` serve at `now`:
/// they have begun, and more than the margin is left.
fn window_serves(now: u64, not_before: u64, not_after: u64) -> bool {
    not_before <= now && now + NODE_KEYS_MARGIN_MS < not_after
}

/// NodeKeys renewal's state, held while NodeKeys are renewed.
#[derive(Default)]
struct Renewing {
    /// The moment, on the monotonic clock, before which a renewal that
    /// failed is not tried again.
    retry_at: Option<Instant>,
    /// While a failed save of new NodeKeys is in doubt: each local
    /// record's version before the first such save, the highest it may
    /// have gone out at.
    in_doubt: Option<Vec<(MailboxId, u64)>>,
}

/// This node's signed NodeKeys as the running core holds them.
#[derive(Debug)]
struct HeldKeys {
    bytes: Vec<u8>,
    not_before: u64,
    not_after: u64,
}

impl HeldKeys {
    /// NodeKeys this node signed, with their window.
    fn new(bytes: Vec<u8>, limits: &Limits) -> Option<Self> {
        let obj = SignedObject::decode(&bytes, limits).ok()?;
        let k = obj.parse::<NodeKeys>(limits).ok()?.body;
        Some(Self {
            not_before: k.not_before,
            not_after: k.not_after,
            bytes,
        })
    }

    /// Whether they serve at `now`, as kept keys must at a start.
    fn serve(&self, now: u64) -> bool {
        window_serves(now, self.not_before, self.not_after)
    }
}

/// This node's NodeKeys for its current keys and release epoch, valid from
/// a day before `now` for a year.
fn sign_node_keys(
    me: &NodeIdentity,
    hlc: u64,
    now: u64,
) -> Result<Vec<u8>, mm_crypto::CryptoError> {
    Ok(sign_with(
        &me.signing,
        &me.mesh,
        hlc,
        NodeKeys {
            epoch: me.release_epoch,
            suite: 1,
            handshake_pk: me.signing.public_key().to_bytes().to_vec(),
            release_pk: me.release.public_key().0.to_vec(),
            not_before: now.saturating_sub(DAY_MS),
            not_after: now + 365 * DAY_MS,
            bundle_pk: me.release.public_key().0.to_vec(),
        },
    )?
    .to_bytes())
}

/// A UserCert for a new account, signed by this node at `hlc`.
fn new_user_cert(
    me: &NodeIdentity,
    hlc: u64,
    a: &Account,
) -> Result<SignedObject, mm_crypto::CryptoError> {
    sign_with(
        &me.signing,
        &me.mesh,
        hlc,
        UserCert {
            local: a.local.clone(),
            mailbox: a.mailbox,
            uik_pk: a.uik_pk,
            prev: None,
            kind: UserCertKind::NewAccount,
            rot_sig: None,
            moved: None,
        },
    )
}

/// Whether kept NodeKeys still serve: this node signed them for its current
/// keys and release epoch, and they stay valid for more than 30 days.
fn node_keys_hold(bytes: &[u8], me: &NodeIdentity, now: u64, limits: &Limits) -> bool {
    own_node_keys(bytes, me, limits)
        && HeldKeys::new(bytes.to_vec(), limits).is_some_and(|k| k.serve(now))
}

/// Whether `bytes` are NodeKeys this node signed for its current keys and
/// release epoch, whatever their window.
fn own_node_keys(bytes: &[u8], me: &NodeIdentity, limits: &Limits) -> bool {
    let Ok(obj) = SignedObject::decode(bytes, limits) else {
        return false;
    };
    let Ok(nk) = sig::verify::<NodeKeys>(&obj, &me.signing.public_key(), &me.mesh, limits) else {
        return false;
    };
    let k = nk.body();
    let release = me.release.public_key().0.to_vec();
    k.epoch == me.release_epoch
        && k.suite == 1
        && k.handshake_pk == me.signing.public_key().to_bytes().to_vec()
        && k.release_pk == release
        && k.bundle_pk == release
}

fn sign_with<B: Body>(
    key: &SigningKey,
    mesh: &MeshId,
    hlc: u64,
    body: B,
) -> Result<SignedObject, mm_crypto::CryptoError> {
    sig::sign(key, &Statement::new(*mesh, key.kid(), hlc, Seq::None, body))
}

fn respond(result: Result<Value, Refuse>) -> Response {
    match result {
        Ok(v) => Response::ok(v),
        Err(Refuse(code, why)) => {
            tracing::debug!(code, "request refused: {why}");
            Response::error(code)
        }
    }
}

impl MailCore {
    /// Answers one request from `peer` at once: what a session to this
    /// node gets (see [`crate::client::QuicHomeNode::in_process`]).
    pub fn handle_now(&self, peer: PeerId, request: &Request) -> Response {
        let r = if self.is_device(&peer) {
            self.device_request(Kid(peer.0), request)
        } else {
            self.node_request(peer, request)
        };
        respond(r)
    }
}

impl Service for MailCore {
    fn time_settled(&self) {
        self.sign_held_back();
        // What a start left to judge by settled time: the pass over stored
        // submissions, then mail kept for a Pull.
        self.requeue_stored();
        self.settle_pending_local();
    }

    fn is_device(&self, peer: &PeerId) -> bool {
        self.devices
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&peer.0)
    }

    fn may_read_blob(&self, peer: &PeerId, root: &[u8; 32]) -> bool {
        let Ok(Some(dev)) = self.store().device(&Kid(peer.0)) else {
            return false;
        };
        // Pinned for the device's mailbox, and with a manifest whole and
        // checked against its root.
        self.node.get().is_some_and(|n| {
            n.blob_pinned(root, &dev.mailbox.0).unwrap_or(false)
                && n.blob_state(root)
                    .ok()
                    .flatten()
                    .is_some_and(|st| st.manifest_complete)
        })
    }

    fn handle(&self, peer: PeerId, request: Request) -> BoxFuture<Response> {
        Box::pin(std::future::ready(self.handle_now(peer, &request)))
    }

    fn node_session(&self, session: &Session) {
        let n = Neighbour {
            session: session.clone(),
            outbox: Arc::default(),
        };
        {
            let mut s = lock(&self.sessions);
            s.retain(|x| !x.session.is_closed());
            s.push(n.clone());
        }
        // Every record that may go to a peer, sealed (one stored before
        // versions were sealed stays here). It can outgrow one frame: in
        // batches, as a flood.
        let records = self.keyed(self.sealed_records());
        self.send_records(&n, &records);
    }
}

impl MailCore {
    /// Checks a DeviceCert against the account it names: signed by the
    /// account's UIK and within its validity.
    fn check_device_cert(
        &self,
        device_cert: &SignedObject,
    ) -> Result<(&Account, mm_crypto::sig::Verified<DeviceCert>, PublicKey), String> {
        let dc = device_cert
            .parse::<DeviceCert>(&self.limits)
            .map_err(|e| e.to_string())?;
        let account = self
            .accounts
            .get(&dc.body.mailbox)
            .ok_or("no such account here")?;
        let uik = PublicKey::from_bytes(&account.uik_pk).map_err(|e| e.to_string())?;
        let dc = sig::verify::<DeviceCert>(device_cert, &uik, &self.me.mesh, &self.limits)
            .map_err(|e| e.to_string())?;
        let now = self.clock.now_ms();
        if now + DAY_MS < dc.body().not_before || now > dc.body().not_after + DAY_MS {
            return Err("device certificate outside its validity".into());
        }
        let device_pk = PublicKey::from_bytes(&dc.body().device_pk).map_err(|e| e.to_string())?;
        publishable_kem(dc.body().suite, &dc.body().kem_pk).map_err(|e| e.to_string())?;
        Ok((account, dc, device_pk))
    }
}

impl DeviceGate for MailCore {
    fn device_key(&self, device_cert: &SignedObject) -> Result<PublicKey, String> {
        self.check_device_cert(device_cert).map(|(_, _, pk)| pk)
    }

    fn admit_device(
        &self,
        device_cert: &SignedObject,
        key_bundle: Option<&SignedObject>,
    ) -> Result<PublicKey, String> {
        let (account, dc, device_pk) = self.check_device_cert(device_cert)?;
        let uik = PublicKey::from_bytes(&account.uik_pk).map_err(|e| e.to_string())?;
        let mut changed = false;
        if let Some(kb) = key_bundle {
            let kb = sig::verify::<KeyBundle>(kb, &uik, &self.me.mesh, &self.limits)
                .map_err(|e| e.to_string())?;
            publishable_kem(kb.body().suite, &kb.body().mek_pk).map_err(|e| e.to_string())?;
            changed |= self
                .store()
                .put_bundle(&account.mailbox, kb.body().epoch, &kb.object().to_bytes())
                .map_err(|e| e.to_string())?;
        }
        let kid = device_pk.kid();
        // Every certificate a device presents is held, by `oid`, for the
        // choice at release (design v1.4 row 30); the directory's copy is
        // only the newest that is valid now, so an older one presented
        // again does not replace it, nor does one that is not valid yet
        // replace one that is.
        self.store()
            .put_device_cert(
                &device_cert.oid(),
                &kid,
                &account.mailbox,
                &device_cert.to_bytes(),
            )
            .map_err(|e| e.to_string())?;
        changed |= self
            .keep_newest_device_cert(account, &kid, &dc)
            .map_err(|Refuse(_, why)| why)?;
        self.devices
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(kid.0);
        if changed {
            let _ = self.store().bump_version(&account.mailbox);
            self.publish_local(&account.mailbox);
        }
        Ok(device_pk)
    }
}

/// Chunk lists a mailbox may have under way at once (ChunkPut).
const MAX_UPLOADS_PER_MAILBOX: usize = 16;

/// A device upload's chunk list, until it is whole (ChunkPut).
#[derive(Debug)]
struct PendingUpload {
    count: u64,
    chunk_size: u64,
    ids: Vec<[u8; 32]>,
    /// When it began, in the order lists began.
    order: u64,
}

/// ChunkPut's answer: what is held of an object.
fn put_answer(st: &mm_node::BlobState) -> Value {
    let mut bitmap = vec![0u8; st.count.div_ceil(8) as usize];
    for i in &st.held {
        if let Some(b) = bitmap.get_mut((i / 8) as usize) {
            *b |= 0x80 >> (i % 8);
        }
    }
    Value::map([
        (0, Value::bytes(bitmap)),
        (1, Value::Uint(st.manifest_have)),
        (
            2,
            Value::Array(
                st.partial
                    .iter()
                    .map(|(i, have)| Value::map([(0, Value::Uint(*i)), (1, Value::Uint(*have))]))
                    .collect(),
            ),
        ),
        (3, Value::Bool(st.complete())),
    ])
}

/// The node's item codec over the real formats (design §20.1): Envelopes
/// (mail) and ReceiptEnvelopes (receipts), checked in full at every hop.
#[derive(Debug, Clone)]
pub struct MailCodec {
    core: Arc<MailCore>,
}

impl MailCodec {
    pub fn new(core: Arc<MailCore>) -> Self {
        Self { core }
    }

    fn key(&self, signer: &NodeId) -> Option<PublicKey> {
        if *signer == self.core.me.id() {
            Some(self.core.me.signing.public_key())
        } else {
            self.core.trust.node_key(signer)
        }
    }
}

impl ItemCodec for MailCodec {
    fn id(&self, bytes: &[u8]) -> ItemId {
        match SignedObject::decode(bytes, &self.core.limits) {
            Ok(o) => ItemId(o.oid().0),
            Err(_) => ItemId(Sha256::digest(bytes).into()),
        }
    }

    fn parse(&self, bytes: &[u8]) -> Result<ItemMeta, ItemError> {
        let limits = &self.core.limits;
        let mesh = &self.core.me.mesh;
        let obj =
            SignedObject::decode(bytes, limits).map_err(|e| ItemError::Malformed(e.to_string()))?;
        let signer = obj
            .header(limits)
            .map_err(|e| ItemError::Malformed(e.to_string()))?
            .signer;
        let key = self.key(&signer).ok_or(ItemError::BadSignature)?;
        match obj.t() {
            ObjectType::Envelope => {
                let env = sig::verify::<Envelope>(&obj, &key, mesh, limits)
                    .map_err(|_| ItemError::BadSignature)?;
                let e = env.body();
                if e.prio > 3 {
                    return Err(ItemError::Malformed("prio".into()));
                }
                cnode::check_msg_id(&e.body_salt, &e.key_commit, &e.body, &e.msg_id)
                    .map_err(|_| ItemError::Malformed("msg_id".into()))?;
                self.core
                    .note_envelope(ItemId(obj.oid().0), e.msg_id, e.ttl);
                Ok(ItemMeta {
                    kind: ItemKind::Mail,
                    origin: PeerId(signer.0),
                    dest: PeerId(e.dest.0),
                    ttl_ms: e.ttl,
                    prio: e.prio,
                    mailboxes: Vec::new(),
                    chunks: e
                        .attachments
                        .iter()
                        .map(|a| mm_node::chunks::ChunkRef {
                            root: a.root,
                            count: a.count,
                            chunk_size: a.chunk_size,
                        })
                        .collect(),
                    accepts: Vec::new(),
                })
            }
            ObjectType::ReceiptEnvelope => {
                let re = sig::verify::<ReceiptEnvelope>(&obj, &key, mesh, limits)
                    .map_err(|_| ItemError::BadSignature)?;
                let r = re.body();
                // Key 22 names the Envelope this one accepts; mm-node
                // counts it only when the signer is that Envelope's dest
                // (§20.1).
                let accepts: Vec<ItemId> = r.accepts.iter().map(|e| ItemId(e.0)).collect();
                Ok(ItemMeta {
                    kind: ItemKind::Receipt,
                    origin: PeerId(signer.0),
                    dest: PeerId(r.dest.0),
                    ttl_ms: r.ttl,
                    prio: 0,
                    mailboxes: Vec::new(),
                    chunks: Vec::new(),
                    accepts,
                })
            }
            _ => Err(ItemError::Malformed("not a routable item".into())),
        }
    }

    fn accept_receipt(&self, _id: ItemId, _meta: &ItemMeta, _filed_by: PeerId) -> Option<Vec<u8>> {
        None
    }

    fn ttl_bounce(
        &self,
        id: ItemId,
        bytes: &[u8],
        meta: &ItemMeta,
    ) -> Option<([u8; 16], ItemId, Vec<u8>)> {
        if meta.kind != ItemKind::Mail {
            return None;
        }
        let (mailbox, oid, data) = self.core.ttl_bounce(&Oid(id.0), bytes)?;
        Some((mailbox, ItemId(oid.0), data))
    }

    fn filed(
        &self,
        id: ItemId,
        bytes: &[u8],
        meta: &ItemMeta,
        _filed_by: PeerId,
        _newly: bool,
    ) -> Result<Option<Vec<u8>>, NotFiled> {
        match meta.kind {
            ItemKind::Mail => self.core.file_envelope(&id, bytes),
            ItemKind::Receipt => self.core.file_receipts(bytes).map(|()| None),
        }
        .map_err(|_| NotFiled)
    }
}
