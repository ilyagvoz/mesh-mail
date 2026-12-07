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

pub mod store;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};

use mm_core::MessageId;
use mm_core::ids::{Kid, MailboxId, MeshId, NodeId, Oid};
use mm_core::object::{Body, ObjectType, Seq, SignedObject, Statement};
use mm_core::params::Limits;
use mm_core::types::{
    AcceptReceipt, BlobRef, Bounce, DeliveryReceipt, DeviceCert, Envelope, Grant, IncomingMail,
    KeyBundle, NodeKeys, ReceiptEnvelope, ReceiptItem, ReceiptItemKind, SentCopy, Stamp, StampKind,
    Submission, SubmissionDest, SubmissionDests, SubmissionReceipt, Submit, UserCert, UserCertKind,
    Which,
};
use mm_crypto::sig::{self, PublicKey, Signer, SigningKey};
use mm_crypto::{KemPublicKey, KemSecretKey, node as cnode, receipt as creceipt};
use mm_net::cbor::Value;
use mm_net::{PeerId, Request, Response, Session};
use mm_node::item::{ItemError, ItemId, ItemKind, ItemMeta};
use mm_node::{BoxFuture, Clock, ItemCodec, NodeHandle, Service, Spawner};
use sha2::{Digest, Sha256};

use crate::devauth::DeviceGate;
use crate::proto::{self, Material, NodeEntry, WireEntry, kind, op, status};
use store::{DeviceRow, EscrowRow, MailStore, NewEntry};

const DAY_MS: u64 = 86_400_000;

/// The largest Submission frame body accepted (inline bodies only).
const MAX_SUBMISSION: usize = 256 * 1024;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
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

/// Hybrid logical clock (design §13.1): milliseconds in the high 48 bits.
#[derive(Debug, Default)]
struct Hlc {
    last: u64,
}

impl Hlc {
    fn tick(&mut self, now_ms: u64) -> u64 {
        let t = (now_ms << 16).max(self.last + 1);
        self.last = t;
        t
    }
}

/// Why a device request failed: a status code for the response.
#[derive(Debug)]
struct Refuse(u64, String);

impl From<rusqlite::Error> for Refuse {
    fn from(e: rusqlite::Error) -> Self {
        Refuse(status::INTERNAL, format!("store: {e}"))
    }
}

impl From<proto::WireError> for Refuse {
    fn from(e: proto::WireError) -> Self {
        Refuse(status::BAD_REQUEST, e.to_string())
    }
}

fn invalid(why: impl fmt::Display) -> Refuse {
    Refuse(status::INVALID_OBJECT, why.to_string())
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
    /// Live sessions to neighbour nodes, for flooding directory records.
    sessions: Mutex<Vec<Session>>,
    /// This node's signed NodeKeys (its release key).
    node_keys: Vec<u8>,
    /// Each node's newest release key seen in a checked record (and this
    /// node's own), for sealing ReceiptEnvelopes to it (§11.7).
    release_keys: RwLock<HashMap<NodeId, (u64, KemPublicKey)>>,
    /// The message of each Envelope that passed this node, until its
    /// `ttl`: a relay sees it in clear, and it names an acceptance's
    /// message for [`MailCore::relayed_receipts`].
    envelope_msgs: Mutex<HashMap<ItemId, (MessageId, u64)>>,
    stats: Mutex<MailStats>,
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
    /// has none yet.
    pub fn open(
        me: NodeIdentity,
        accounts: Vec<Account>,
        data_dir: &Path,
        trust: Arc<dyn MeshTrust>,
        clock: Arc<dyn Clock>,
        spawn: Spawner,
    ) -> Result<Arc<Self>, String> {
        std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
        let store = MailStore::open(&data_dir.join("mail.db")).map_err(|e| e.to_string())?;
        let limits = Limits::default();
        let now = clock.now_ms();
        let mut hlc = Hlc::default();
        let keys_hlc = hlc.tick(now);
        let node_keys = sign_with(
            &me.signing,
            &me.mesh,
            keys_hlc,
            NodeKeys {
                epoch: me.release_epoch,
                suite: 1,
                handshake_pk: me.signing.public_key().to_bytes().to_vec(),
                release_pk: me.release.public_key().0.to_vec(),
                not_before: now.saturating_sub(DAY_MS),
                not_after: now + 365 * DAY_MS,
                bundle_pk: me.release.public_key().0.to_vec(),
            },
        )
        .map_err(|e| e.to_string())?
        .to_bytes();
        for a in &accounts {
            if store
                .user_cert(&a.mailbox)
                .map_err(|e| e.to_string())?
                .is_none()
            {
                let cert = sign_with(
                    &me.signing,
                    &me.mesh,
                    hlc.tick(now),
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
                .map_err(|e| e.to_string())?;
                store
                    .set_user_cert(&a.mailbox, &cert.to_bytes())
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
            node_keys,
            release_keys: RwLock::new(release_keys),
            envelope_msgs: Mutex::new(HashMap::new()),
            stats: Mutex::new(MailStats::default()),
        }))
    }

    /// Hands the core its running node (once, right after the node starts),
    /// and queues again the Envelopes of every stored submission, so a
    /// crash between storing a submission and queuing it loses nothing.
    pub fn attach(&self, node: NodeHandle) {
        let _ = self.node.set(node);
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
    fn requeue_unknown(&self, stored: Vec<Vec<u8>>) -> Result<(), Refuse> {
        let Some(node) = self.node.get() else {
            return Err(Refuse(status::INTERNAL, "node not attached".into()));
        };
        let now = self.clock.now_ms();
        let mut lost = Vec::new();
        for env in stored {
            let Ok(obj) = SignedObject::decode(&env, &self.limits) else {
                continue;
            };
            let live = obj
                .parse::<Envelope>(&self.limits)
                .is_ok_and(|e| e.body.ttl > now);
            let eid = ItemId(obj.oid().0);
            let held = node
                .lookup(&eid)
                .map_err(|e| Refuse(status::INTERNAL, e.to_string()))?;
            if live && matches!(held, mm_node::Held::Unknown) {
                lost.push(env);
            }
        }
        if !lost.is_empty() {
            tracing::info!(node = %self.me.name, n = lost.len(), "queuing stored Envelopes again");
        }
        self.queue(&lost)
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

    fn store(&self) -> MutexGuard<'_, MailStore> {
        lock(&self.store)
    }

    fn tick(&self) -> u64 {
        lock(&self.hlc).tick(self.clock.now_ms())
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

    fn local_material(&self, mailbox: &MailboxId) -> Result<Option<(u64, Material)>, Refuse> {
        let store = self.store();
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
                node_keys: self.node_keys.clone(),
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

    fn lookup(&self, addresses: &[String]) -> Vec<Vec<u8>> {
        let all = self.records();
        if addresses.is_empty() {
            return all.into_iter().map(|(_, _, m)| m).collect();
        }
        addresses
            .iter()
            .filter_map(|a| all.iter().find(|(addr, _, _)| addr == a))
            .map(|(_, _, m)| m.clone())
            .collect()
    }

    /// Checks a record learned from another node: its UserCert is signed
    /// by the allied node its address names, its DeviceCerts and KeyBundle
    /// by the user's identity key, its NodeKeys by the same node.
    fn check_material(&self, m: &Material) -> Result<(), String> {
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
        let uik = PublicKey::from_bytes(&uc.body().uik_pk).map_err(|e| e.to_string())?;
        for d in &m.device_certs {
            let d = SignedObject::decode(d, &self.limits).map_err(|e| e.to_string())?;
            sig::verify::<DeviceCert>(&d, &uik, &self.me.mesh, &self.limits)
                .map_err(|e| e.to_string())?;
        }
        let kb = SignedObject::decode(&m.key_bundle, &self.limits).map_err(|e| e.to_string())?;
        sig::verify::<KeyBundle>(&kb, &uik, &self.me.mesh, &self.limits)
            .map_err(|e| e.to_string())?;
        let nk = SignedObject::decode(&m.node_keys, &self.limits).map_err(|e| e.to_string())?;
        let nk = sig::verify::<NodeKeys>(&nk, &node_key, &self.me.mesh, &self.limits)
            .map_err(|e| e.to_string())?;
        if let Ok(pk) = KemPublicKey::from_slice(&nk.body().release_pk) {
            keep_newest(
                &mut self.release_keys.write().unwrap_or_else(|e| e.into_inner()),
                signer,
                nk.body().epoch,
                pk,
            );
        }
        Ok(())
    }

    /// Takes in directory records from a neighbour; returns those that were
    /// new here, to pass on.
    fn absorb(&self, records: &[(u64, Vec<u8>)]) -> Vec<(u64, Vec<u8>)> {
        let mut fresh = Vec::new();
        for (version, bytes) in records {
            let Ok(m) = Material::decode(bytes) else {
                continue;
            };
            if self.accounts.contains_key(&m.mailbox) {
                continue;
            }
            if let Err(why) = self.check_material(&m) {
                tracing::debug!(node = %self.me.name, "directory record refused: {why}");
                continue;
            }
            if let Ok(true) = self.store().put_remote(&m.address, *version, bytes) {
                fresh.push((*version, bytes.clone()));
            }
        }
        fresh
    }

    fn delta_request(records: &[(u64, Vec<u8>)]) -> Request {
        Request::new(
            op::STATE_DELTA,
            Value::map([(
                0,
                Value::Array(
                    records
                        .iter()
                        .map(|(v, m)| {
                            Value::map([(0, Value::Uint(*v)), (1, Value::bytes(m.clone()))])
                        })
                        .collect(),
                ),
            )]),
        )
    }

    /// Sends records to every live neighbour.
    fn flood(&self, records: Vec<(u64, Vec<u8>)>) {
        if records.is_empty() {
            return;
        }
        let sessions: Vec<Session> = {
            let mut s = lock(&self.sessions);
            s.retain(|x| !x.is_closed());
            s.clone()
        };
        let req = Self::delta_request(&records);
        for s in sessions {
            let req = req.clone();
            (self.spawn)(Box::pin(async move {
                let _ = s
                    .call(
                        &req,
                        mm_net::rpc::prio::STATE,
                        std::time::Duration::from_secs(60),
                    )
                    .await;
            }));
        }
    }

    fn publish_local(&self, mailbox: &MailboxId) {
        if let Ok(Some((v, m))) = self.local_material(mailbox) {
            self.flood(vec![(v, m.encode())]);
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
            self.requeue_unknown(envelopes)?;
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
        // The device rebuilds these bodies from its sent copy (§11.3
        // "Rebuilding the Envelopes"): every Envelope at one hlc, the
        // SubmissionReceipt's envelope_hlc.
        let hlc = self.tick();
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
        let dests_blob = self.put_dests(dests)?;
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
        {
            let mut st = self.store();
            let tx = st.tx()?;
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
        // A failure here fails the call, so the device submits again and
        // the repeat queues what is missing.
        self.queue(&env_bytes)?;
        Ok(Value::map([(0, Value::bytes(receipt_bytes))]))
    }

    /// Stores a Submission's destination list as a chunked blob, for the
    /// sent copy (§12.1 kind 6).
    fn put_dests(&self, dests: &[SubmissionDest]) -> Result<BlobRef, Refuse> {
        let node = self
            .node
            .get()
            .ok_or_else(|| Refuse(status::INTERNAL, "node not attached".into()))?;
        let bytes = mm_core::cbor::encode(&SubmissionDest::list_value(dests));
        let internal = |e: mm_node::NodeError| Refuse(status::INTERNAL, e.to_string());
        let r = node.put_blob(&bytes).map_err(internal)?;
        Ok(BlobRef {
            root: r.root,
            count: r.count,
            total: bytes.len() as u64,
        })
    }

    /// Hands items to the node to route (or file, if addressed here).
    /// Every item is tried; the first failure is returned.
    fn queue(&self, items: &[Vec<u8>]) -> Result<(), Refuse> {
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
        if *origin == self.me.id() {
            return self.file_receipt_items(&items);
        }
        let envelopes = self.receipt_envelopes(origin, ttl, &items, None, self.tick())?;
        self.queue(
            &envelopes
                .iter()
                .map(SignedObject::to_bytes)
                .collect::<Vec<_>>(),
        )
    }

    /// ReceiptEnvelopes to `dest` carrying `items`, at most 32 each, sealed
    /// and padded to `dest`'s release key (§11.7). `accepts` (key 22) names
    /// the Envelope whose acceptance they carry.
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
            .map(|batch| {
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
                        accepts,
                    },
                )
            })
            .collect()
    }

    // ----- destination (design §11.4) -----

    /// Files an Envelope addressed here. Returns the ReceiptEnvelope to
    /// route back to its origin (`None` when the origin is this node, whose
    /// sender's log gets the acceptances directly); a list of more than 32
    /// entries needs more than one, and the others are queued. Idempotent:
    /// an Envelope filed before gets its stored ReceiptEnvelopes again,
    /// byte for byte.
    pub fn file_envelope(&self, eid: &ItemId, bytes: &[u8]) -> Option<Vec<u8>> {
        match self.try_file_envelope(&Oid(eid.0), bytes) {
            Ok(r) => r,
            Err(Refuse(code, why)) => {
                tracing::warn!(node = %self.me.name, code, "filing failed: {why}");
                None
            }
        }
    }

    fn try_file_envelope(&self, eid: &Oid, bytes: &[u8]) -> Result<Option<Vec<u8>>, Refuse> {
        let obj = SignedObject::decode(bytes, &self.limits).map_err(invalid)?;
        let origin = obj.header(&self.limits).map_err(invalid)?.signer;
        if let Some(stored) = self.store().filed_envelope(eid)? {
            if origin == self.me.id() {
                return Ok(None);
            }
            return Ok(self.hand_back(split_stored(&stored)));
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
        let hlc = self.tick();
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
        {
            let mut st = self.store();
            let tx = st.tx()?;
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
                        store::append(
                            &tx,
                            &[NewEntry {
                                mailbox: entry.mailbox,
                                kind: kind::INCOMING,
                                body: mm_core::cbor::encode(&incoming.to_value()),
                                dedup: e.msg_id.0.to_vec(),
                            }],
                            hlc,
                        )?;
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
            if origin == self.me.id() {
                store::put_filed_envelope(&tx, eid, &[])?;
                tx.commit()?;
                drop(st);
                lock(&self.stats).envelopes_filed += 1;
                self.file_receipt_items(&items)?;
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
            Ok(self.hand_back(envelopes))
        }
    }

    /// The first ReceiptEnvelope to hand back to the node; any others are
    /// queued.
    fn hand_back(&self, mut envelopes: Vec<Vec<u8>>) -> Option<Vec<u8>> {
        if envelopes.is_empty() {
            return None;
        }
        let first = envelopes.remove(0);
        // Already logged; the stored copies are handed back again on a
        // repeat of this Envelope.
        let _ = self.queue(&envelopes);
        Some(first)
    }

    /// Files the items of a ReceiptEnvelope addressed here (this node is
    /// the messages' origin) into their senders' logs. The node checked
    /// its signature when it parsed it; here its items are opened with
    /// this node's release key (§11.7). Statements a node signs must be
    /// signed by the ReceiptEnvelope's signer; a device's statements are
    /// checked by the sender's devices, which hold the keys.
    pub fn file_receipts(&self, bytes: &[u8]) {
        let result = self
            .open_receipts(bytes)
            .and_then(|items| self.file_receipt_items(&items));
        if let Err(Refuse(code, why)) = result {
            tracing::warn!(node = %self.me.name, code, "receipts not filed: {why}");
        }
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

    fn file_receipt_items(&self, items: &[ReceiptItem]) -> Result<(), Refuse> {
        let mut st_store = self.store();
        let mut new = Vec::new();
        for item in items {
            let Some((sender, _)) = st_store.origin_of(&item.msg_id)? else {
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
        if !new.is_empty() {
            let hlc = self.tick();
            let tx = st_store.tx()?;
            store::append(&tx, &new, hlc)?;
            tx.commit()?;
            lock(&self.stats).receipts_filed += new.len() as u64;
        }
        Ok(())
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
        // The grant is sealed to the KEM key of the DeviceCert the
        // ReleaseReceipt carries (design v1.4 rows 30 and 31): the device's
        // enrolled certificate, checked again against its account's UIK.
        let account = self
            .accounts
            .get(&dev.mailbox)
            .ok_or_else(|| Refuse(status::FORBIDDEN, "no such account here".into()))?;
        let uik = PublicKey::from_bytes(&account.uik_pk).map_err(invalid)?;
        let cert = sig::verify::<DeviceCert>(&cert, &uik, &self.me.mesh, &self.limits)
            .map_err(|e| Refuse(status::INVALID_SIGNATURE, e.to_string()))?;
        let mut out = Vec::new();
        for d in proto::array_at(body, 0, "delivery receipts")? {
            let bytes = d.as_bytes().ok_or(proto::WireError("delivery receipt"))?;
            let (msg_id, result) = match self.release_one(device, &dev, &device_pk, &cert, bytes) {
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
        cert: &mm_crypto::sig::Verified<DeviceCert>,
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
        if let Some(g) = cached {
            // A repeat: the device did not get the grant, or the receipts
            // may not have been queued before a failure or a crash. Send
            // them again; the origin files each once.
            self.resend_release_receipts(&m, &d.mailbox, &obj, &g)
                .map_err(|e| (m, e))?;
            return Ok((m, g));
        }
        let row = self
            .store()
            .escrow(&m, &d.mailbox)
            .map_err(|e| (m, e.into()))?
            .ok_or((m, Refuse(status::NOT_FOUND, "nothing escrowed".into())))?;
        if row.accept_oid != d.accept || row.wrap_hash != d.wrap_hash {
            return Err((m, invalid("receipt does not match the filing")));
        }
        let release = cnode::release_grant(&row.k2, Which::K2, d, device, cert, &self.me.mesh)
            .map_err(|e| (m, Refuse(status::INTERNAL, e.to_string())))?;
        let rr = cnode::release_receipt(obj.oid(), d, *device, Which::K2, &release);
        let hlc = self.tick();
        let rr = self.sign(hlc, rr).map_err(|e| (m, e))?;
        let grant = Grant {
            msg_id: m,
            mailbox: d.mailbox,
            which: Which::K2,
            enc: release.grant.enc.clone(),
            ct: release.grant.ct.clone(),
            release: rr.clone(),
        };
        let grant_bytes = mm_core::cbor::encode(&grant.to_value());
        {
            let mut st = self.store();
            let tx = st.tx().map_err(|e| (m, e.into()))?;
            store::put_release(&tx, &m, &d.mailbox, device, Which::K2 as u8, &grant_bytes)
                .map_err(|e| (m, e.into()))?;
            tx.commit().map_err(|e| (m, e.into()))?;
        }
        lock(&self.stats).releases += 1;
        let ttl = self.clock.now_ms() + 30 * DAY_MS;
        self.send_receipts(
            &row.origin,
            ttl,
            vec![
                ReceiptItem {
                    msg_id: m,
                    kind: ReceiptItemKind::Statement,
                    data: obj.to_bytes(),
                    stamp: None,
                    mailbox: Some(d.mailbox),
                },
                ReceiptItem {
                    msg_id: m,
                    kind: ReceiptItemKind::Statement,
                    data: rr.to_bytes(),
                    stamp: None,
                    mailbox: Some(d.mailbox),
                },
            ],
        )
        .map_err(|e| (m, e))?;
        Ok((m, grant_bytes))
    }

    /// Sends a stored release's DeliveryReceipt and ReleaseReceipt to the
    /// origin again.
    fn resend_release_receipts(
        &self,
        m: &MessageId,
        mailbox: &MailboxId,
        delivery: &SignedObject,
        grant_bytes: &[u8],
    ) -> Result<(), Refuse> {
        let row = self.store().escrow(m, mailbox)?;
        let Some(row) = row else {
            return Ok(());
        };
        let grant = mm_core::cbor::decode(grant_bytes, self.limits.max_object_bytes)
            .ok()
            .and_then(|v| Grant::from_value(&v, &self.limits).ok())
            .ok_or_else(|| Refuse(status::INTERNAL, "stored grant does not decode".into()))?;
        let item = |data: Vec<u8>| ReceiptItem {
            msg_id: *m,
            kind: ReceiptItemKind::Statement,
            data,
            stamp: None,
            mailbox: Some(*mailbox),
        };
        self.send_receipts(
            &row.origin,
            self.clock.now_ms() + 30 * DAY_MS,
            vec![item(delivery.to_bytes()), item(grant.release.to_bytes())],
        )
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
            // again; the origin files it once.
            let row = self.store().escrow(&msg_id, &dev.mailbox)?;
            if let Some(row) = row {
                let stamp = SignedObject::decode(&stamp_bytes, &self.limits).map_err(invalid)?;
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
            self.tick(),
            Stamp {
                digest,
                msg_id: Some(msg_id),
                mailbox: dev.mailbox,
                kind: StampKind::Receipt,
            },
        )?;
        let stamp_bytes = stamp.to_bytes();
        {
            let mut st = self.store();
            let tx = st.tx()?;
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

    // ----- pull (design §12.2) -----

    fn pull(&self, device: &Kid, body: &Value) -> Result<Value, Refuse> {
        let dev = self
            .store()
            .device(device)?
            .ok_or_else(|| Refuse(status::FORBIDDEN, "device not enrolled".into()))?;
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
        let (rows, more) = store.entries(&dev.mailbox, after, max_items, max_bytes)?;
        let last = rows.last().map_or(after, |r| r.0);
        let entries = rows
            .into_iter()
            .map(|(seq, kind, filed_hlc, body)| {
                WireEntry {
                    seq,
                    kind,
                    filed_hlc,
                    body,
                }
                .to_value()
            })
            .collect();
        Ok(Value::map([
            (0, Value::Array(entries)),
            (1, Value::bytes(epoch)),
            (2, Value::Uint(last)),
            (3, Value::Bool(more)),
            (4, Value::Array(vec![])),
        ]))
    }

    fn device_request(&self, device: Kid, req: &Request) -> Result<Value, Refuse> {
        match req.op {
            op::PULL => self.pull(&device, &req.body),
            op::ACK => Ok(Value::Null),
            op::SUBMIT => self.submit(&device, &req.body),
            op::RELEASE => self.release(&device, &req.body),
            op::SEND_RECEIPT => self.send_receipt(&device, &req.body),
            op::LOOKUP => {
                let addrs: Vec<String> = proto::array_at(&req.body, 0, "addresses")?
                    .iter()
                    .filter_map(|a| a.as_text().map(str::to_owned))
                    .collect();
                Ok(Value::map([(
                    0,
                    Value::Array(self.lookup(&addrs).into_iter().map(Value::bytes).collect()),
                )]))
            }
            op::GET_OBJECTS => Ok(Value::map([(
                0,
                Value::Array(self.trust.nodes().iter().map(NodeEntry::to_value).collect()),
            )])),
            _ => Err(Refuse(status::UNKNOWN_OP, "unknown operation".into())),
        }
    }

    fn node_request(&self, req: &Request) -> Result<Value, Refuse> {
        match req.op {
            op::STATE_DELTA => {
                let mut records = Vec::new();
                for r in proto::array_at(&req.body, 0, "records")? {
                    records.push((
                        proto::u64_at(r, 0, "version")?,
                        proto::bytes_at(r, 1, "material")?,
                    ));
                }
                let fresh = self.absorb(&records);
                self.flood(fresh);
                Ok(Value::Null)
            }
            _ => Err(Refuse(status::UNKNOWN_OP, "unknown operation".into())),
        }
    }
}

/// A NodeKeys' signer, epoch and release key, read without checking its
/// signature (for records checked when they were stored).
fn release_key_of(node_keys: &[u8], limits: &Limits) -> Option<(NodeId, u64, KemPublicKey)> {
    let obj = SignedObject::decode(node_keys, limits).ok()?;
    let signer = obj.header(limits).ok()?.signer;
    let nk = obj.parse::<NodeKeys>(limits).ok()?.body;
    Some((
        signer,
        nk.epoch,
        KemPublicKey::from_slice(&nk.release_pk).ok()?,
    ))
}

fn keep_newest(
    keys: &mut HashMap<NodeId, (u64, KemPublicKey)>,
    node: NodeId,
    epoch: u64,
    pk: KemPublicKey,
) {
    if keys.get(&node).is_none_or(|(e, _)| *e < epoch) {
        keys.insert(node, (epoch, pk));
    }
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

impl Service for MailCore {
    fn is_device(&self, peer: &PeerId) -> bool {
        self.devices
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&peer.0)
    }

    fn handle(&self, peer: PeerId, request: Request) -> BoxFuture<Response> {
        let r = if self.is_device(&peer) {
            self.device_request(Kid(peer.0), &request)
        } else {
            self.node_request(&request)
        };
        Box::pin(std::future::ready(respond(r)))
    }

    fn node_session(&self, session: &Session) {
        {
            let mut s = lock(&self.sessions);
            s.retain(|x| !x.is_closed());
            s.push(session.clone());
        }
        let records: Vec<(u64, Vec<u8>)> =
            self.records().into_iter().map(|(_, v, m)| (v, m)).collect();
        if records.is_empty() {
            return;
        }
        let req = Self::delta_request(&records);
        let s = session.clone();
        (self.spawn)(Box::pin(async move {
            let _ = s
                .call(
                    &req,
                    mm_net::rpc::prio::STATE,
                    std::time::Duration::from_secs(60),
                )
                .await;
        }));
    }
}

impl DeviceGate for MailCore {
    fn admit_device(
        &self,
        device_cert: &SignedObject,
        key_bundle: Option<&SignedObject>,
    ) -> Result<PublicKey, String> {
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
        let mut changed = false;
        if let Some(kb) = key_bundle {
            let kb = sig::verify::<KeyBundle>(kb, &uik, &self.me.mesh, &self.limits)
                .map_err(|e| e.to_string())?;
            changed |= self
                .store()
                .put_bundle(&account.mailbox, kb.body().epoch, &kb.object().to_bytes())
                .map_err(|e| e.to_string())?;
        }
        let kid = device_pk.kid();
        changed |= self
            .store()
            .put_device(
                &kid,
                &DeviceRow {
                    mailbox: account.mailbox,
                    cert: device_cert.to_bytes(),
                    kem: dc
                        .body()
                        .kem_pk
                        .as_slice()
                        .try_into()
                        .map_err(|_| "the device's KEM key is not a suite-1 key")?,
                },
            )
            .map_err(|e| e.to_string())?;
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

    fn filed(
        &self,
        id: ItemId,
        bytes: &[u8],
        meta: &ItemMeta,
        _filed_by: PeerId,
        _newly: bool,
    ) -> Option<Vec<u8>> {
        match meta.kind {
            ItemKind::Mail => self.core.file_envelope(&id, bytes),
            ItemKind::Receipt => {
                self.core.file_receipts(bytes);
                None
            }
        }
    }
}
