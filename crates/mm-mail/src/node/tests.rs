//! The mail service's retry, filing and admission paths on one node, with
//! the real crypto on both sides: two accounts on one node, so mail from
//! one to the other is filed locally and its receipts go straight into the
//! sender's log. Failures and interleavings are injected through
//! [`Faults`], so each case runs the same way every time.
//!
//! From the review of #26 (findings 1–5).

mod certified;
mod flood_lanes;
mod node_keys;
mod open_tx;
mod renewal;
mod row_34;
mod sealed_versions;
mod settle;

use std::net::UdpSocket;
use std::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use mm_client::{Composed, DeviceCounter, DirectoryRecord, MailCrypto, NoStatements};
use mm_core::MessageId;
use mm_core::ids::{Kid, MailboxId, MeshId, NodeId, Oid};
use mm_core::object::{ObjectType, Seq, SignedObject, Statement};
use mm_core::types::DeliveryReceipt;
use mm_crypto::KemSecretKey;
use mm_crypto::keys::MailboxKey;
use mm_crypto::sig::{self, Signer as _, SigningKey};
use mm_net::cbor::Value;
use mm_net::{PeerId, SharedSecretTrust};
use mm_node::NodeParams;
use sha2::{Digest, Sha256};

use super::{Account, MailCore, NodeIdentity, StaticTrust, kind, status};
use crate::client::{ClientDirectory, CoreCrypto, DeviceSecrets};
use crate::devauth::DeviceGate;
use crate::proto::{self, NodeEntry};
use crate::wiring::{self, MailNode, NodeSetup};

mod cloned_device;
mod self_mail;

/// What a test injects into a [`MailCore`].
#[derive(Default)]
pub(super) struct Faults {
    /// Runs once, right before a Submit, Release or SendReceipt stores its
    /// answer: a stand-in for the same call from another session that got
    /// there first.
    pub(super) before_store: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Runs once inside a first release's transaction, after it read the
    /// device's certificates and before it commits.
    pub(super) during_release: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Filing an Envelope fails this many more times (a crash or a failure
    /// after the node filed it).
    pub(super) file_envelope: AtomicU32,
    /// Making the sender's log entries for receipts fails this many more
    /// times.
    pub(super) receipt_entries: AtomicU32,
    /// Queuing a non-empty list of items fails this many more times.
    pub(super) queue: AtomicU32,
    /// Reading a Sent copy's key-9 list from the node's store fails this
    /// many more times.
    pub(super) dests_read: AtomicU32,
    /// Sending receipts to an origin fails this many more times, as it
    /// does when the origin's release key is not known here (status 5).
    pub(super) send_receipts: AtomicU32,
    /// A Release stops right after it stores its grant, before it sends
    /// the receipts (a stand-in for a crash there) this many more times.
    pub(super) stop_after_release: AtomicU32,
    /// How far the core's monotonic clock runs ahead of the real one.
    pub(super) mono_ahead_ms: AtomicU64,
    /// The records of every flood, in order, as handed to the neighbours.
    pub(super) flooded: Mutex<Vec<Batch>>,
    /// Every STATE_DELTA sent to a neighbour, in the order sent.
    pub(super) sent: Arc<Mutex<SentDeltas>>,
}

/// The STATE_DELTAs a core sent, and how many were in flight at once on
/// each session.
#[derive(Default)]
pub(super) struct SentDeltas {
    pub(super) deltas: Vec<Delta>,
    /// Per session id: in flight now, and the most ever.
    pub(super) in_flight: std::collections::HashMap<u64, (u32, u32)>,
    /// This many more deltas fail as if they timed out, unsent.
    pub(super) fail: u32,
    /// This many more deltas are answered BUSY, unsent.
    pub(super) refuse: u32,
    /// Each delta waits this long before it goes, in flight: a slow link.
    pub(super) pause: std::time::Duration,
    /// The pause after a delta failed twice, in place of the usual one.
    pub(super) requeue_wait: Option<std::time::Duration>,
}

/// One STATE_DELTA as sent.
#[derive(Clone, Debug)]
pub(super) struct Delta {
    pub(super) session: u64,
    /// The encoded frame's length.
    pub(super) frame: usize,
    pub(super) versions: Vec<u64>,
    /// Each record's address, where it decodes as one.
    pub(super) addresses: Vec<Option<String>>,
    /// The frame it had to fit, and the link rate the sender took.
    pub(super) limit: usize,
    pub(super) kbps: Option<f64>,
    pub(super) timeout: std::time::Duration,
}

/// Marks one STATE_DELTA in flight on a session until dropped, and gives
/// the answer it gets unsent, if any (see [`SentDeltas::fail`] and
/// [`SentDeltas::refuse`]), and how long it waits first (see
/// [`SentDeltas::pause`]).
pub(super) struct Sending {
    sent: Arc<Mutex<SentDeltas>>,
    session: u64,
}

impl Sending {
    pub(super) fn start(
        sent: &Arc<Mutex<SentDeltas>>,
        session: u64,
        batch: &[proto::DirRecord],
        limit: usize,
        kbps: Option<f64>,
        timeout: std::time::Duration,
    ) -> (
        Self,
        Option<Result<mm_net::Response, mm_net::session::CallError>>,
        std::time::Duration,
    ) {
        let frame = mm_net::frame::encode(&MailCore::delta_request(batch).to_value()).len();
        let mut s = sent.lock().unwrap();
        let faked = if s.fail > 0 {
            s.fail -= 1;
            Some(Err(mm_net::session::CallError::Timeout))
        } else if s.refuse > 0 {
            s.refuse -= 1;
            Some(Ok(mm_net::Response::error(mm_net::rpc::status::BUSY)))
        } else {
            None
        };
        s.deltas.push(Delta {
            session,
            frame,
            versions: batch.iter().map(|r| r.version).collect(),
            addresses: batch
                .iter()
                .map(|r| {
                    crate::proto::Material::decode(&r.material)
                        .ok()
                        .map(|m| m.address)
                })
                .collect(),
            limit,
            kbps,
            timeout,
        });
        let f = s.in_flight.entry(session).or_default();
        f.0 += 1;
        f.1 = f.1.max(f.0);
        (
            Self {
                sent: sent.clone(),
                session,
            },
            faked,
            s.pause,
        )
    }
}

impl Drop for Sending {
    fn drop(&mut self) {
        let mut s = self.sent.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = s.in_flight.get_mut(&self.session) {
            f.0 -= 1;
        }
    }
}

/// Records as one flood sends them.
pub(super) type Batch = Vec<proto::DirRecord>;

std::thread_local! {
    /// The next save of new NodeKeys on this thread fails after it wrote
    /// the keys and before it raised the versions.
    static FAIL_KEY_SAVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The next save of new NodeKeys on this thread reports a failure
    /// after its commit went through (a sync error after the write).
    static FAIL_KEY_COMMIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// This many more looks on this thread at what a failed save of
    /// NodeKeys left fail too.
    static FAIL_KEY_REREAD: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    /// The next save of new NodeKeys on this thread raises only the first
    /// version (a stand-in for a store that kept the keys apart from the
    /// other bumps).
    static SKIP_KEY_BUMP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The next save of new NodeKeys on this thread fails before its
    /// commit and leaves its transaction open, as when the rollback on
    /// drop fails too.
    static LEAVE_KEY_TX_OPEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Rolling back a transaction left open fails this many more times on
    /// this thread.
    static FAIL_ROLLBACK: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    /// Runs once on this thread right after the next commit of new
    /// NodeKeys, with the store still held.
    static AFTER_KEY_COMMIT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Called by [`super::store::MailStore::kept_node_keys`]: true while a
/// test on this thread has [`FAIL_KEY_REREAD`] left.
pub(super) fn fail_key_reread() -> bool {
    FAIL_KEY_REREAD.with(|f| f.replace(f.get().saturating_sub(1))) > 0
}

/// Called by [`super::store::MailStore::save_node_keys`]: true once if a
/// test on this thread armed [`SKIP_KEY_BUMP`].
pub(super) fn skip_key_bump() -> bool {
    SKIP_KEY_BUMP.with(|f| f.replace(false))
}

/// Called by [`super::store::MailStore::save_node_keys`] before its
/// commit: true once if a test on this thread armed [`LEAVE_KEY_TX_OPEN`].
pub(super) fn leave_key_tx_open() -> bool {
    LEAVE_KEY_TX_OPEN.with(|f| f.replace(false))
}

/// Called before a transaction left open is rolled back: fails while a
/// test on this thread has [`FAIL_ROLLBACK`] left.
pub(super) fn fail_rollback() -> rusqlite::Result<()> {
    if FAIL_ROLLBACK.with(|f| f.replace(f.get().saturating_sub(1))) > 0 {
        return Err(rusqlite::Error::InvalidParameterName(
            "injected failure to roll back".into(),
        ));
    }
    Ok(())
}

/// Called by [`super::store::MailStore::save_node_keys`] right after its
/// commit: reports a failure once if a test on this thread armed
/// [`FAIL_KEY_COMMIT`].
pub(super) fn after_key_commit() -> rusqlite::Result<()> {
    if let Some(step) = AFTER_KEY_COMMIT.with(|s| s.borrow_mut().take()) {
        step();
    }
    if FAIL_KEY_COMMIT.with(|f| f.replace(false)) {
        return Err(rusqlite::Error::InvalidParameterName(
            "injected failure reported after the commit of new NodeKeys".into(),
        ));
    }
    Ok(())
}

/// Called by [`super::store::MailStore::save_node_keys`] between its two
/// writes: fails once if a test on this thread armed [`FAIL_KEY_SAVE`] (a
/// stand-in for a crash there).
pub(super) fn between_key_save_and_bump() -> rusqlite::Result<()> {
    if FAIL_KEY_SAVE.with(|f| f.replace(false)) {
        return Err(rusqlite::Error::InvalidParameterName(
            "injected failure between saving NodeKeys and raising versions".into(),
        ));
    }
    Ok(())
}

/// Uses up one injected failure, if any is left.
pub(super) fn take(left: &AtomicU32) -> bool {
    left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
}

fn seed(label: &str) -> [u8; 32] {
    Sha256::digest(label.as_bytes()).into()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[derive(Default)]
struct Counter(u64);

impl DeviceCounter for Counter {
    fn next_dseq(&mut self) -> Result<u64, mm_client::CryptoError> {
        self.0 += 1;
        Ok(self.0)
    }
}

struct User {
    secrets: Arc<DeviceSecrets>,
    crypto: CoreCrypto,
    counter: Mutex<Counter>,
}

impl User {
    fn kid(&self) -> Kid {
        self.secrets.device.kid()
    }

    fn mailbox(&self) -> MailboxId {
        self.secrets.mailbox
    }
}

/// The wall clock moved by an offset a test sets.
#[derive(Debug, Default)]
struct TestClock {
    offset_ms: AtomicI64,
}

impl TestClock {
    fn now(&self) -> u64 {
        now_ms().saturating_add_signed(self.offset_ms.load(Ordering::SeqCst))
    }

    fn advance(&self, ms: i64) {
        self.offset_ms.fetch_add(ms, Ordering::SeqCst);
    }
}

impl mm_node::Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.now()
    }
}

/// A [`TestClock`] shared with a client.
#[derive(Debug, Clone)]
struct SharedClock(Arc<TestClock>);

impl mm_client::Clock for SharedClock {
    fn now_ms(&self) -> u64 {
        self.0.now()
    }
}

struct Fixture {
    _rt: tokio::runtime::Runtime,
    tmp: tempfile::TempDir,
    mesh: MeshId,
    node: MailNode,
    /// The node's clock.
    clock: Arc<TestClock>,
    alice: User,
    bob: User,
    /// An allied second node, n2, with one account, Carol, enrolled. It is
    /// never a neighbour of n1, so mail for it waits in n1's queue.
    remote: Option<Remote>,
}

struct Remote {
    /// Kept running for the test's length.
    _node: MailNode,
    /// Carol's directory material, as n2 publishes it.
    carol: (String, MailboxId, Vec<u8>),
}

/// An identity for node `name`, from fixed seeds.
fn identity(name: &str, mesh: MeshId) -> NodeIdentity {
    NodeIdentity {
        name: name.into(),
        mesh,
        signing: SigningKey::from_seed(&seed(&format!("node {name}"))),
        release: KemSecretKey::from_bytes(seed(&format!("release {name}"))),
        release_epoch: 1,
    }
}

/// `material` at `version` with node `node`'s seal (design v1.4 row 49),
/// as that node would send it.
fn sealed(node: &str, mesh: MeshId, version: u64, material: Vec<u8>) -> proto::DirRecord {
    let seal = identity(node, mesh)
        .signing
        .sign_bytes(&proto::seal_input(&mesh, version, &material));
    proto::DirRecord {
        version,
        material,
        seal,
    }
}

fn node_entry(name: &str) -> NodeEntry {
    let signing = SigningKey::from_seed(&seed(&format!("node {name}")));
    NodeEntry {
        id: signing.kid().0,
        key: signing.public_key().to_bytes(),
        name: name.into(),
    }
}

/// A user's mailbox and identity key, from fixed seeds.
fn user_keys(local: &str) -> (MailboxId, SigningKey) {
    let m = seed(&format!("mailbox {local}"));
    (
        MailboxId(m[..16].try_into().unwrap()),
        SigningKey::from_seed(&seed(&format!("uik {local}"))),
    )
}

fn device_secrets(local: &str, node: &str, home: Kid) -> Arc<DeviceSecrets> {
    let (mailbox, uik) = user_keys(local);
    Arc::new(DeviceSecrets {
        address: format!("{local}@{node}"),
        mailbox,
        home,
        uik,
        device: SigningKey::from_seed(&seed(&format!("device {local}"))),
        device_kem: KemSecretKey::from_bytes(seed(&format!("device kem {local}"))),
        device_name: format!("{local}'s laptop"),
        primary: true,
        meks: vec![MailboxKey {
            epoch: 1,
            secret: KemSecretKey::from_bytes(seed(&format!("mek {local}"))),
        }],
    })
}

/// Starts node `name` with accounts `locals`, allied with `allies`.
fn start(
    rt: &tokio::runtime::Runtime,
    mesh: MeshId,
    name: &str,
    locals: &[&str],
    allies: &[NodeEntry],
    dir: &std::path::Path,
    clock: Arc<TestClock>,
) -> MailNode {
    let _g = rt.enter();
    let h = rt.handle().clone();
    let me = identity(name, mesh);
    let kid = me.signing.kid();
    wiring::start_node(
        me,
        NodeSetup {
            accounts: locals
                .iter()
                .map(|local| {
                    let (mailbox, uik) = user_keys(local);
                    Account {
                        local: (*local).into(),
                        mailbox,
                        uik_pk: uik.public_key().to_bytes(),
                    }
                })
                .collect(),
            trust: Arc::new(StaticTrust::new(allies.to_vec())),
            node_auth: Arc::new(SharedSecretTrust::new(PeerId(kid.0), mesh.0, [0x42; 32])),
            // These tests date by the node's own clock from the start; the
            // hold of design v1.4 row 48 has its own (`settle`).
            params: NodeParams {
                time_settle_wait: std::time::Duration::ZERO,
                ..NodeParams::default()
            },
            seed: 1,
            hooks: Vec::new(),
            trust_store: None,
        },
        &dir.join(name),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        clock,
        Arc::new(move |f| {
            h.spawn(f);
        }),
    )
    .unwrap()
}

impl Fixture {
    fn new() -> Self {
        Self::build(false, true)
    }

    /// The fixture, plus an allied second node that n1 cannot reach.
    fn with_remote() -> Self {
        Self::build(true, true)
    }

    /// A fixture whose node is allied, or not (its own NodeCert lapsed:
    /// it is not in the trust set it holds).
    fn with_trust(self_allied: bool) -> Self {
        Self::build(false, self_allied)
    }

    fn build(remote: bool, self_allied: bool) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock::default());
        let mesh = MeshId(seed("mesh"));
        let entries: Vec<NodeEntry> = if remote {
            vec![node_entry("n1"), node_entry("n2")]
        } else {
            vec![node_entry("n1")]
        };
        let home = Kid(entries[0].id);
        // n1's own trust set: without n1 when its NodeCert lapsed.
        let n1_trust: Vec<NodeEntry> = entries
            .iter()
            .filter(|e| self_allied || e.id != entries[0].id)
            .cloned()
            .collect();
        let node = start(
            &rt,
            mesh,
            "n1",
            &["alice", "bob"],
            &n1_trust,
            tmp.path(),
            clock.clone(),
        );
        let issued = now_ms();
        let secrets: Vec<Arc<DeviceSecrets>> = ["alice", "bob"]
            .iter()
            .map(|local| device_secrets(local, "n1", home))
            .collect();
        for s in &secrets {
            let (cert, bundle) = s.enrolment(&mesh, issued);
            node.core.admit_device(&cert, Some(&bundle)).unwrap();
        }
        let remote = remote.then(|| {
            let node = start(
                &rt,
                mesh,
                "n2",
                &["carol"],
                &entries,
                tmp.path(),
                clock.clone(),
            );
            let carol = device_secrets("carol", "n2", Kid(entries[1].id));
            let (cert, bundle) = carol.enrolment(&mesh, issued);
            node.core.admit_device(&cert, Some(&bundle)).unwrap();
            let material = node
                .core
                .lookup(std::slice::from_ref(&carol.address))
                .pop()
                .expect("n2 publishes Carol's material");
            Remote {
                _node: node,
                carol: (carol.address.clone(), carol.mailbox, material),
            }
        });
        let mut materials = node.core.lookup(&[]);
        if let Some(r) = &remote {
            materials.push(r.carol.2.clone());
        }
        let user = |s: &Arc<DeviceSecrets>| {
            let dir = ClientDirectory::new(mesh);
            dir.set_nodes(&entries);
            for m in &materials {
                dir.add(m).unwrap();
            }
            let (cert, _) = s.enrolment(&mesh, issued);
            User {
                secrets: s.clone(),
                crypto: CoreCrypto::new(s.clone(), cert, dir, Box::new(mm_client::SystemClock)),
                counter: Mutex::new(Counter::default()),
            }
        };
        Self {
            alice: user(&secrets[0]),
            bob: user(&secrets[1]),
            _rt: rt,
            tmp,
            mesh,
            node,
            remote,
            clock,
        }
    }

    fn core(&self) -> &Arc<MailCore> {
        &self.node.core
    }

    /// Alice's Submission of one message to Bob.
    fn seal(&self) -> (MessageId, Vec<u8>) {
        let to = &self.bob.secrets;
        let material = self
            .core()
            .lookup(std::slice::from_ref(&to.address))
            .pop()
            .unwrap();
        self.seal_to(&to.address, to.mailbox, material)
    }

    /// Alice's Submission of one message to Carol, on n2.
    fn seal_to_carol(&self) -> (MessageId, Vec<u8>) {
        let (address, mailbox, material) = self.remote.as_ref().unwrap().carol.clone();
        self.seal_to(&address, mailbox, material)
    }

    /// Alice's Submission of one message to `address`.
    fn seal_to(
        &self,
        address: &str,
        mailbox: MailboxId,
        material: Vec<u8>,
    ) -> (MessageId, Vec<u8>) {
        let composed = Composed {
            from: self.alice.secrets.address.clone(),
            to: vec![address.to_owned()],
            cc: vec![],
            bcc: vec![],
            subject: "hello".into(),
            body: "one message".into(),
            in_reply_to: None,
            read_receipt: true,
            certified_read: false,
            created_ms: now_ms(),
            attachments: Vec::new(),
        };
        let keys = [DirectoryRecord {
            address: address.to_owned(),
            mailbox: mm_client::MailboxId(mailbox.0),
            material,
        }];
        let mut v = self
            .alice
            .crypto
            .seal(&composed, &keys, &mut *self.alice.counter.lock().unwrap())
            .unwrap();
        let v = v.remove(0);
        (v.msg_id, v.submission)
    }

    fn submit(core: &MailCore, device: &Kid, submission: &[u8]) -> Vec<u8> {
        Self::try_submit(core, device, submission)
            .unwrap_or_else(|e| panic!("submit refused: {e:?}"))
    }

    /// One Submit: the SubmissionReceipt, or the status.
    fn try_submit(core: &MailCore, device: &Kid, submission: &[u8]) -> Result<Vec<u8>, u64> {
        let answer = core
            .submit(
                device,
                &Value::map([(0, Value::bytes(submission.to_vec()))]),
            )
            .map_err(|e| e.0)?;
        Ok(proto::bytes_at(&answer, 0, "receipt").unwrap())
    }

    /// Seals and submits one message from Alice to Bob.
    fn send(&self) -> MessageId {
        let (msg_id, submission) = self.seal();
        Self::submit(self.core(), &self.alice.kid(), &submission);
        msg_id
    }

    /// The bodies of a mailbox's log entries of kind `k`.
    fn log(&self, mailbox: &MailboxId, k: u8) -> Vec<Vec<u8>> {
        let (rows, _) = self
            .core()
            .store()
            .entries(mailbox, 0, 10_000, u32::MAX)
            .unwrap();
        rows.into_iter().filter(|r| r.1 == k).map(|r| r.3).collect()
    }

    /// How many statements of type `t` Alice's log holds.
    fn statements(&self, t: ObjectType) -> usize {
        self.log(&self.alice.mailbox(), kind::STATEMENT)
            .iter()
            .filter(|b| {
                let (st, _) = proto::read_statement_body(b).unwrap();
                SignedObject::decode(&st, &self.core().limits).unwrap().t() == t
            })
            .count()
    }

    /// Bob's device checks the mail filed for him and signs a fresh
    /// DeliveryReceipt for it.
    fn delivery_receipt(&self, msg_id: &MessageId) -> Vec<u8> {
        let entry = self
            .log(&self.bob.mailbox(), kind::INCOMING)
            .pop()
            .expect("mail filed for Bob");
        let mail = mm_client::IncomingMail {
            msg_id: *msg_id,
            k3_required: false,
            entry,
        };
        self.bob
            .crypto
            .check_incoming(&mail, &mut *self.bob.counter.lock().unwrap())
            .unwrap_or_else(|e| panic!("Bob's device refused the mail: {e:?}"))
    }

    /// One Release of one DeliveryReceipt: the grant, or the status.
    fn release(core: &MailCore, device: &Kid, delivery: &[u8]) -> Result<Vec<u8>, u64> {
        let answer = core
            .release(
                device,
                &Value::map([(0, Value::Array(vec![Value::bytes(delivery.to_vec())]))]),
            )
            .unwrap_or_else(|e| panic!("release refused: {e:?}"));
        let one = &proto::array_at(&answer, 0, "results").unwrap()[0];
        match proto::u64_at(one, 2, "status").unwrap() {
            status::OK => Ok(proto::bytes_at(one, 1, "grant").unwrap()),
            code => Err(code),
        }
    }

    fn send_receipt(
        core: &MailCore,
        device: &Kid,
        msg_id: &MessageId,
        capsule: &[u8],
    ) -> Result<Vec<u8>, u64> {
        core.send_receipt(
            device,
            &Value::map([
                (0, Value::bytes(msg_id.0)),
                (1, Value::bytes(capsule.to_vec())),
            ]),
        )
        .map(|v| proto::bytes_at(&v, 0, "stamp").unwrap())
        .map_err(|e| e.0)
    }

    /// Runs `step` once, right before the next stored answer.
    fn before_store(&self, step: impl FnOnce() + Send + 'static) {
        *super::lock(&self.core().faults.before_store) = Some(Box::new(step));
    }
}

/// Finding 1, Submit: the same submission from a second session that
/// stores its answer first. Both get the stored receipt, and the message is
/// signed for, filed and logged once.
#[test]
fn racing_submit_gets_the_stored_receipt() {
    let f = Fixture::new();
    let (_, submission) = f.seal();
    let other = Arc::new(Mutex::new(None));
    {
        let (core, kid, sub, other) = (
            f.core().clone(),
            f.alice.kid(),
            submission.clone(),
            other.clone(),
        );
        f.before_store(move || {
            *other.lock().unwrap() = Some(Fixture::submit(&core, &kid, &sub));
        });
    }
    let first = Fixture::submit(f.core(), &f.alice.kid(), &submission);
    let other = other.lock().unwrap().take().expect("the racing call ran");
    assert_eq!(first, other, "two different SubmissionReceipts");
    assert_eq!(f.statements(ObjectType::SubmissionReceipt), 1);
    assert_eq!(f.log(&f.bob.mailbox(), kind::INCOMING).len(), 1);
    let stats = f.core().stats();
    assert_eq!((stats.submissions, stats.envelopes_filed), (1, 1));
}

/// Finding 1, Release: the same DeliveryReceipt released from a second
/// session first. One grant, one ReleaseReceipt at the origin.
#[test]
fn racing_release_gets_the_stored_grant() {
    let f = Fixture::new();
    let msg_id = f.send();
    let delivery = f.delivery_receipt(&msg_id);
    let other = Arc::new(Mutex::new(None));
    {
        let (core, kid, d, other) = (
            f.core().clone(),
            f.bob.kid(),
            delivery.clone(),
            other.clone(),
        );
        f.before_store(move || {
            *other.lock().unwrap() = Some(Fixture::release(&core, &kid, &d));
        });
    }
    let first = Fixture::release(f.core(), &f.bob.kid(), &delivery).unwrap();
    let other = other.lock().unwrap().take().expect("the racing call ran");
    assert_eq!(Ok(first), other, "two different grants");
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), 1);
    assert_eq!(f.statements(ObjectType::DeliveryReceipt), 1);
    assert_eq!(f.core().stats().releases, 1);
}

/// Finding 1, SendReceipt: the same receipt stamped from a second session
/// first. One Stamp.
#[test]
fn racing_send_receipt_gets_the_stored_stamp() {
    let f = Fixture::new();
    let msg_id = f.send();
    let capsule = b"a sealed read receipt".to_vec();
    let other = Arc::new(Mutex::new(None));
    {
        let (core, kid, c, other) = (
            f.core().clone(),
            f.bob.kid(),
            capsule.clone(),
            other.clone(),
        );
        f.before_store(move || {
            *other.lock().unwrap() = Some(Fixture::send_receipt(&core, &kid, &msg_id, &c));
        });
    }
    let first = Fixture::send_receipt(f.core(), &f.bob.kid(), &msg_id, &capsule).unwrap();
    let other = other.lock().unwrap().take().expect("the racing call ran");
    assert_eq!(Ok(first), other, "two different Stamps");
    assert_eq!(f.core().stats().stamps, 1);
    assert_eq!(f.log(&f.alice.mailbox(), kind::READ_CAPSULE).len(), 1);
}

/// Finding 2, the stored half: a device's older certificate, presented
/// again, does not replace the newer one stored (it names the KEM key that
/// grants are sealed to); a newer one does.
#[test]
fn only_a_newer_device_certificate_replaces_the_stored_one() {
    let f = Fixture::new();
    let kid = f.alice.kid();
    let stored = || f.core().store().device(&kid).unwrap().unwrap().cert;
    let now = stored();
    let issued = |ms: u64| f.alice.secrets.enrolment(&f.mesh, ms).0;
    let t = now_ms();
    let older = issued(t - 3_600_000);
    assert_ne!(older.to_bytes(), now);
    f.core().admit_device(&older, None).unwrap();
    assert_eq!(
        stored(),
        now,
        "an older certificate replaced the stored one"
    );
    // Signed ahead: valid only from an hour on (within the admission's
    // tolerance), so it does not replace one that is valid now.
    let ahead = issued(t + 86_400_000 + 3_600_000);
    f.core().admit_device(&ahead, None).unwrap();
    assert_eq!(
        stored(),
        now,
        "a not-yet-valid certificate replaced the stored one"
    );
    let newer = issued(t + 60_000);
    f.core().admit_device(&newer, None).unwrap();
    assert_eq!(stored(), newer.to_bytes());
}

/// Finding 3a: the node filed local mail, then the mail service failed
/// (or the process died) before filing it. Nobody re-offers mail this node
/// originated, so the restart's pass over stored submissions files it.
#[test]
fn local_mail_the_node_filed_alone_is_filed_at_restart() {
    let f = Fixture::new();
    // The node's handing over and the Submit's own second try both fail.
    f.core().faults.file_envelope.store(2, Ordering::SeqCst);
    let (_, submission) = f.seal();
    // No device pulls or repeats before the restart.
    assert_eq!(
        Fixture::try_submit(f.core(), &f.alice.kid(), &submission),
        Err(status::INTERNAL)
    );
    let stored = f.core().store().submission_envelopes().unwrap();
    let eid = SignedObject::decode(&stored[0], &f.core().limits)
        .unwrap()
        .oid();
    assert!(matches!(
        f.node.handle.lookup(&mm_node::item::ItemId(eid.0)).unwrap(),
        mm_node::Held::Filed
    ));
    assert!(f.log(&f.bob.mailbox(), kind::INCOMING).is_empty());

    // What a restart runs once the node is up again.
    f.core().attach(f.node.handle.clone());
    assert_eq!(f.log(&f.bob.mailbox(), kind::INCOMING).len(), 1);
    assert_eq!(f.statements(ObjectType::AcceptReceipt), 1);
}

/// Finding 3b: filing local mail and filing its acceptance in the sender's
/// log are one transaction, so a failure between them loses neither.
#[test]
fn local_acceptances_are_filed_with_their_mail() {
    let f = Fixture::new();
    f.core().faults.receipt_entries.store(1, Ordering::SeqCst);
    f.send();
    f.core().attach(f.node.handle.clone());
    assert_eq!(f.log(&f.bob.mailbox(), kind::INCOMING).len(), 1);
    assert_eq!(
        f.statements(ObjectType::AcceptReceipt),
        1,
        "the acceptance was lost"
    );
}

/// Finding 4: when the other ReceiptEnvelopes of a filing cannot be
/// queued, the first (whose `accepts` ends the origin's re-offers) is not
/// handed back either.
#[test]
fn acceptance_waits_for_its_other_receipt_envelopes() {
    let f = Fixture::new();
    let (a, b) = (b"first".to_vec(), b"second".to_vec());
    f.core().faults.queue.store(1, Ordering::SeqCst);
    assert_eq!(f.core().hand_back(vec![a, b]), None);
}

/// Finding 4, the other half: of the ReceiptEnvelopes of one filing, only
/// the first (the one handed back last) names the Envelope it accepts, so
/// none queued earlier ends the origin's re-offers on its own.
#[test]
fn only_the_first_receipt_envelope_names_the_acceptance() {
    let f = Fixture::new();
    let msg_id = f.send();
    let items: Vec<_> = (0..40u8)
        .map(|i| super::ReceiptItem {
            msg_id,
            kind: super::ReceiptItemKind::ReadCapsule,
            data: vec![i; 8],
            stamp: None,
            mailbox: None,
        })
        .collect();
    let eid = Oid([7; 32]);
    let me = f.core().id();
    let envelopes = f
        .core()
        .receipt_envelopes(&me, now_ms() + 60_000, &items, Some(eid), 1 << 16)
        .unwrap();
    assert_eq!(envelopes.len(), 2);
    let accepts: Vec<_> = envelopes
        .iter()
        .map(|e| {
            e.parse::<mm_core::types::ReceiptEnvelope>(&f.core().limits)
                .unwrap()
                .body
                .accepts
        })
        .collect();
    assert_eq!(accepts, vec![Some(eid), None]);
}

/// The review of this mend, its fault F1: the node's filing and a
/// restart's pass can hand the same Envelope here at once. The one that
/// stores first wins; the other files nothing more.
#[test]
fn racing_filings_file_once() {
    let f = Fixture::new();
    f.core().faults.file_envelope.store(2, Ordering::SeqCst);
    let (_, submission) = f.seal();
    assert_eq!(
        Fixture::try_submit(f.core(), &f.alice.kid(), &submission),
        Err(status::INTERNAL)
    );
    let stored = f.core().store().submission_envelopes().unwrap();
    {
        let (core, env) = (f.core().clone(), stored[0].clone());
        f.before_store(move || {
            let eid = SignedObject::decode(&env, &core.limits).unwrap().oid();
            core.try_file_envelope(&eid, &env).unwrap();
        });
    }
    f.core().attach(f.node.handle.clone());
    assert_eq!(f.core().stats().envelopes_filed, 1);
    assert_eq!(f.log(&f.bob.mailbox(), kind::INCOMING).len(), 1);
    assert_eq!(f.statements(ObjectType::AcceptReceipt), 1);
}

/// Finding 5, Release: a repeat whose DeliveryReceipt the device signed
/// again gets the stored grant, but is not filed at the origin as a second
/// delivery; one that does not match the filing is refused.
#[test]
fn a_repeat_release_files_only_the_answered_delivery_receipt() {
    let f = Fixture::new();
    let msg_id = f.send();
    let first = f.delivery_receipt(&msg_id);
    let grant = Fixture::release(f.core(), &f.bob.kid(), &first).unwrap();
    assert_eq!(f.statements(ObjectType::DeliveryReceipt), 1);

    let again = f.delivery_receipt(&msg_id);
    assert_ne!(first, again);
    assert_eq!(
        Fixture::release(f.core(), &f.bob.kid(), &again),
        Ok(grant.clone())
    );
    assert_eq!(
        f.statements(ObjectType::DeliveryReceipt),
        1,
        "a re-signed DeliveryReceipt was filed as a second delivery"
    );
    // The same DeliveryReceipt again is sent again; the origin files it once.
    assert_eq!(Fixture::release(f.core(), &f.bob.kid(), &first), Ok(grant));
    assert_eq!(f.statements(ObjectType::DeliveryReceipt), 1);
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), 1);

    // A receipt for another acceptance of the same message.
    let d = SignedObject::decode(&first, &f.core().limits)
        .unwrap()
        .parse::<DeliveryReceipt>(&f.core().limits)
        .unwrap()
        .body;
    let wrong = DeliveryReceipt {
        accept: Oid([0xAB; 32]),
        ..d
    };
    let device = &f.bob.secrets.device;
    let wrong = sig::sign(
        device,
        &Statement::new(
            f.mesh,
            device.kid(),
            now_ms() << 16,
            Seq::Device { dseq: 99 },
            wrong,
        ),
    )
    .unwrap()
    .to_bytes();
    assert_eq!(
        Fixture::release(f.core(), &f.bob.kid(), &wrong),
        Err(status::INVALID_OBJECT)
    );
    assert_eq!(f.statements(ObjectType::DeliveryReceipt), 1);
}

/// The same for a release stored before its DeliveryReceipt was kept with
/// it (#40): with no stored receipt, a repeat sends only the one the
/// stored ReleaseReceipt answers, never a re-signed one.
#[test]
fn a_repeat_of_an_old_release_files_only_the_answered_delivery_receipt() {
    let f = Fixture::new();
    let msg_id = f.send();
    let first = f.delivery_receipt(&msg_id);
    let grant = Fixture::release(f.core(), &f.bob.kid(), &first).unwrap();
    assert_eq!(f.statements(ObjectType::DeliveryReceipt), 1);
    // What a database from before the upgrade holds: no receipt kept.
    let db = rusqlite::Connection::open(f.tmp.path().join("n1").join("mail.db")).unwrap();
    db.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
    assert_eq!(
        db.execute("UPDATE releases SET delivery = NULL", [])
            .unwrap(),
        1
    );
    drop(db);
    assert!(
        f.core()
            .store()
            .release(
                &msg_id,
                &f.bob.mailbox(),
                &f.bob.kid(),
                super::Which::K2 as u8
            )
            .unwrap()
            .unwrap()
            .delivery
            .is_none()
    );

    let again = f.delivery_receipt(&msg_id);
    assert_ne!(first, again);
    assert_eq!(
        Fixture::release(f.core(), &f.bob.kid(), &again),
        Ok(grant.clone())
    );
    assert_eq!(
        f.statements(ObjectType::DeliveryReceipt),
        1,
        "a re-signed DeliveryReceipt was filed as a second delivery"
    );
    assert_eq!(Fixture::release(f.core(), &f.bob.kid(), &first), Ok(grant));
    assert_eq!(f.statements(ObjectType::DeliveryReceipt), 1);
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), 1);
}

/// Finding 5, SendReceipt: a stored Stamp is found by the bytes' digest;
/// a repeat that names another message gets no Stamp.
#[test]
fn a_stored_stamp_answers_only_its_own_message() {
    let f = Fixture::new();
    let msg_id = f.send();
    let capsule = b"a sealed read receipt".to_vec();
    let stamp = Fixture::send_receipt(f.core(), &f.bob.kid(), &msg_id, &capsule).unwrap();
    assert_eq!(
        Fixture::send_receipt(f.core(), &f.bob.kid(), &msg_id, &capsule),
        Ok(stamp)
    );
    assert_eq!(
        Fixture::send_receipt(f.core(), &f.bob.kid(), &MessageId([9; 32]), &capsule),
        Err(status::FORBIDDEN)
    );
    // Alice's own device naming Bob's stamped bytes: another mailbox.
    assert_eq!(
        Fixture::send_receipt(f.core(), &f.alice.kid(), &msg_id, &capsule),
        Err(status::FORBIDDEN)
    );
}

/// The review of this mend: when the call that stored a grant fails to
/// send its receipts, a racing call that answers with that grant sends
/// them, or the origin would have no proof of a delivery the device saw
/// succeed.
#[test]
fn a_racing_release_sends_what_the_winner_could_not() {
    let f = Fixture::new();
    let msg_id = f.send();
    let delivery = f.delivery_receipt(&msg_id);
    let other = Arc::new(Mutex::new(None));
    {
        let (core, kid, d, other) = (
            f.core().clone(),
            f.bob.kid(),
            delivery.clone(),
            other.clone(),
        );
        f.before_store(move || {
            core.faults.receipt_entries.store(1, Ordering::SeqCst);
            *other.lock().unwrap() = Some(Fixture::release(&core, &kid, &d));
        });
    }
    let grant = Fixture::release(f.core(), &f.bob.kid(), &delivery).unwrap();
    let other = other.lock().unwrap().take().expect("the racing call ran");
    // The winner's send failed after its grant was stored: it still
    // answers with the grant.
    assert_eq!(other, Ok(grant.clone()));
    assert!(!grant.is_empty());
    assert_eq!(f.statements(ObjectType::DeliveryReceipt), 1);
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), 1);
    assert_eq!(held(&f), 0, "sent, so nothing is held");
}

/// The same for a read receipt's Stamp.
#[test]
fn a_racing_send_receipt_sends_what_the_winner_could_not() {
    let f = Fixture::new();
    let msg_id = f.send();
    let capsule = b"a sealed read receipt".to_vec();
    let other = Arc::new(Mutex::new(None));
    {
        let (core, kid, c, other) = (
            f.core().clone(),
            f.bob.kid(),
            capsule.clone(),
            other.clone(),
        );
        f.before_store(move || {
            core.faults.receipt_entries.store(1, Ordering::SeqCst);
            *other.lock().unwrap() = Some(Fixture::send_receipt(&core, &kid, &msg_id, &c));
        });
    }
    Fixture::send_receipt(f.core(), &f.bob.kid(), &msg_id, &capsule).unwrap();
    let other = other.lock().unwrap().take().expect("the racing call ran");
    assert_eq!(
        other,
        Err(status::INTERNAL),
        "the winner's send should fail"
    );
    assert_eq!(f.log(&f.alice.mailbox(), kind::READ_CAPSULE).len(), 1);
}

/// The review of #37 (its revert sweep): mail for another node that n1
/// still holds in its queue at a restart is not this node's to file. The
/// restart's pass leaves it queued; filing it here could not open its
/// recipient list and would sign a false Bounce into the sender's log for
/// mail still on its way.
#[test]
fn a_restart_does_not_file_mail_still_on_its_way_to_another_node() {
    let f = Fixture::with_remote();
    let (_, submission) = f.seal_to_carol();
    let receipt = Fixture::submit(f.core(), &f.alice.kid(), &submission);
    let eids = SignedObject::decode(&receipt, &f.core().limits)
        .unwrap()
        .parse::<mm_core::types::SubmissionReceipt>(&f.core().limits)
        .unwrap()
        .body
        .eids;
    let held = || {
        f.node
            .handle
            .lookup(&mm_node::item::ItemId(eids[0].0))
            .unwrap()
    };
    assert!(
        matches!(held(), mm_node::Held::Item { .. }),
        "the Envelope for n2 should wait in n1's queue"
    );

    // What a restart runs once the node is up again.
    f.core().attach(f.node.handle.clone());
    assert_eq!(
        f.statements(ObjectType::Bounce),
        0,
        "a restart signed a Bounce for mail still on its way"
    );
    assert_eq!(f.core().stats().envelopes_filed, 0);
    assert!(f.core().store().filed_envelope(&eids[0]).unwrap().is_none());
    assert!(matches!(held(), mm_node::Held::Item { .. }));
}

/// The review of #37: a restart's pass that cannot file local mail the
/// node filed alone reports the failure, so a repeat Submit is answered
/// with an error and the device tries again, rather than with OK for mail
/// nobody filed.
#[test]
fn a_failed_filing_at_restart_is_reported() {
    let f = Fixture::new();
    // The node's own filing and the Submit's second try both fail.
    f.core().faults.file_envelope.store(2, Ordering::SeqCst);
    let (_, submission) = f.seal();
    // The answer itself is not what this test is about.
    let _ = f.core().submit(
        &f.alice.kid(),
        &Value::map([(0, Value::bytes(submission.clone()))]),
    );
    assert!(f.log(&f.bob.mailbox(), kind::INCOMING).is_empty());
    let stored = f.core().store().submission_envelopes().unwrap();
    assert_eq!(stored.len(), 1);

    f.core().faults.file_envelope.store(1, Ordering::SeqCst);
    assert!(
        f.core().requeue_unknown(stored.clone()).is_err(),
        "a filing that failed was reported as done"
    );
    // The same through the device's repeat Submit.
    f.core().faults.file_envelope.store(1, Ordering::SeqCst);
    assert!(
        f.core()
            .submit(&f.alice.kid(), &Value::map([(0, Value::bytes(submission))]),)
            .is_err(),
        "a repeat Submit got OK for mail nobody filed"
    );
    assert!(f.log(&f.bob.mailbox(), kind::INCOMING).is_empty());

    // Once filing works again, the next pass files it.
    f.core().requeue_unknown(stored).unwrap();
    assert_eq!(f.log(&f.bob.mailbox(), kind::INCOMING).len(), 1);
    assert_eq!(f.statements(ObjectType::AcceptReceipt), 1);
}

/// The review of #37: the call that stored a submission first could not
/// queue its Envelopes. A racing call that answers with the stored receipt
/// queues them, or the device holds a receipt for mail that never left.
#[test]
fn a_racing_submit_queues_what_the_winner_could_not() {
    // Mail for another node: only the queue carries it, so only a requeue
    // by the racing call gets it on its way.
    let f = Fixture::with_remote();
    let (_, submission) = f.seal_to_carol();
    let other = Arc::new(Mutex::new(None));
    {
        let (core, kid, sub, other) = (
            f.core().clone(),
            f.alice.kid(),
            submission.clone(),
            other.clone(),
        );
        f.before_store(move || {
            core.faults.queue.store(1, Ordering::SeqCst);
            let answer = core
                .submit(&kid, &Value::map([(0, Value::bytes(sub))]))
                .map(|_| ())
                .map_err(|e| e.0);
            *other.lock().unwrap() = Some(answer);
        });
    }
    let receipt = Fixture::submit(f.core(), &f.alice.kid(), &submission);
    let other = other.lock().unwrap().take().expect("the racing call ran");
    assert_eq!(
        other,
        Err(status::INTERNAL),
        "the winner's queue should fail"
    );
    assert_eq!(f.statements(ObjectType::SubmissionReceipt), 1);
    let eids = SignedObject::decode(&receipt, &f.core().limits)
        .unwrap()
        .parse::<mm_core::types::SubmissionReceipt>(&f.core().limits)
        .unwrap()
        .body
        .eids;
    assert!(
        matches!(
            f.node
                .handle
                .lookup(&mm_node::item::ItemId(eids[0].0))
                .unwrap(),
            mm_node::Held::Item { .. }
        ),
        "the racing call did not queue the stored Envelopes"
    );
}

/// The review of #37: the same receipt bytes stamped, by a racing call,
/// for another of the device's messages. The stored Stamp names that
/// message, so this call gets no Stamp and sends nothing with it.
#[test]
fn a_racing_stamp_for_another_message_is_refused() {
    let f = Fixture::new();
    let first = f.send();
    let second = f.send();
    assert_ne!(first, second);
    let capsule = b"a sealed read receipt".to_vec();
    let other = Arc::new(Mutex::new(None));
    {
        let (core, kid, c, other) = (
            f.core().clone(),
            f.bob.kid(),
            capsule.clone(),
            other.clone(),
        );
        f.before_store(move || {
            let answer = Fixture::send_receipt(&core, &kid, &second, &c);
            *other.lock().unwrap() = Some((answer, core.stats().receipts_filed));
        });
    }
    assert_eq!(
        Fixture::send_receipt(f.core(), &f.bob.kid(), &first, &capsule),
        Err(status::FORBIDDEN),
        "a Stamp for another message answered this one"
    );
    let (other, filed) = other.lock().unwrap().take().expect("the racing call ran");
    assert!(other.is_ok());
    assert_eq!(f.core().stats().stamps, 1);
    // The sender's log keeps one entry per capsule whatever is filed, so
    // the count of receipt items handed to it shows what this call sent.
    assert_eq!(
        f.core().stats().receipts_filed,
        filed,
        "a receipt was sent with a Stamp for another message"
    );
    assert_eq!(f.log(&f.alice.mailbox(), kind::READ_CAPSULE).len(), 1);
}

/// The review of #37, finding 1: local mail the node filed but this
/// service did not is filed by the Submit's own second try.
#[test]
fn a_local_send_whose_filing_failed_once_is_filed_by_the_submit() {
    let f = Fixture::new();
    f.core().faults.file_envelope.store(1, Ordering::SeqCst);
    f.send();
    assert_eq!(f.log(&f.bob.mailbox(), kind::INCOMING).len(), 1);
    assert_eq!(f.statements(ObjectType::AcceptReceipt), 1);
    assert_eq!(f.core().stats().envelopes_filed, 1);
}

/// When the second try fails too, Submit says so (INTERNAL), and a repeat
/// files the mail, once.
#[test]
fn a_local_send_that_did_not_file_is_retried_and_filed_once() {
    let f = Fixture::new();
    f.core().faults.file_envelope.store(2, Ordering::SeqCst);
    let (_, submission) = f.seal();
    let kid = f.alice.kid();
    assert_eq!(
        Fixture::try_submit(f.core(), &kid, &submission),
        Err(status::INTERNAL),
        "an unfiled local send was answered OK"
    );
    assert!(f.log(&f.bob.mailbox(), kind::INCOMING).is_empty());

    let receipt = Fixture::submit(f.core(), &kid, &submission);
    assert_eq!(f.log(&f.bob.mailbox(), kind::INCOMING).len(), 1);
    assert_eq!(f.statements(ObjectType::AcceptReceipt), 1);

    // A further repeat gets the same receipt and files nothing more.
    assert_eq!(Fixture::submit(f.core(), &kid, &submission), receipt);
    assert_eq!(f.log(&f.bob.mailbox(), kind::INCOMING).len(), 1);
    assert_eq!(f.statements(ObjectType::AcceptReceipt), 1);
    assert_eq!(f.statements(ObjectType::SubmissionReceipt), 1);
    let stats = f.core().stats();
    assert_eq!((stats.submissions, stats.envelopes_filed), (1, 1));
}

/// The same on a repeat Submit: the first could not queue its Envelope, so
/// the repeat queues it, and the node's filing of it fails in this service.
/// The repeat is not answered OK until the mail is filed.
#[test]
fn a_repeat_send_that_did_not_file_is_retried_and_filed_once() {
    let f = Fixture::new();
    f.core().faults.queue.store(1, Ordering::SeqCst);
    f.core().faults.file_envelope.store(2, Ordering::SeqCst);
    let (_, submission) = f.seal();
    let kid = f.alice.kid();
    assert_eq!(
        Fixture::try_submit(f.core(), &kid, &submission),
        Err(status::INTERNAL)
    );
    assert_eq!(
        Fixture::try_submit(f.core(), &kid, &submission),
        Err(status::INTERNAL),
        "a repeat whose local mail is unfiled was answered OK"
    );
    assert!(f.log(&f.bob.mailbox(), kind::INCOMING).is_empty());
    Fixture::submit(f.core(), &kid, &submission);
    assert_eq!(f.log(&f.bob.mailbox(), kind::INCOMING).len(), 1);
    assert_eq!(f.statements(ObjectType::AcceptReceipt), 1);
    assert_eq!(f.core().stats().envelopes_filed, 1);
}

/// The same for the session that loses a race: the winner stored the
/// submission but could not queue it, so the loser queues it, and the
/// node's filing of it fails in this service. The loser is not answered OK.
#[test]
fn a_racing_send_that_did_not_file_is_retried_and_filed_once() {
    let f = Fixture::new();
    let (_, submission) = f.seal();
    let kid = f.alice.kid();
    let other = Arc::new(Mutex::new(None));
    {
        let (core, sub, other) = (f.core().clone(), submission.clone(), other.clone());
        f.before_store(move || {
            core.faults.queue.store(1, Ordering::SeqCst);
            core.faults.file_envelope.store(2, Ordering::SeqCst);
            *other.lock().unwrap() = Some(Fixture::try_submit(&core, &kid, &sub));
        });
    }
    assert_eq!(
        Fixture::try_submit(f.core(), &kid, &submission),
        Err(status::INTERNAL),
        "the race's loser was answered OK with its local mail unfiled"
    );
    let other = other.lock().unwrap().take().expect("the racing call ran");
    assert_eq!(other, Err(status::INTERNAL));
    assert!(f.log(&f.bob.mailbox(), kind::INCOMING).is_empty());
    Fixture::submit(f.core(), &kid, &submission);
    assert_eq!(f.log(&f.bob.mailbox(), kind::INCOMING).len(), 1);
    assert_eq!(f.statements(ObjectType::AcceptReceipt), 1);
    assert_eq!(f.statements(ObjectType::SubmissionReceipt), 1);
    assert_eq!(f.core().stats().envelopes_filed, 1);
}

/// What the filing after a Submit looks at: only live Envelopes addressed
/// here. One for another node, or one that has expired, is never filed
/// here, and must not fail every repeat for good.
#[test]
fn only_live_local_envelopes_must_be_filed_before_ok() {
    let f = Fixture::new();
    f.send();
    let stored = f.core().store().submission_envelopes().unwrap();
    let limits = &f.core().limits;
    let sent = SignedObject::decode(&stored[0], limits)
        .unwrap()
        .parse::<mm_core::types::Envelope>(limits)
        .unwrap()
        .body;
    assert_eq!(f.core().file_here(&stored).map_err(|e| e.0), Ok(()));
    let resign = |e: mm_core::types::Envelope| {
        let core = f.core();
        vec![core.sign(core.tick().unwrap(), e).unwrap().to_bytes()]
    };
    let unfiled = mm_core::types::Envelope {
        msg_id: MessageId([3; 32]),
        ..sent.clone()
    };
    // Every filing fails from here on: what the check tries, it reports.
    f.core().faults.file_envelope.store(100, Ordering::SeqCst);
    assert_eq!(
        f.core()
            .file_here(&resign(unfiled.clone()))
            .map_err(|e| e.0),
        Err(status::INTERNAL)
    );
    let elsewhere = mm_core::types::Envelope {
        dest: Kid([9; 32]),
        ..unfiled.clone()
    };
    assert_eq!(
        f.core().file_here(&resign(elsewhere)).map_err(|e| e.0),
        Ok(()),
        "an Envelope for another node was required to be filed here"
    );
    let expired = mm_core::types::Envelope { ttl: 1, ..unfiled };
    assert_eq!(
        f.core().file_here(&resign(expired)).map_err(|e| e.0),
        Ok(()),
        "an expired Envelope was required to be filed"
    );
}

/// A Pull of any device, with the request every test here sends.
fn pull(f: &Fixture, device: &Kid) {
    let body = Value::map([(2, Value::Uint(1 << 20)), (3, Value::Uint(100))]);
    f.core().pull(device, &body).unwrap();
}

/// The review of this mend: the device marks its send submitted once it
/// reads the SubmissionReceipt in its log, so it does not repeat a Submit
/// answered INTERNAL. Local mail neither try could file is filed on a
/// later Pull instead, by any device, before the log is read; a Pull that
/// fails to file it too keeps it for the next.
#[test]
fn a_pull_files_local_mail_the_submit_could_not() {
    let f = Fixture::new();
    // The node's handing over, Submit's second try and the first Pull.
    f.core().faults.file_envelope.store(3, Ordering::SeqCst);
    let (_, submission) = f.seal();
    assert_eq!(
        Fixture::try_submit(f.core(), &f.alice.kid(), &submission),
        Err(status::INTERNAL)
    );
    pull(&f, &f.alice.kid());
    assert!(f.log(&f.bob.mailbox(), kind::INCOMING).is_empty());
    pull(&f, &f.alice.kid());
    assert_eq!(f.log(&f.bob.mailbox(), kind::INCOMING).len(), 1);
    // Later Pulls and the restart's pass file nothing more.
    pull(&f, &f.alice.kid());
    f.core().attach(f.node.handle.clone());
    assert_eq!(f.log(&f.bob.mailbox(), kind::INCOMING).len(), 1);
    assert_eq!(f.statements(ObjectType::AcceptReceipt), 1);
    assert_eq!(f.core().stats().envelopes_filed, 1);
    assert!(super::lock(&f.core().pending_local).is_empty());
}

/// The same when the node could not take the mail at all: Submit could
/// not queue it, nor could the first Pull. The next Pull queues it, and
/// the node files it.
#[test]
fn a_pull_queues_local_mail_the_submit_could_not() {
    let f = Fixture::new();
    f.core().faults.queue.store(2, Ordering::SeqCst);
    let (_, submission) = f.seal();
    assert_eq!(
        Fixture::try_submit(f.core(), &f.alice.kid(), &submission),
        Err(status::INTERNAL)
    );
    pull(&f, &f.alice.kid());
    assert!(f.log(&f.bob.mailbox(), kind::INCOMING).is_empty());
    pull(&f, &f.alice.kid());
    assert_eq!(f.log(&f.bob.mailbox(), kind::INCOMING).len(), 1);
    assert_eq!(f.statements(ObjectType::AcceptReceipt), 1);
    assert!(super::lock(&f.core().pending_local).is_empty());
}

/// The same after a restart whose pass could not settle the mail either:
/// one the node had filed alone (the process stopped before this service
/// filed it), one the node had never seen and the pass could not file,
/// and one the pass could not queue. The next Pull settles each.
#[test]
fn a_pull_files_local_mail_a_restart_could_not() {
    for case in ["filed alone", "not filed", "not queued"] {
        let f = Fixture::new();
        let (_, submission) = f.seal();
        if case == "filed alone" {
            f.core().faults.file_envelope.store(2, Ordering::SeqCst);
        } else {
            f.core().faults.queue.store(1, Ordering::SeqCst);
        }
        assert_eq!(
            Fixture::try_submit(f.core(), &f.alice.kid(), &submission),
            Err(status::INTERNAL)
        );
        // A restart forgets what this process kept; its pass fails too.
        super::lock(&f.core().pending_local).clear();
        if case == "not queued" {
            f.core().faults.queue.store(1, Ordering::SeqCst);
        } else {
            f.core().faults.file_envelope.store(1, Ordering::SeqCst);
        }
        f.core().attach(f.node.handle.clone());
        assert!(f.log(&f.bob.mailbox(), kind::INCOMING).is_empty());
        pull(&f, &f.bob.kid());
        assert_eq!(
            f.log(&f.bob.mailbox(), kind::INCOMING).len(),
            1,
            "left unfiled after a restart ({case})"
        );
        assert_eq!(f.statements(ObjectType::AcceptReceipt), 1);
    }
}

/// An Envelope kept for the next Pull that has expired is let go.
#[test]
fn expired_mail_is_not_kept_for_the_next_pull() {
    let f = Fixture::new();
    f.send();
    let stored = f.core().store().submission_envelopes().unwrap();
    let limits = &f.core().limits;
    let sent = SignedObject::decode(&stored[0], limits)
        .unwrap()
        .parse::<mm_core::types::Envelope>(limits)
        .unwrap()
        .body;
    let core = f.core();
    let expired = core
        .sign(
            core.tick().unwrap(),
            mm_core::types::Envelope {
                msg_id: MessageId([6; 32]),
                ttl: 1,
                ..sent
            },
        )
        .unwrap();
    core.keep_pending(&[expired.to_bytes()]);
    pull(&f, &f.alice.kid());
    assert!(super::lock(&core.pending_local).is_empty());
}

/// Only mail this node originated is kept for the next Pull: another
/// node's origin offers it again, and a stranger's would pile up.
#[test]
fn only_own_mail_is_kept_for_the_next_pull() {
    let f = Fixture::new();
    f.send();
    let stored = f.core().store().submission_envelopes().unwrap();
    let limits = &f.core().limits;
    let sent = SignedObject::decode(&stored[0], limits)
        .unwrap()
        .parse::<mm_core::types::Envelope>(limits)
        .unwrap()
        .body;
    let stranger = SigningKey::from_seed(&seed("a node of no mesh"));
    let env = super::sign_with(
        &stranger,
        &f.mesh,
        1 << 16,
        mm_core::types::Envelope {
            msg_id: MessageId([5; 32]),
            ..sent
        },
    )
    .unwrap();
    let eid = mm_node::item::ItemId(env.oid().0);
    assert_eq!(f.core().file_envelope(&eid, &env.to_bytes()), None);
    assert!(super::lock(&f.core().pending_local).is_empty());
}

/// Alice's real app, over a real link to the fixture's node.
fn real_client(f: &Fixture, dir: &std::path::Path) -> mm_client::Client {
    real_client_with(f, dir, std::time::Duration::from_millis(500)).0
}

/// The same, with its directory, which the link reads again every
/// `refresh` (or at the next pull once an address is wanted).
fn real_client_with(
    f: &Fixture,
    dir: &std::path::Path,
    refresh: std::time::Duration,
) -> (mm_client::Client, ClientDirectory) {
    use crate::client::LinkConfig;
    let home_addr = f.node.handle.local_addr().unwrap();
    let parts = {
        let _g = f._rt.enter();
        wiring::device_parts(
            f._rt.handle().clone(),
            f.mesh,
            f.alice.secrets.clone(),
            now_ms(),
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            LinkConfig {
                home: f.core().id(),
                address: Arc::new(move || Some(home_addr)),
                dial_timeout: std::time::Duration::from_secs(5),
                call_timeout: std::time::Duration::from_secs(10),
                refresh,
                link: mm_net::link::LinkClass::Lan.settings(),
            },
            7,
        )
        .unwrap()
    };
    wiring::open_client(
        &dir.join("alice.db"),
        &f.alice.secrets.address,
        &mm_client::MemoryVault::default(),
        parts,
    )
    .unwrap()
}

/// The same with the real app, which shows the send as submitted and never
/// repeats it: the mail is filed for Bob without a restart.
#[test]
fn the_real_app_s_local_mail_is_filed_without_a_restart() {
    let f = Fixture::new();
    let tmp = tempfile::tempdir().unwrap();
    let mut alice = real_client(&f, tmp.path());
    alice.sync_now().unwrap();
    f.core().faults.file_envelope.store(2, Ordering::SeqCst);
    let id = alice
        .send(&mm_client::Draft {
            to: f.bob.secrets.address.clone(),
            subject: "hello".into(),
            body: "one message".into(),
            ..mm_client::Draft::default()
        })
        .unwrap();
    alice.sync_now().unwrap();
    let start = std::time::Instant::now();
    while f.log(&f.bob.mailbox(), kind::INCOMING).is_empty()
        && start.elapsed() < std::time::Duration::from_secs(10)
    {
        std::thread::sleep(std::time::Duration::from_millis(200));
        alice.sync().unwrap();
    }
    assert_eq!(
        f.log(&f.bob.mailbox(), kind::INCOMING).len(),
        1,
        "the app's mail was left unfiled"
    );
    assert_eq!(
        alice.message(id).unwrap().outbox,
        Some(mm_client::OutboxState::Submitted)
    );
    assert_eq!(f.statements(ObjectType::AcceptReceipt), 1);
    assert_eq!(f.core().stats().envelopes_filed, 1);
}

/// Every statement filed in `mailbox`'s log, by `oid`: what that user's
/// device holds once it counted them all (design v1.4 row 38).
fn filed_statements(
    f: &Fixture,
    mailbox: &MailboxId,
) -> std::collections::BTreeMap<mm_client::Oid, Vec<u8>> {
    f.log(mailbox, kind::STATEMENT)
        .iter()
        .map(|b| proto::read_statement_body(b).unwrap().0)
        .map(|st| {
            let oid = SignedObject::decode(&st, &f.core().limits).unwrap().oid();
            (mm_client::Oid(oid.0), st)
        })
        .collect()
}

/// The DeliveryReceipts filed in Alice's log, as their bytes.
fn delivery_receipts_filed(f: &Fixture) -> Vec<Vec<u8>> {
    f.log(&f.alice.mailbox(), kind::STATEMENT)
        .iter()
        .map(|b| proto::read_statement_body(b).unwrap().0)
        .filter(|st| {
            SignedObject::decode(st, &f.core().limits).unwrap().t() == ObjectType::DeliveryReceipt
        })
        .collect()
}

/// The first send of a release's receipts to the origin fails, and the
/// device's repeat carries a DeliveryReceipt it signed again. The repeat
/// sends the stored one, which the ReleaseReceipt answers, so the origin
/// ends with both receipts of the delivery.
#[test]
fn a_repeat_release_sends_the_stored_delivery_receipt() {
    let f = Fixture::new();
    let msg_id = f.send();
    let first = f.delivery_receipt(&msg_id);
    f.core().faults.receipt_entries.store(1, Ordering::SeqCst);
    let grant = Fixture::release(f.core(), &f.bob.kid(), &first).unwrap();
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), 0);

    let again = f.delivery_receipt(&msg_id);
    assert_ne!(first, again);
    assert_eq!(Fixture::release(f.core(), &f.bob.kid(), &again), Ok(grant));
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), 1);
    assert_eq!(held(&f), 0);
    assert_eq!(
        delivery_receipts_filed(&f),
        vec![first],
        "the origin lacks the DeliveryReceipt its ReleaseReceipt answers"
    );
}

/// A mail store made before releases kept their DeliveryReceipt still
/// opens: the column is added, its old rows read with none, new rows keep
/// theirs, and opening again changes nothing.
#[test]
fn a_store_from_before_kept_delivery_receipts_opens() {
    use super::store::{self, MailStore, StoredRelease};
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("mail.db");
    let (m, mailbox, device) = (MessageId([1; 32]), MailboxId([2; 16]), Kid([3; 32]));
    {
        let old = rusqlite::Connection::open(&path).unwrap();
        old.execute_batch(
            "CREATE TABLE releases(msg_id BLOB NOT NULL, mailbox BLOB NOT NULL,
                 device BLOB NOT NULL, which INTEGER NOT NULL, grant_bytes BLOB NOT NULL,
                 PRIMARY KEY(msg_id, mailbox, device, which));",
        )
        .unwrap();
        old.execute(
            "INSERT INTO releases VALUES (?1, ?2, ?3, 2, ?4)",
            rusqlite::params![&m.0[..], &mailbox.0[..], &device.0[..], b"old grant"],
        )
        .unwrap();
    }
    let mut st = MailStore::open(&path).unwrap();
    // Its release may have failed to send, unseen: it is held, once.
    let held_now = |st: &MailStore| -> Vec<_> {
        st.release_sends()
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect()
    };
    assert_eq!(held_now(&st), vec![(m, mailbox, device, 2)]);
    st.release_sent(&(m, mailbox, device, 2)).unwrap();
    assert_eq!(
        st.release(&m, &mailbox, &device, 2).unwrap(),
        Some(StoredRelease {
            grant: b"old grant".to_vec(),
            delivery: None,
        })
    );
    let tx = st.tx().unwrap();
    store::put_release(&tx, &m, &mailbox, &device, 3, b"new grant", b"its receipt").unwrap();
    tx.commit().unwrap();
    drop(st);
    let st = MailStore::open(&path).unwrap();
    assert!(held_now(&st).is_empty(), "held again on a later open");
    assert_eq!(
        st.release(&m, &mailbox, &device, 3).unwrap(),
        Some(StoredRelease {
            grant: b"new grant".to_vec(),
            delivery: Some(b"its receipt".to_vec()),
        })
    );
}

/// The releases whose receipts wait for a retry.
fn held(f: &Fixture) -> usize {
    f.core().store().release_sends().unwrap().len()
}

/// A first Release stores its grant, and then the send of its receipts
/// to the origin fails with status 5 (the origin's release key is not
/// known here). The device still gets its grant: the key is stored, so
/// the mail is the device's to open, and a refusal would make the client
/// give up on it. The node keeps the send and retries it.
#[test]
fn a_first_release_whose_send_fails_still_answers_the_grant() {
    let f = Fixture::new();
    let msg_id = f.send();
    let delivery = f.delivery_receipt(&msg_id);
    f.core().faults.send_receipts.store(1, Ordering::SeqCst);
    let grant = Fixture::release(f.core(), &f.bob.kid(), &delivery)
        .expect("the stored grant, not the send's error");
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), 0);
    assert_eq!(held(&f), 1);

    f.core().retry_release_sends();
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), 1);
    assert_eq!(delivery_receipts_filed(&f), vec![delivery.clone()]);
    assert_eq!(held(&f), 0);
    // A repeat answers the same grant, and files nothing twice.
    assert_eq!(
        Fixture::release(f.core(), &f.bob.kid(), &delivery),
        Ok(grant)
    );
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), 1);
}

/// A repeat Release whose send fails answers its stored grant too.
#[test]
fn a_repeat_release_whose_send_fails_still_answers_the_grant() {
    let f = Fixture::new();
    let msg_id = f.send();
    let delivery = f.delivery_receipt(&msg_id);
    let grant = Fixture::release(f.core(), &f.bob.kid(), &delivery).unwrap();
    f.core().faults.send_receipts.store(1, Ordering::SeqCst);
    assert_eq!(
        Fixture::release(f.core(), &f.bob.kid(), &delivery),
        Ok(grant)
    );
    assert_eq!(held(&f), 1);
    f.core().retry_release_sends();
    assert_eq!(held(&f), 0);
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), 1);
}

/// A crash or a failure after the grant was stored leaves the send held,
/// in the store: attaching the node again (what a restart does) sends it.
#[test]
fn a_held_release_is_sent_when_the_node_attaches() {
    let f = Fixture::new();
    let msg_id = f.send();
    let delivery = f.delivery_receipt(&msg_id);
    f.core().faults.send_receipts.store(1, Ordering::SeqCst);
    Fixture::release(f.core(), &f.bob.kid(), &delivery).unwrap();
    assert_eq!(held(&f), 1);
    f.core().attach(f.node.handle.clone());
    assert_eq!(held(&f), 0);
    assert_eq!(f.statements(ObjectType::DeliveryReceipt), 1);
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), 1);
}

/// A crash right after a first release is stored: its send is held in
/// the same transaction, so the restart sends it.
#[test]
fn a_release_stopped_before_its_send_is_sent_at_restart() {
    let f = Fixture::new();
    let msg_id = f.send();
    let delivery = f.delivery_receipt(&msg_id);
    f.core()
        .faults
        .stop_after_release
        .store(1, Ordering::SeqCst);
    assert_eq!(
        Fixture::release(f.core(), &f.bob.kid(), &delivery),
        Err(status::INTERNAL)
    );
    assert_eq!(held(&f), 1);
    f.core().attach(f.node.handle.clone());
    assert_eq!(held(&f), 0);
    assert_eq!(f.statements(ObjectType::DeliveryReceipt), 1);
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), 1);
}

/// A release stored before the store kept the DeliveryReceipt, whose
/// send fails on a repeat: the repeat's receipt is the one answered, so
/// the row keeps it, and the retry sends it with the ReleaseReceipt.
#[test]
fn a_held_release_from_before_sends_the_answered_delivery_receipt() {
    let f = Fixture::new();
    let msg_id = f.send();
    let delivery = f.delivery_receipt(&msg_id);
    f.core().faults.send_receipts.store(2, Ordering::SeqCst);
    let grant = Fixture::release(f.core(), &f.bob.kid(), &delivery).unwrap();
    let key = (msg_id, f.bob.mailbox(), f.bob.kid(), 2);
    f.core().store().forget_release_delivery(&key);
    assert_eq!(
        Fixture::release(f.core(), &f.bob.kid(), &delivery),
        Ok(grant)
    );
    f.core().retry_release_sends();
    assert_eq!(held(&f), 0);
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), 1);
    assert_eq!(
        delivery_receipts_filed(&f),
        vec![delivery],
        "the origin lacks the DeliveryReceipt its ReleaseReceipt answers"
    );
}

/// The same row from before, whose repeat sends at once: the repeat's
/// receipt, the one answered, goes with the ReleaseReceipt.
#[test]
fn a_repeat_on_a_row_from_before_sends_the_answered_delivery_receipt() {
    let f = Fixture::new();
    let msg_id = f.send();
    let delivery = f.delivery_receipt(&msg_id);
    f.core().faults.send_receipts.store(1, Ordering::SeqCst);
    Fixture::release(f.core(), &f.bob.kid(), &delivery).unwrap();
    let key = (msg_id, f.bob.mailbox(), f.bob.kid(), 2);
    f.core().store().forget_release_delivery(&key);
    Fixture::release(f.core(), &f.bob.kid(), &delivery).unwrap();
    assert_eq!(held(&f), 0);
    assert_eq!(delivery_receipts_filed(&f), vec![delivery]);
}

/// Mail from another node whose release key this node does not hold: the
/// release's send fails with status 5 for real. The device gets its grant,
/// the send is held through retries that still lack the key, and it goes
/// as soon as a directory record brings the key.
#[test]
fn held_release_receipts_go_once_the_origin_key_arrives() {
    let f = Fixture::with_remote();
    let n2: NodeId = Kid(node_entry("n2").id);
    let records = vec![sealed(
        "n2",
        f.mesh,
        1,
        f.remote.as_ref().unwrap().carol.2.clone(),
    )];

    // Bob's mail, as if it had come from n2.
    let msg_id = f.send();
    let delivery = f.delivery_receipt(&msg_id);
    f.core()
        .store()
        .set_escrow_origin(&msg_id, &f.bob.mailbox(), &n2);
    assert!(!f.core().release_keys.read().unwrap().contains_key(&n2));
    let queued = |f: &Fixture| f.node.handle.queue_size().unwrap().0;
    let before = queued(&f);

    Fixture::release(f.core(), &f.bob.kid(), &delivery).expect("the stored grant, not status 5");
    assert_eq!(held(&f), 1);
    f.core().retry_release_sends();
    assert_eq!(held(&f), 1, "n2's key is still unknown");
    assert_eq!(queued(&f), before);

    // n2's directory record arrives from a neighbour.
    f.core()
        .node_request(PeerId([9; 32]), &MailCore::delta_request(&records))
        .unwrap();
    assert!(f.core().release_keys.read().unwrap().contains_key(&n2));
    assert_eq!(held(&f), 0, "the record's key should prompt the retry");
    assert_eq!(queued(&f), before + 1, "one ReceiptEnvelope to n2");
}

/// The real client, over loopback, against a node whose first send of a
/// release's receipts fails with status 5: the client opens the mail (it
/// does not mark it unavailable), and its next sync, by its Pull, gets
/// the receipts to the sender's server.
#[test]
fn the_real_client_opens_mail_whose_first_receipt_send_failed() {
    use crate::client::LinkConfig;
    let f = Fixture::new();
    let tmp = tempfile::tempdir().unwrap();
    let home_addr = f.node.handle.local_addr().unwrap();
    let parts = {
        let _g = f._rt.enter();
        wiring::device_parts(
            f._rt.handle().clone(),
            f.mesh,
            f.bob.secrets.clone(),
            now_ms(),
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            LinkConfig {
                home: f.core().id(),
                address: Arc::new(move || Some(home_addr)),
                dial_timeout: std::time::Duration::from_secs(5),
                call_timeout: std::time::Duration::from_secs(10),
                refresh: std::time::Duration::from_millis(500),
                link: mm_net::link::LinkClass::Lan.settings(),
            },
            7,
        )
        .unwrap()
    };
    let mut bob = wiring::open_client(
        &tmp.path().join("bob.db"),
        &f.bob.secrets.address,
        &mm_client::MemoryVault::default(),
        parts,
    )
    .unwrap()
    .0;
    f.send();
    f.core().faults.send_receipts.store(1, Ordering::SeqCst);
    let report = bob.sync_now().unwrap();
    assert_eq!(report.error, None);
    let inbox = bob.list(mm_client::Folder::Inbox).unwrap();
    assert_eq!(inbox.len(), 1);
    let detail = bob.message(inbox[0].id).unwrap();
    assert!(
        !inbox[0].locked,
        "the client did not open the mail: {:?}",
        detail.locked_reason
    );
    assert_eq!(report.opened, 1);
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), 0);
    assert_eq!(held(&f), 1);

    bob.sync_now().unwrap();
    assert_eq!(held(&f), 0);
    assert_eq!(f.statements(ObjectType::DeliveryReceipt), 1);
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), 1);
}

/// Mail for another node that Submit could not queue is kept until a Pull
/// has queued it.
#[test]
fn mail_for_another_node_is_kept_until_queued() {
    let f = Fixture::new();
    f.send();
    let stored = f.core().store().submission_envelopes().unwrap();
    let limits = &f.core().limits;
    let sent = SignedObject::decode(&stored[0], limits)
        .unwrap()
        .parse::<mm_core::types::Envelope>(limits)
        .unwrap()
        .body;
    let core = f.core();
    let elsewhere = core
        .sign(
            core.tick().unwrap(),
            mm_core::types::Envelope {
                dest: Kid([9; 32]),
                ..sent
            },
        )
        .unwrap();
    let eid = mm_node::item::ItemId(elsewhere.oid().0);
    core.keep_pending(&[elsewhere.to_bytes()]);
    core.faults.queue.store(1, Ordering::SeqCst);
    pull(&f, &f.alice.kid());
    assert!(matches!(
        f.node.handle.lookup(&eid).unwrap(),
        mm_node::Held::Unknown
    ));
    assert_eq!(
        super::lock(&core.pending_local).len(),
        1,
        "dropped unqueued"
    );
    pull(&f, &f.alice.kid());
    assert!(!matches!(
        f.node.handle.lookup(&eid).unwrap(),
        mm_node::Held::Unknown
    ));
    assert!(super::lock(&core.pending_local).is_empty());
}

/// The core over this fixture's store again, as a restart opens it, with
/// release key `release` at `epoch`.
fn reopen(f: &Fixture, release: &str, epoch: u64) -> Arc<MailCore> {
    try_reopen(f, release, epoch).unwrap()
}

/// [`reopen`], or the error that stopped the start.
fn try_reopen(f: &Fixture, release: &str, epoch: u64) -> Result<Arc<MailCore>, String> {
    let mut me = identity("n1", f.mesh);
    me.release = KemSecretKey::from_bytes(seed(release));
    me.release_epoch = epoch;
    let accounts = ["alice", "bob"]
        .map(|local| {
            let (mailbox, uik) = user_keys(local);
            Account {
                local: local.into(),
                mailbox,
                uik_pk: uik.public_key().to_bytes(),
            }
        })
        .to_vec();
    let h = f._rt.handle().clone();
    MailCore::open(
        me,
        accounts,
        &f.tmp.path().join("n1"),
        Arc::new(StaticTrust::new(vec![node_entry("n1")])),
        f.clock.clone(),
        Arc::new(move |fut| {
            h.spawn(fut);
        }),
    )
}

/// A restart keeps the node's records byte for byte at the same version:
/// its peers replace a record only by a higher version, so a record that
/// changed at the same version would never converge (design §9). New
/// release keys raise the version, so peers take them.
#[test]
fn a_restart_keeps_the_records_and_new_keys_raise_their_version() {
    let f = Fixture::new();
    // This node's own records: alice's and bob's.
    let own = |core: &MailCore| -> Vec<(String, u64, Vec<u8>)> {
        let mut r = core.records();
        r.retain(|(a, _, _)| a.ends_with("@n1"));
        r
    };
    let before = own(f.core());
    assert_eq!(before.len(), 2, "alice's and bob's");
    assert_eq!(own(&reopen(&f, "release n1", 1)), before);
    let rotated = own(&reopen(&f, "release n1 2", 2));
    for (old, new) in before.iter().zip(&rotated) {
        assert_eq!(old.0, new.0);
        assert_eq!(new.1, old.1 + 1, "{}: one version up", new.0);
        assert_ne!(new.2, old.2, "{}: carries the new keys", new.0);
    }
    assert_eq!(own(&reopen(&f, "release n1 2", 2)), rotated);
}

/// One device request, as the node's service takes it.
fn ask(f: &Fixture, device: &Kid, op: u64, body: Value) -> Result<Value, u64> {
    f.core()
        .device_request(*device, &mm_net::Request::new(op, body))
        .map_err(|e| e.0)
}

/// A Pull from `seq` 0 of the log epoch the node gives `device`, with
/// `extra` keys beside the usual ones; the entries as (kind, body).
fn pull_on(f: &Fixture, device: &Kid, extra: Vec<(u64, Value)>) -> Vec<(u8, Vec<u8>)> {
    let first = ask(
        f,
        device,
        proto::op::PULL,
        Value::map([(2, Value::Uint(1 << 20)), (3, Value::Uint(100))]),
    )
    .unwrap();
    let epoch = proto::bytes_at(&first, 1, "epoch").unwrap();
    let mut body = vec![
        (0, Value::bytes(epoch)),
        (1, Value::Uint(0)),
        (2, Value::Uint(1 << 20)),
        (3, Value::Uint(100)),
    ];
    body.extend(extra);
    let r = ask(f, device, proto::op::PULL, Value::map(body)).unwrap();
    proto::array_at(&r, 0, "entries")
        .unwrap()
        .iter()
        .map(|e| {
            let w = proto::WireEntry::from_value(e).unwrap();
            (w.kind, w.body)
        })
        .collect()
}

/// The Sent copy's entries from a whole Pull, with their key-9 lists.
fn sent_copies(f: &Fixture, device: &Kid) -> Vec<proto::WireEntry> {
    let r = ask(
        f,
        device,
        proto::op::PULL,
        Value::map([(2, Value::Uint(1 << 20)), (3, Value::Uint(100))]),
    )
    .unwrap();
    proto::array_at(&r, 0, "entries")
        .unwrap()
        .iter()
        .map(|e| proto::WireEntry::from_value(e).unwrap())
        .filter(|w| w.kind == kind::SENT_COPY)
        .collect()
}

/// A node that cannot read a Sent copy's key-9 list from its own store
/// still sends the copy, without the list (the device then shows it as
/// unchecked, not as changed: `client::evidence::Unchecked::NotSent`), and
/// sends the list again once it reads.
#[test]
fn a_sent_copy_goes_out_without_a_list_the_node_cannot_read() {
    let f = Fixture::new();
    f.send();
    let alice = f.alice.kid();
    f.core().faults.dests_read.store(1, Ordering::SeqCst);
    let copies = sent_copies(&f, &alice);
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].dests, None, "no list the node could not read");
    let copies = sent_copies(&f, &alice);
    assert!(copies[0].dests.is_some(), "the list, once read");
}

/// Design §12.1 (row 45): the device that submitted a message, pulling on
/// from a state it holds, gets its Sent copy as `{0: msg_id}` when it asks
/// (key 4), and its Submit and SubmissionReceipt as their index in key 6
/// when it names the msg_id there. Unasked, or for another msg_id, they
/// come whole; another device of the account always gets them whole.
#[test]
fn a_device_gets_its_own_submission_in_brief() {
    let f = Fixture::new();
    let msg_id = f.send();
    let alice = f.alice.kid();
    let whole = pull_on(&f, &alice, vec![]);
    // The Sent copy, Submit, SubmissionReceipt, and Bob's node's
    // AcceptReceipt (Bob is on the same node).
    let kinds: Vec<u8> = whole.iter().map(|e| e.0).collect();
    assert_eq!(
        kinds,
        [
            kind::SENT_COPY,
            kind::STATEMENT,
            kind::STATEMENT,
            kind::STATEMENT
        ]
    );

    let other = MessageId([7; 32]);
    let brief = pull_on(
        &f,
        &alice,
        vec![
            (4, Value::Bool(true)),
            (
                6,
                Value::Array(vec![Value::bytes(other.0), Value::bytes(msg_id.0)]),
            ),
        ],
    );
    assert_eq!(brief[0], (kind::SENT_COPY, proto::brief_sent_copy(&msg_id)));
    assert_eq!(proto::read_brief_sent_copy(&brief[0].1), Some(msg_id));
    assert_eq!(
        brief[1..]
            .iter()
            .map(|e| proto::read_brief_own_statement(&e.1))
            .collect::<Vec<_>>(),
        [
            Some((1, proto::OWN_SUBMIT)),
            Some((1, proto::OWN_SUBMISSION_RECEIPT)),
            None
        ]
    );
    // Statements the device did not make come whole.
    assert_eq!(brief[3], whole[3]);
    // What the brief forms stand for is what the device already holds.
    assert!(whole[1].1.len() > 200 && brief[1].1.len() < 10);
    assert_eq!(proto::read_brief_own_statement(&whole[1].1), None);
    assert_eq!(proto::read_brief_sent_copy(&whole[0].1), None);

    // Another msg_id named: the statements come whole.
    let unnamed = pull_on(
        &f,
        &alice,
        vec![(6, Value::Array(vec![Value::bytes(other.0)]))],
    );
    assert_eq!(unnamed[1..], whole[1..]);
    // Too many named: refused.
    let many = (0..=proto::MAX_PULL_OWN)
        .map(|i| Value::bytes([i as u8; 32]))
        .collect();
    let first = ask(
        &f,
        &alice,
        proto::op::PULL,
        Value::map([(2, Value::Uint(1 << 20)), (3, Value::Uint(100))]),
    )
    .unwrap();
    let epoch = proto::bytes_at(&first, 1, "epoch").unwrap();
    let refused = ask(
        &f,
        &alice,
        proto::op::PULL,
        Value::map([
            (0, Value::bytes(epoch)),
            (1, Value::Uint(0)),
            (2, Value::Uint(1 << 20)),
            (3, Value::Uint(100)),
            (6, Value::Array(many)),
        ]),
    );
    assert_eq!(refused.err(), Some(status::BAD_REQUEST));
}

/// Design §12.2 (row 45): a DeviceAck may ride in the Pull (key 5); one
/// that is not a byte string is refused.
#[test]
fn a_pull_takes_a_device_ack_along() {
    let f = Fixture::new();
    let alice = f.alice.kid();
    let body =
        |ack: Value| Value::map([(2, Value::Uint(1 << 20)), (3, Value::Uint(100)), (5, ack)]);
    assert!(
        ask(
            &f,
            &alice,
            proto::op::PULL,
            body(Value::bytes(vec![1, 2, 3]))
        )
        .is_ok()
    );
    assert!(ask(&f, &alice, proto::op::PULL, body(Value::Uint(1))).is_err());
}

/// Design §12.9 (row 45): a lazy Lookup gets this node's own users with
/// key 2 and the addresses it names, less the records whose digests it
/// names in key 1; with neither, the whole directory, as before.
#[test]
fn a_lazy_lookup_leaves_out_what_the_device_holds() {
    let f = Fixture::new();
    let alice = f.alice.kid();
    let lookup = |body: Value| -> Vec<Vec<u8>> {
        let r = ask(&f, &alice, proto::op::LOOKUP, body).unwrap();
        proto::array_at(&r, 0, "records")
            .unwrap()
            .iter()
            .map(|v| v.as_bytes().unwrap().to_vec())
            .collect()
    };
    let all = lookup(Value::map([(0, Value::Array(vec![]))]));
    let home = lookup(Value::map([
        (0, Value::Array(vec![])),
        (2, Value::Bool(true)),
    ]));
    assert_eq!(home.len(), 2, "alice and bob are n1's users");
    assert_eq!(home, all);
    let digest = |m: &[u8]| Value::bytes(proto::record_digest(m));
    let held = lookup(Value::map([
        (0, Value::Array(vec![])),
        (1, Value::Array(vec![digest(&home[0])])),
        (2, Value::Bool(true)),
    ]));
    assert_eq!(held, home[1..]);
    // Nothing changed: nothing comes.
    let none = lookup(Value::map([
        (0, Value::Array(vec![])),
        (1, Value::Array(home.iter().map(|m| digest(m)).collect())),
        (2, Value::Bool(true)),
    ]));
    assert!(none.is_empty());
    // Too many digests: refused.
    let many = (0..=proto::MAX_LOOKUP_HAVE)
        .map(|i| Value::bytes((i as u64).to_le_bytes()))
        .collect();
    assert_eq!(
        ask(
            &f,
            &alice,
            proto::op::LOOKUP,
            Value::map([(0, Value::Array(vec![])), (1, Value::Array(many))])
        )
        .err(),
        Some(status::BAD_REQUEST)
    );
}

/// Design §12.9 (row 45): a Lookup that names the trust feed the device
/// holds (key 3) gets the feed along (key 1), or `true` when it is the
/// same.
#[test]
fn an_unchanged_trust_feed_is_not_sent_again() {
    let f = Fixture::new();
    let alice = f.alice.kid();
    let lookup = |feed: Option<Vec<u8>>| {
        let mut body = vec![(0, Value::Array(vec![])), (2, Value::Bool(true))];
        body.extend(feed.map(|d| (3, Value::bytes(d))));
        ask(&f, &alice, proto::op::LOOKUP, Value::map(body)).unwrap()
    };
    assert_eq!(lookup(None).get(1), None, "not asked for");
    let first = lookup(Some(vec![]));
    let nodes = first.get(1).unwrap().clone();
    assert!(!nodes.as_array().unwrap().is_empty());
    assert_eq!(
        nodes,
        ask(&f, &alice, proto::op::GET_OBJECTS, Value::map([]))
            .unwrap()
            .get(0)
            .unwrap()
            .clone()
    );
    let digest = proto::feed_digest(&nodes).to_vec();
    assert_eq!(
        lookup(Some(digest)).get(1),
        Some(&Value::Bool(true)),
        "unchanged"
    );
    assert_eq!(lookup(Some(vec![0; 8])).get(1), Some(&nodes));
    assert_eq!(
        ask(
            &f,
            &alice,
            proto::op::LOOKUP,
            Value::map([(0, Value::Array(vec![])), (3, Value::Uint(1))])
        )
        .err(),
        Some(status::INVALID_OBJECT)
    );
}

/// Each request an in-process link sent: its op, body, and the encoded
/// size of the answer.
type Sent = Arc<Mutex<Vec<(u64, Value, usize)>>>;

/// Alice's link to the fixture's node over an in-process wire of `class`,
/// refreshing on every pull, recording what it sends.
fn alice_link(f: &Fixture, class: mm_net::link::LinkClass) -> (crate::client::QuicHomeNode, Sent) {
    alice_link_with(f, class, ClientDirectory::new(f.mesh))
}

/// [`alice_link`] over `dir`.
fn alice_link_with(
    f: &Fixture,
    class: mm_net::link::LinkClass,
    dir: ClientDirectory,
) -> (crate::client::QuicHomeNode, Sent) {
    let core = f.core().clone();
    let kid = f.alice.kid();
    let sent: Sent = Arc::default();
    let s = sent.clone();
    let node: crate::client::InProcess = Box::new(move |req: &mm_net::Request| {
        let r = core.handle_now(PeerId(kid.0), req);
        s.lock()
            .unwrap()
            .push((req.op, req.body.clone(), r.body.encode().len()));
        Some(r)
    });
    let cfg = crate::client::LinkConfig {
        home: f.core().id(),
        address: Arc::new(|| None),
        dial_timeout: std::time::Duration::from_secs(1),
        call_timeout: std::time::Duration::from_secs(1),
        refresh: std::time::Duration::from_millis(0),
        link: class.settings(),
    };
    let link = crate::client::QuicHomeNode::in_process(cfg, dir, node);
    (link, sent)
}

fn pull_page(
    link: &mut crate::client::QuicHomeNode,
    state: Option<mm_client::SyncState>,
) -> mm_client::PullPage {
    use mm_client::HomeNode as _;
    link.pull(&mm_client::PullRequest {
        state,
        max_bytes: 1 << 20,
        max_items: 100,
    })
    .unwrap()
}

/// The last Pull body a link sent.
fn last_pull(sent: &Sent) -> (Value, usize) {
    let s = sent.lock().unwrap();
    let (_, body, size) = s.iter().rev().find(|r| r.0 == proto::op::PULL).unwrap();
    (body.clone(), *size)
}

/// Files to a device follow its link's class (design §14.1): the client
/// fetches every file on LAN and WAN links, and on constrained and severe
/// ones waits for the user's ask (but for small files on constrained).
#[test]
fn a_link_reports_its_class_for_fetching_files() {
    use mm_client::{HomeNode as _, LinkSpeed};
    use mm_net::link::LinkClass;
    let f = Fixture::new();
    for (class, speed) in [
        (LinkClass::Lan, LinkSpeed::Fast),
        (LinkClass::Wan, LinkSpeed::Fast),
        (LinkClass::Constrained, LinkSpeed::Constrained),
        (LinkClass::Severe, LinkSpeed::Severe),
    ] {
        assert_eq!(alice_link(&f, class).0.link_speed(), speed, "{class:?}");
    }
}

/// Row 45, the device's half of §12.1's brief forms: after a Submit, the
/// link names the msg_id in its next Pull, gets the Submit and the
/// SubmissionReceipt in brief, and hands the client the same entries a
/// whole pull gives. Once both came back, it names the msg_id no more.
#[test]
fn a_link_gets_its_own_statements_in_brief_and_expands_them() {
    use mm_client::HomeNode as _;
    let f = Fixture::new();
    let (mut link, sent) = alice_link(&f, mm_net::link::LinkClass::Severe);
    let start = pull_page(&mut link, None).state;
    let (msg_id, submission) = f.seal();
    link.submit(&submission).unwrap();
    let brief = pull_page(&mut link, Some(start));
    let (body, brief_size) = last_pull(&sent);
    assert_eq!(
        body.get(6).and_then(Value::as_array),
        Some(&[Value::bytes(msg_id.0)][..])
    );
    // A fresh link pulls the same entries whole.
    let (mut fresh, fresh_sent) = alice_link(&f, mm_net::link::LinkClass::Severe);
    let whole = pull_page(&mut fresh, Some(start));
    let (fresh_body, whole_size) = last_pull(&fresh_sent);
    assert_eq!(fresh_body.get(6), None);
    let statements = |p: &mm_client::PullPage| -> Vec<mm_client::EntryBody> {
        p.entries
            .iter()
            .filter(|e| matches!(e.body, mm_client::EntryBody::Statement { .. }))
            .map(|e| e.body.clone())
            .collect()
    };
    assert_eq!(statements(&brief), statements(&whole));
    assert_eq!(statements(&brief).len(), 3);
    assert!(
        brief_size + 500 < whole_size,
        "brief answer {brief_size} B, whole {whole_size} B"
    );
    // Both came back: the next Pull names nothing.
    pull_page(&mut link, Some(brief.state));
    assert_eq!(last_pull(&sent).0.get(6), None);
}

/// Row 45, §12.9 as the device does it: on a severe link a refresh asks
/// for its node's own users and names the records it holds, so the next
/// refresh reads nothing it has, and the trust feed only once. On a LAN
/// link it reads the whole directory each time, as before.
#[test]
fn a_lazy_refresh_reads_only_what_changed() {
    let f = Fixture::new();
    let (mut lazy, sent) = alice_link(&f, mm_net::link::LinkClass::Severe);
    pull_page(&mut lazy, None);
    pull_page(&mut lazy, None);
    let calls = sent.lock().unwrap().clone();
    let lookups: Vec<&(u64, Value, usize)> =
        calls.iter().filter(|c| c.0 == proto::op::LOOKUP).collect();
    assert!(
        calls.iter().all(|c| c.0 != proto::op::GET_OBJECTS),
        "the feed rides in the Lookup"
    );
    assert_eq!(lookups.len(), 2);
    assert_eq!(lookups[0].1.get(2).and_then(Value::as_bool), Some(true));
    assert_eq!(lookups[0].1.get(3), Some(&Value::bytes(Vec::new())));
    assert_eq!(
        lookups[1]
            .1
            .get(1)
            .and_then(Value::as_array)
            .map(<[Value]>::len),
        Some(2)
    );
    assert_eq!(
        lookups[1]
            .1
            .get(3)
            .and_then(Value::as_bytes)
            .map(<[u8]>::len),
        Some(8)
    );
    assert!(
        lookups[0].2 > 1000 && lookups[1].2 < 16,
        "{} {}",
        lookups[0].2,
        lookups[1].2
    );

    let (mut full, sent) = alice_link(&f, mm_net::link::LinkClass::Lan);
    pull_page(&mut full, None);
    pull_page(&mut full, None);
    let calls = sent.lock().unwrap().clone();
    let sizes: Vec<usize> = calls
        .iter()
        .filter(|c| c.0 == proto::op::LOOKUP)
        .map(|c| c.2)
        .collect();
    assert_eq!(sizes.len(), 2);
    assert!(sizes.iter().all(|s| *s > 1000), "{sizes:?}");
}

/// Row 45: an address a lookup did not find is not asked for at every
/// pass that wants it, only again after the next timed refresh takes it.
#[test]
fn a_missed_address_waits_for_the_timed_refresh() {
    let dir = ClientDirectory::new(MeshId([1; 32]));
    let a = "nobody@n1".to_owned();
    dir.want(&a);
    assert!(dir.has_wanted());
    assert_eq!(dir.take_wanted(), std::slice::from_ref(&a));
    dir.missed([a.clone()]);
    dir.want(&a);
    assert!(!dir.has_wanted(), "asked again before the timed refresh");
    assert_eq!(dir.take_missed(), std::slice::from_ref(&a));
    dir.want(&a);
    assert!(dir.has_wanted());
}

/// Row 45: records the client stored and handed back count as held in
/// the first lazy refresh: their digests ride in the Lookup, the node
/// leaves out those unchanged, and the link holds them once the feed has
/// checked them. One that changed comes again from the node.
#[test]
fn stored_records_count_as_held_in_a_lazy_refresh() {
    let f = Fixture::new();
    let first_dir = ClientDirectory::new(f.mesh);
    let (mut first, _) = alice_link_with(&f, mm_net::link::LinkClass::Severe, first_dir.clone());
    first.refresh().unwrap();
    let bob = f.bob.secrets.address.clone();
    let alice = f.alice.secrets.address.clone();
    let stored = first_dir.record(&bob).unwrap().material;

    let dir = ClientDirectory::new(f.mesh);
    let (mut link, sent) = alice_link_with(&f, mm_net::link::LinkClass::Severe, dir.clone());
    dir.keep(&bob, stored.clone());
    // A stale record of Alice's: its digest matches nothing.
    dir.keep(&alice, b"stale".to_vec());
    assert!(dir.record(&bob).is_none());
    let got = link.refresh().unwrap();
    let calls = sent.lock().unwrap().clone();
    let (_, ask, _) = calls.iter().find(|c| c.0 == proto::op::LOOKUP).unwrap();
    assert!(
        ask.get(1)
            .and_then(Value::as_array)
            .unwrap()
            .contains(&Value::bytes(proto::record_digest(&stored)))
    );
    let names: Vec<&str> = got.iter().map(|r| r.address.as_str()).collect();
    assert_eq!(names, [alice.as_str()], "Bob's unchanged record not sent");
    assert_eq!(dir.record(&bob).unwrap().material, stored);
    assert!(dir.kept().is_empty());
}

/// Row 45: against a node that does not know Lookup key 3 (it sends no
/// key 1), a refresh reads the trust feed with GetObjects as before, so
/// the records it gets can still be checked.
#[test]
fn a_refresh_reads_the_feed_from_a_node_without_key_3() {
    let f = Fixture::new();
    let core = f.core().clone();
    let kid = f.alice.kid();
    let ops: Arc<Mutex<Vec<u64>>> = Arc::default();
    let o = ops.clone();
    let node: crate::client::InProcess = Box::new(move |req: &mm_net::Request| {
        o.lock().unwrap().push(req.op);
        let mut r = core.handle_now(PeerId(kid.0), req);
        if req.op == proto::op::LOOKUP
            && let Value::Map(m) = &mut r.body
        {
            m.retain(|(k, _)| *k != Value::Uint(1));
        }
        Some(r)
    });
    let cfg = crate::client::LinkConfig {
        home: f.core().id(),
        address: Arc::new(|| None),
        dial_timeout: std::time::Duration::from_secs(1),
        call_timeout: std::time::Duration::from_secs(1),
        refresh: std::time::Duration::from_secs(3600),
        link: mm_net::link::LinkClass::Severe.settings(),
    };
    let mut link = crate::client::QuicHomeNode::in_process(cfg, ClientDirectory::new(f.mesh), node);
    let records = link.refresh().unwrap();
    assert_eq!(records.len(), 2, "both of n1's users, checked");
    assert_eq!(
        *ops.lock().unwrap(),
        [proto::op::LOOKUP, proto::op::GET_OBJECTS]
    );
}
