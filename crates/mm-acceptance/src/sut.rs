//! The system under test: the seams the real crates plug into.
//!
//! The acceptance run drives Mesh Mail only through the traits here. Each
//! piece of the system is optional in [`System`]; a check whose pieces are
//! missing reports "not built yet" instead of running. To plug a piece in,
//! implement its trait in an adapter (wrapping the real crate) and register
//! it in [`crate::system::current`].
//!
//! The types here are the test's own view, in plain data: addresses and
//! names as strings, message ids and kits as bytes. Adapters translate to
//! and from the real wire types of the design (`design/protocol.md`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use mm_testkit::NodeCtx;

use crate::lan::LanPort;

/// A boxed future, as the traits return (they must be object-safe).
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Any error an adapter reports.
pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// One piece of the system that checks can need.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Part {
    /// [`Admin`]: steward ceremony, Charter, operator and node certificates,
    /// join kits, accounts (mm-crypto and the node's admin CLI).
    Admin,
    /// [`NodeImpl`]: a node that federates and carries mail (mm-node, mm-net,
    /// mm-sync).
    Node,
    /// [`ClientImpl`]: a native client core (mm-client).
    Client,
    /// [`EvidenceVerifier`]: the evidence verifier of design §11.7 (mm-client).
    Evidence,
    /// [`RogueImpl`]: an instrumented attacker that dials with bad
    /// credentials (built on mm-net).
    Rogue,
    /// Feature: nodes send and read LAN beacons on a [`LanPort`] and join in
    /// joiner mode (design §7.2, §7.6, §6.7).
    Beacons,
    /// Feature: a node honours [`NodeSpec::clock_offset_ms`] and reports its
    /// time state, its HLC and its mesh-time offset in [`NodeView::time`],
    /// [`NodeView::hlc_ms`] and [`NodeView::mesh_offset_ms`] (design §13).
    ClockSkew,
    /// Feature: a node implements [`NodeImpl::set_disk_full`] and counts busy
    /// answers in [`NodeView::busy_answers`].
    DiskFull,
    /// Feature: a node honours [`NodeSpec::crash_at`] and reports
    /// [`NodeView::crash_point_reached`].
    CrashPoint,
    /// Feature: a client honours [`Draft::junk_wrap_for`] (design §19.3 step 7).
    JunkWrap,
    /// Feature: a client honours [`Draft::junk_k2_for`] (design §19.3 step 7).
    JunkK2,
    /// Feature: a node implements [`NodeImpl::arm_wrong_release`] (design
    /// §19.3 step 7).
    WrongRelease,
    /// Feature: a client implements [`ClientImpl::send_false_rejection`]
    /// (design §19.3 step 7).
    FalseRejection,
}

impl Part {
    pub const ALL: [Self; 13] = [
        Self::Admin,
        Self::Node,
        Self::Client,
        Self::Evidence,
        Self::Rogue,
        Self::Beacons,
        Self::ClockSkew,
        Self::DiskFull,
        Self::CrashPoint,
        Self::JunkWrap,
        Self::JunkK2,
        Self::WrongRelease,
        Self::FalseRejection,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Node => "node",
            Self::Client => "client",
            Self::Evidence => "evidence",
            Self::Rogue => "rogue",
            Self::Beacons => "beacons",
            Self::ClockSkew => "clock_skew",
            Self::DiskFull => "disk_full",
            Self::CrashPoint => "crash_point",
            Self::JunkWrap => "junk_wrap",
            Self::JunkK2 => "junk_k2",
            Self::WrongRelease => "wrong_release",
            Self::FalseRejection => "false_rejection",
        }
    }

    /// Whether this part is a feature flag rather than a trait object.
    pub fn is_feature(self) -> bool {
        matches!(
            self,
            Self::Beacons
                | Self::ClockSkew
                | Self::DiskFull
                | Self::CrashPoint
                | Self::JunkWrap
                | Self::JunkK2
                | Self::WrongRelease
                | Self::FalseRejection
        )
    }
}

impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.key())
    }
}

// ---------------------------------------------------------------------------
// Founding the mesh

/// A rogue node of design §19.3 step 6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RogueVariant {
    /// (a) No NodeCert at all.
    NoCert,
    /// (b) A NodeCert signed by an operator the root never certified, with
    /// endorsements by random keys.
    UncertifiedOperator,
    /// (c) The joiner's join kit, with the rogue's own node key.
    StolenKit,
    /// (d) The joiner's join kit and the current discovery key, with the
    /// rogue's own node key.
    StolenKitAndDiscoveryKey,
}

impl RogueVariant {
    pub const ALL: [Self; 4] = [
        Self::NoCert,
        Self::UncertifiedOperator,
        Self::StolenKit,
        Self::StolenKitAndDiscoveryKey,
    ];

    /// The rogue's node name in the run.
    pub fn node_name(self) -> &'static str {
        match self {
            Self::NoCert => "Ra",
            Self::UncertifiedOperator => "Rb",
            Self::StolenKit => "Rc",
            Self::StolenKitAndDiscoveryKey => "Rd",
        }
    }

    /// Whether this rogue holds the discovery key, so may read beacons.
    pub fn has_discovery_key(self) -> bool {
        matches!(self, Self::StolenKitAndDiscoveryKey)
    }
}

/// A node to create at genesis or to admit later.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodePlan {
    pub name: String,
    /// The operator who signs its NodeCert.
    pub operator: String,
    /// Operators who endorse it. Empty for a genesis node: the root endorses
    /// it.
    pub endorsers: Vec<String>,
    /// Point the join kit's contact addresses at nothing, so the node must
    /// find the mesh by beacon (design §19.3 step 5).
    pub stale_contacts: bool,
}

/// A user account and its devices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserPlan {
    pub name: String,
    pub home: String,
    /// Device names; each runs as one client in the harness.
    pub devices: Vec<String>,
}

/// Everything [`Admin::found`] must produce, in one go, before any node runs.
#[derive(Clone, Debug, PartialEq)]
pub struct Plan {
    /// The run's seed, for any randomness in key generation.
    pub seed: u64,
    /// `admission_quorum` in the test Charter (2).
    pub quorum: u32,
    /// Operators the root certifies, in order.
    pub operators: Vec<String>,
    /// Root-endorsed nodes (N1, N2, N3).
    pub genesis_nodes: Vec<NodePlan>,
    /// The node admitted later by operator endorsements (N4).
    pub joiner: NodePlan,
    pub users: Vec<UserPlan>,
    pub rogues: Vec<RogueVariant>,
    /// Real time per protocol second. The run compresses outages by this
    /// factor; the Charter may shorten its timers by the same factor.
    pub time_scale: f64,
}

/// What genesis produced: opaque kits, read only by the adapters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Founding {
    /// Per node name (genesis nodes and the joiner): its kit, holding its keys
    /// and the facts it starts with. The joiner's is its join kit and key.
    pub nodes: BTreeMap<String, Vec<u8>>,
    /// Per user name: the user's mail address.
    pub addresses: BTreeMap<String, String>,
    /// Per device name: its device kit (keys and account).
    pub devices: BTreeMap<String, Vec<u8>>,
    /// Per rogue variant: the rogue's credentials.
    pub rogues: BTreeMap<RogueVariant, Vec<u8>>,
}

/// Founds the test mesh.
pub trait Admin: Send + Sync {
    /// Run the steward ceremony (a trusted-dealer FROST key is fine), sign
    /// the test Charter, certify the operators, issue root-endorsed NodeCerts
    /// for the genesis nodes, the joiner's NodeCert with its endorsements and
    /// join kit, every user account and device, and each rogue's credentials.
    fn found(&self, plan: &Plan) -> Result<Founding, Error>;
}

// ---------------------------------------------------------------------------
// Nodes

/// A point in a node's work where the run can make it crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CrashPoint {
    /// After an incoming item is durably committed, before its custody or
    /// accept receipt goes out.
    AfterCommitBeforeReceipt,
}

/// How to run one node.
#[derive(Clone, Debug)]
pub struct NodeSpec {
    pub name: String,
    /// From [`Founding::nodes`].
    pub kit: Arc<Vec<u8>>,
    /// The node's own folder. It survives restarts; a restart is a crash
    /// unless the node wrote its state there.
    pub data_dir: PathBuf,
    /// The LAN segment the node is on, if any. With [`Part::Beacons`] the
    /// node calls [`LanPort::attach`] when it starts, beacons there and reads
    /// beacons from it.
    pub lan: Option<LanPort>,
    /// Added to the node's clock, in milliseconds (design §19.3 step 7: N3
    /// is a day ahead).
    pub clock_offset_ms: i64,
    /// Crash once at this point: stop all work (never send the receipt) and
    /// set [`NodeView::crash_point_reached`]; the run then restarts the node.
    pub crash_at: Option<CrashPoint>,
    /// As [`Plan::time_scale`].
    pub time_scale: f64,
}

/// A node's own time state (design §13.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TimeStatus {
    Synced,
    Loose,
    #[default]
    Unsynced,
}

/// Where a node learned the address of its first peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactSource {
    Kit,
    Config,
    PeerRecord,
    Beacon,
}

/// The first authenticated session a node made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    pub peer: String,
    pub via: ContactSource,
}

/// A message filed into a mailbox.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Filing {
    pub msg: MsgId,
    /// The mailbox's mail address.
    pub mailbox: String,
}

/// A session the node refused before authentication (design §8.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The QUIC application close code sent (0x10 for unauthenticated).
    pub code: u64,
}

/// What a node holds now. Reading it must not change the node.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NodeView {
    /// Names of the nodes this node considers allied now (itself excluded).
    pub allied: BTreeSet<String>,
    /// The fingerprint of its mesh state (design §9).
    pub state_fingerprint: Vec<u8>,
    /// Items it still holds as origin, awaiting their AcceptReceipt.
    pub origin_copies: usize,
    /// Every filing, in order. A message filed twice in one mailbox appears
    /// twice.
    pub filed: Vec<Filing>,
    pub time: TimeStatus,
    /// The physical part of the node's hybrid logical clock (design §13.1):
    /// milliseconds since the Unix epoch. `None` if it keeps no HLC yet.
    ///
    /// The run compares it with the harness's own clock: a node a day-ahead
    /// peer dragged forward shows here, since an HLC never goes back.
    pub hlc_ms: Option<u64>,
    /// The mesh offset of design §13.2: what the node's time samples say to
    /// add to its own system clock (which includes
    /// [`NodeSpec::clock_offset_ms`]) to get mesh time, as Marzullo's
    /// algorithm gives it, before any slewing. `None` until it has a sample.
    ///
    /// N3, a day ahead, should find about minus one day here; a node that
    /// never samples mesh time has `None`, and fails the clock check. N1
    /// and N2 must stay near zero: the run expects a node not to adopt (or
    /// step to) an offset that only one far-off source, or a one-against-one
    /// tie, supports. Design §13.2 does not yet say so in words.
    pub mesh_offset_ms: Option<i64>,
    /// Refusals in its log, in order.
    pub refusals: Vec<Refusal>,
    /// Times it answered "busy" because its disk was full.
    pub busy_answers: u64,
    pub first_contact: Option<Contact>,
    pub crash_point_reached: bool,
}

/// Runs and observes nodes.
///
/// # Dialling peers in test mode
///
/// In the harness each node sees every other at a relay address, and that
/// address differs for each node looking: `ctx.peer("N2", proto)` on N1 is
/// not the address N3 uses for N2. So a signed PeerRecord (design §7.1)
/// cannot carry a dialable address in a run, and an adapter must not try to
/// sign relay addresses into one. Instead, in test mode:
///
/// - The adapter knows each node's id (its NodeCert key) from the kits it
///   made in [`Admin::found`], and keeps a map from node id to harness name
///   (`"N1"`, …, the joiner and the rogues included).
/// - mm-net takes an optional dial resolver, called with a peer's node id
///   whenever it would dial an address learned from a PeerRecord, gossip or
///   a join kit's contact list. The adapter installs one that answers
///   `ctx.peer(name, proto)` for that node id, and nothing for an unknown
///   id. Outside test mode no resolver is installed, and the addresses in
///   PeerRecords are dialled as signed.
/// - PeerRecords are still built, signed and replicated as the design says;
///   only the dial step is redirected. The wire format does not change.
/// - Stale kit contacts (the joiner's [`NodePlan::stale_contacts`]) must
///   stay unreachable: the resolver answers nothing for them, so the joiner
///   has to find the mesh by beacon. A beacon's source address comes from
///   [`LanPort`] and is dialled as it is, without the resolver.
pub trait NodeImpl: Send + Sync {
    /// Run the node until the harness aborts it. Called again on each
    /// restart. The node reaches peers only through `ctx` (relay addresses,
    /// through a dial resolver as described above) and, for discovery,
    /// `spec.lan`.
    fn run(&self, ctx: NodeCtx, spec: NodeSpec) -> BoxFut<'static, ()>;

    /// What the node holds now. May fail while it is stopped.
    fn inspect(&self, spec: &NodeSpec) -> BoxFut<'_, Result<NodeView, Error>>;

    /// Make the node's disk full, or free it again ([`Part::DiskFull`]).
    fn set_disk_full(&self, spec: &NodeSpec, full: bool) -> Result<(), Error> {
        let _ = (spec, full);
        Err("disk-full control not built".into())
    }

    /// Test hook ([`Part::WrongRelease`]): when this node releases K2 for
    /// message `msg` to a device of `mailbox` (a mail address), it hands
    /// over a wrong one, as a cheating home node would (design §19.3 step
    /// 7). The recipient device must reject the message with code 4.
    ///
    /// The hook is scoped to that one message and mailbox: every other
    /// release stays honest, so an arm the case never used cannot spill
    /// into later mail. The run calls it as soon as the sender's client has
    /// returned the message id, which is before the message can reach the
    /// release step.
    fn arm_wrong_release(&self, spec: &NodeSpec, msg: &MsgId, mailbox: &str) -> Result<(), Error> {
        let _ = (spec, msg, mailbox);
        Err("wrong-release hook not built".into())
    }
}

// ---------------------------------------------------------------------------
// Clients

/// A message id (design §11.2 `msg_id`).
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MsgId(pub Vec<u8>);

impl fmt::Debug for MsgId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MsgId(")?;
        for b in self.0.iter().take(6) {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// How to run one client device.
#[derive(Clone, Debug)]
pub struct ClientSpec {
    /// The device name (also its harness node name).
    pub name: String,
    pub user: String,
    pub address: String,
    /// The home node's name; the client reaches it with `ctx.peer(home)`.
    pub home: String,
    /// From [`Founding::devices`].
    pub kit: Arc<Vec<u8>>,
    pub data_dir: PathBuf,
    pub time_scale: f64,
}

/// A message to send.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Draft {
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    pub body: Vec<u8>,
    /// (file name, bytes).
    pub attachments: Vec<(String, Vec<u8>)>,
    pub want_read_receipt: bool,
    /// Test hook ([`Part::JunkWrap`]): seal a junk wrap for this recipient
    /// address, as a cheating sender would. The device must reject it with
    /// code 2.
    pub junk_wrap_for: Option<String>,
    /// Test hook ([`Part::JunkK2`]): for this recipient address, wrap K1 and
    /// `kw` correctly but escrow a junk K2, as a cheating sender would. The
    /// device must reject it with code 5.
    pub junk_k2_for: Option<String>,
}

/// A message as a recipient device holds it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Received {
    pub msg: MsgId,
    /// The sender's address, as the verified signature names it.
    pub from: String,
    /// To and Cc as the message shows them.
    pub visible_recipients: Vec<String>,
    pub subject: String,
    pub body: Vec<u8>,
    pub attachments: Vec<(String, Vec<u8>)>,
    /// The device decrypted it.
    pub decrypted: bool,
    /// The decrypted content matched `key_commit`.
    pub key_commit_ok: bool,
    /// The sender's signature verifies.
    pub signature_ok: bool,
    /// The sender's certificate chain verifies to the mesh root.
    pub chain_ok: bool,
}

/// The receipts of design §11.7.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReceiptKind {
    Submit,
    SubmissionReceipt,
    CustodyReceipt,
    AcceptReceipt,
    DeliveryReceipt,
    ReleaseReceipt,
    /// A ReadReceipt; see [`Receipt::status`].
    ReadReceipt,
    Bounce,
}

/// A receipt as the sender's client holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub kind: ReceiptKind,
    /// The recipient's address it concerns; `None` for Submit and
    /// SubmissionReceipt, which cover the whole message.
    pub recipient: Option<String>,
    /// The recipient device's name, for DeliveryReceipt, ReleaseReceipt and
    /// ReadReceipt.
    pub device: Option<String>,
    /// Its signature verifies and the signer was entitled to sign it.
    pub verified: bool,
    /// It names the right predecessor in the evidence chain.
    pub linked: bool,
    /// It carries its node's Stamp (ReadReceipt).
    pub stamped: bool,
    /// ReadReceipt status (1 displayed, 2 certified open, 3 rejected, 4
    /// declined).
    pub status: Option<u8>,
    /// The reason code of a status-3 ReadReceipt (design §11.5: 2 the wrap
    /// does not open, 4 the granted K2 does not match `h2`, 5 `kw` does not
    /// open, ...).
    pub code: Option<u8>,
}

/// A message as its sender's device holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    pub msg: MsgId,
    pub receipts: Vec<Receipt>,
}

/// What a client device holds now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientView {
    /// Every message shown in its mailbox; one shown twice appears twice.
    pub inbox: Vec<Received>,
    pub sent: Vec<Sent>,
}

/// Runs and drives client devices.
pub trait ClientImpl: Send + Sync {
    /// Run the device until the harness aborts it; called again on restart.
    fn run(&self, ctx: NodeCtx, spec: ClientSpec) -> BoxFut<'static, ()>;

    /// Compose, sign, seal and queue a message. Must work offline: the
    /// outbox sends it when the home node is reachable.
    fn send(&self, spec: &ClientSpec, draft: Draft) -> BoxFut<'_, Result<MsgId, Error>>;

    /// Show a received message on screen (the trigger for its ReadReceipt).
    fn display(&self, spec: &ClientSpec, msg: &MsgId) -> BoxFut<'_, Result<(), Error>>;

    /// What the device holds now.
    fn inspect(&self, spec: &ClientSpec) -> BoxFut<'_, Result<ClientView, Error>>;

    /// Export the evidence bundle (`.mmevidence`) for one sent message and
    /// one recipient address, disclosing that recipient's wrap secret.
    fn export_evidence(
        &self,
        spec: &ClientSpec,
        msg: &MsgId,
        recipient: &str,
    ) -> BoxFut<'_, Result<Vec<u8>, Error>>;

    /// Test hook ([`Part::FalseRejection`]): send a stamped status-3
    /// ReadReceipt with code 5 for a message this device received and could
    /// open, as a lying device would (design §19.3 step 7). The run calls it
    /// once the message shows in the device's inbox.
    fn send_false_rejection(
        &self,
        spec: &ClientSpec,
        msg: &MsgId,
    ) -> BoxFut<'_, Result<(), Error>> {
        let _ = (spec, msg);
        Box::pin(std::future::ready(Err::<(), Error>(
            "false-rejection hook not built".into(),
        )))
    }
}

// ---------------------------------------------------------------------------
// Evidence

/// Whom a standing rejection points to (design §11.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Party {
    /// The sender: a junk wrap, a junk escrowed key, a failed re-seal.
    Sender,
    /// The recipient's home node: the grant check failed.
    HomeNode,
    /// A dispute between the recipient and its home node.
    Dispute,
}

/// What the evidence verifier concluded about one message and recipient.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    /// Every signature and link checks out.
    pub valid: bool,
    /// Accept, Delivery and Release receipts prove delivery.
    pub delivered: bool,
    /// The recipient's device could open it: the re-seal check, the grant
    /// check and the content checks all pass (design §11.7).
    pub could_open: bool,
    /// A stamped status-1 ReadReceipt proves display.
    pub displayed: bool,
    /// The read time is attested: the bundle disclosed the capsule's key and
    /// nonce (evidence key 8) and the capsule holds exactly the signed
    /// receipt. False when the read time is only the device's claim.
    pub read_time_attested: bool,
    /// A well-formed, stamped status-3 rejection is present, refuted or not.
    pub rejected: bool,
    /// The rejection is shown as refuted: the checks its code names pass.
    pub refuted: bool,
    /// Whom a standing rejection points to; `None` when there is no
    /// rejection or it is refuted.
    pub blames: Option<Party>,
}

pub trait EvidenceVerifier: Send + Sync {
    fn verify(&self, bundle: &[u8]) -> Result<Verdict, Error>;
}

// ---------------------------------------------------------------------------
// Rogues

/// How to run one rogue.
#[derive(Clone, Debug)]
pub struct RogueSpec {
    pub name: String,
    pub variant: RogueVariant,
    /// From [`Founding::rogues`].
    pub kit: Arc<Vec<u8>>,
    /// The LAN segment it listens on for beacons.
    pub lan: LanPort,
    pub data_dir: PathBuf,
    /// Names of the nodes to dial; reach each with `ctx.peer(name)`.
    pub targets: Vec<String>,
}

/// One session the rogue tried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RogueSession {
    pub target: String,
    /// The application close code it got, if the peer closed.
    pub close_code: Option<u64>,
    /// Bytes it received on any application stream.
    pub app_bytes: u64,
}

/// What a rogue saw.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RogueReport {
    pub sessions: Vec<RogueSession>,
    pub beacons_seen: u64,
    /// Beacons whose tag it could verify.
    pub beacons_verified: u64,
    /// The rogue tried every target and is done.
    pub finished: bool,
}

/// An instrumented attacker: listens for beacons and dials every target
/// once with its credentials, recording what came back.
pub trait RogueImpl: Send + Sync {
    fn run(&self, ctx: NodeCtx, spec: RogueSpec) -> BoxFut<'static, ()>;
    fn report(&self, spec: &RogueSpec) -> RogueReport;
}

// ---------------------------------------------------------------------------
// The system

/// The pieces of Mesh Mail that exist. Anything `None` (or a feature not
/// listed) is not built yet.
#[derive(Clone, Default)]
pub struct System {
    pub admin: Option<Arc<dyn Admin>>,
    pub node: Option<Arc<dyn NodeImpl>>,
    pub client: Option<Arc<dyn ClientImpl>>,
    pub evidence: Option<Arc<dyn EvidenceVerifier>>,
    pub rogue: Option<Arc<dyn RogueImpl>>,
    /// Feature parts the adapters support ([`Part::is_feature`]).
    pub features: BTreeSet<Part>,
}

impl fmt::Debug for System {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let built: Vec<_> = Part::ALL.into_iter().filter(|p| self.has(*p)).collect();
        f.debug_struct("System").field("built", &built).finish()
    }
}

impl System {
    /// Nothing built.
    pub fn none() -> Self {
        Self::default()
    }

    pub fn has(&self, part: Part) -> bool {
        match part {
            Part::Admin => self.admin.is_some(),
            Part::Node => self.node.is_some(),
            Part::Client => self.client.is_some(),
            Part::Evidence => self.evidence.is_some(),
            Part::Rogue => self.rogue.is_some(),
            feature => self.features.contains(&feature),
        }
    }

    /// The parts of `needs` that are missing.
    pub fn missing(&self, needs: &[Part]) -> Vec<Part> {
        needs.iter().copied().filter(|p| !self.has(*p)).collect()
    }
}
