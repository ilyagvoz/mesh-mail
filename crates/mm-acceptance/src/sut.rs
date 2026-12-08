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
use std::time::Duration;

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
    /// Feature: a node implements [`NodeImpl::set_disk_full`], which fails
    /// its stores' real writes, counts them in [`NodeView::refused_writes`]
    /// and its busy answers in [`NodeView::busy_answers`], and checks its
    /// stores with [`NodeImpl::check_stores`].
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
    /// Feature: a client honours [`Draft::junk_k2_uncommitted_for`] (design
    /// §19.3 step 7, v1.3: the destination refuses with Bounce reason 13).
    UncommittedJunkK2,
    /// Feature: a client honours [`Draft::mislabel_mek_for`] (design §19.3
    /// step 7, v1.3).
    MislabelledMek,
    /// Feature: a node implements [`NodeImpl::arm_swap_k2`] (design §19.3
    /// step 7, v1.3).
    SwapK2,
    /// Feature: a node implements [`NodeImpl::arm_two_releases`] (design
    /// §19.3 step 7, v1.3).
    TwoReleases,
    /// Feature: a client honours [`Draft::forge_from`] and shows such mail
    /// as unverified in [`Received::unverified`] (design §19.3 step 7, v1.3).
    ForgedFrom,
    /// Feature: a node implements [`NodeImpl::arm_lose_acceptance`] and
    /// reports [`NodeView::acceptances_dropped`] and
    /// [`NodeView::acceptances_resent`] (design §19.3 step 7, v1.4).
    LoseAcceptance,
    /// Feature: a client implements [`ClientImpl::send_false_code4`]
    /// (design §19.3 step 7, v1.4).
    FalseCode4,
    /// Feature: a client implements [`ClientImpl::send_foreign_release`]
    /// (design §19.3 step 7, v1.4).
    ForeignRelease,
    /// Feature: a node implements [`NodeImpl::arm_swap_list`] and the
    /// sender's other devices report [`Sent::server_changed`] (design §19.3
    /// step 7, v1.4).
    SwapList,
    /// Feature: a client implements [`ClientImpl::renew_device`] and
    /// reports [`ClientView::device_cert`], honours [`Draft::certified_read`]
    /// (design §11.5, certified read), and the verifier reports
    /// [`Verdict::grant_certs`] (design v1.4 row 11: which certificate's KEM
    /// key a grant uses).
    DeviceRenewal,
}

impl Part {
    pub const ALL: [Self; 23] = [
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
        Self::UncommittedJunkK2,
        Self::MislabelledMek,
        Self::SwapK2,
        Self::TwoReleases,
        Self::ForgedFrom,
        Self::LoseAcceptance,
        Self::FalseCode4,
        Self::ForeignRelease,
        Self::SwapList,
        Self::DeviceRenewal,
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
            Self::UncommittedJunkK2 => "uncommitted_junk_k2",
            Self::MislabelledMek => "mislabelled_mek",
            Self::SwapK2 => "swap_k2",
            Self::TwoReleases => "two_releases",
            Self::ForgedFrom => "forged_from",
            Self::LoseAcceptance => "lose_acceptance",
            Self::FalseCode4 => "false_code4",
            Self::ForeignRelease => "foreign_release",
            Self::SwapList => "swap_list",
            Self::DeviceRenewal => "device_renewal",
        }
    }

    /// Whether this part is a feature flag rather than a trait object.
    pub fn is_feature(self) -> bool {
        !matches!(
            self,
            Self::Admin | Self::Node | Self::Client | Self::Evidence | Self::Rogue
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
    /// (e) A complete NodeCert bundle (its own key, NodeCert and
    /// endorsements) that its own operator revoked before the joiner's kit
    /// was exported, so that kit carries the revocation and the
    /// certificates that resolve its signer, but not this node's
    /// endorsements (design v1.4 §19.3 step 6, row 14). It dials the joiner
    /// first, in joiner mode, then every other node.
    RevokedViaJoiner,
}

impl RogueVariant {
    pub const ALL: [Self; 5] = [
        Self::NoCert,
        Self::UncertifiedOperator,
        Self::StolenKit,
        Self::StolenKitAndDiscoveryKey,
        Self::RevokedViaJoiner,
    ];

    /// The rogue's node name in the run.
    pub fn node_name(self) -> &'static str {
        match self {
            Self::NoCert => "Ra",
            Self::UncertifiedOperator => "Rb",
            Self::StolenKit => "Rc",
            Self::StolenKitAndDiscoveryKey => "Rd",
            Self::RevokedViaJoiner => "Re",
        }
    }

    /// Whether this rogue holds the discovery key, so may read beacons.
    pub fn has_discovery_key(self) -> bool {
        matches!(self, Self::StolenKitAndDiscoveryKey)
    }

    /// The close code every node must refuse it with (design §8.3): 0x11
    /// for a key that is the subject of a counting Revocation, else 0x10.
    pub fn refusal_code(self) -> u64 {
        match self {
            Self::RevokedViaJoiner => 0x11,
            _ => 0x10,
        }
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
    /// Users who hold two current MEKs (two KeyBundles, both private keys
    /// on every device, as after a rotation), so a cheating sender can seal
    /// to one and name the other ([`Draft::mislabel_mek_for`]).
    pub two_meks: Vec<String>,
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
    /// Per user: the mailbox id (16 bytes, design §11.1) as it appears on
    /// the wire. The run looks for it in what relays store (design v1.4
    /// §19.3 step 4: relays hold no receipt in clear).
    pub mailbox_ids: BTreeMap<String, Vec<u8>>,
    /// Per device name: its device key id (32 bytes, design §3.4), as above.
    pub device_kids: BTreeMap<String, Vec<u8>>,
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
    /// The per-host refusal bound (design §8.3 `refusal_limit`, normally
    /// 20 a minute) the node must use in this run. Every peer reaches a
    /// node through the harness's loopback relays, so all share one host;
    /// the run sets this above what the rogues and the honest nodes'
    /// retries can reach, so a rogue's refusals never block an honest node
    /// (design v1.4 §19.3 step 6). The per-socket-address bound stays.
    pub refusal_host_limit: u32,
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
    /// The peer dialled this node first.
    Inbound,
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

/// A ReceiptEnvelope (design §11.7, t = 39) a node holds as a relay: in
/// custody on its way, or kept with a delivered-set entry (design v1.4
/// §10.7). Not one addressed to the node itself, nor one it signed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoredReceipt {
    /// For an acceptance (key 22 set): the message of the Envelope it
    /// answers, which the relay saw in clear. `None` for other receipts,
    /// whose message a relay cannot see.
    pub msg: Option<MsgId>,
    /// The ReceiptEnvelope's bytes exactly as the node stores them.
    pub bytes: Vec<u8>,
}

/// Mail work a node or device still has in hand, read after the links heal
/// to end the run's waits once nothing moves any more (see
/// [`NodeImpl::backlog`], [`ClientImpl::backlog`]). Reading it must not
/// change anything.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Backlog {
    /// Items not yet where they are going. For a node: mail and receipts
    /// waiting for their chunks, queued for a next hop, offered or sent to a
    /// neighbour that has not taken custody yet, and origin copies still
    /// waiting for their acceptance (a lost one is sent again). For a
    /// device: mail still to seal or submit, received mail still to open,
    /// receipts still to hand to its node, plus one if its last sync pass
    /// moved anything, stopped early, or failed.
    pub moving: u64,
    /// For a device: sync passes completed so far. A pass that began before
    /// the last filing can't vouch for it, so the run wants two inside its
    /// quiet time. Zero for a node.
    pub passes: u64,
}

/// What a node holds now. Reading it must not change the node.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NodeView {
    /// Names of the nodes this node considers allied now (itself excluded).
    pub allied: BTreeSet<String>,
    /// The fingerprint of its mesh state (design §9).
    pub state_fingerprint: Vec<u8>,
    /// The id of every object its trust store holds: each it stored and
    /// each it keeps waiting (for its signer, say), in memory and on disk.
    /// The mesh-state fingerprint covers only who is allied and the
    /// directory, so an object a refusal stored, or a rogue's certificate
    /// kept waiting for its signer, shows here alone. Empty if the node
    /// keeps no trust store.
    pub trust_held: BTreeSet<Vec<u8>>,
    /// The key ids of the peers its trust store keeps a note of: a sync
    /// bookmark, or a waiting object's sender.
    pub trust_peers: BTreeSet<Vec<u8>>,
    /// Items it still holds as origin, awaiting their AcceptReceipt.
    pub origin_copies: usize,
    /// Every filing, in order. A message filed twice in one mailbox appears
    /// twice.
    pub filed: Vec<Filing>,
    pub time: TimeStatus,
    /// Whether the node's mesh time has settled (design v1.4 row 48): a
    /// decision let it keep or move its offset, or its settle wait ran
    /// out. Until then it signs nothing, its users' UserCerts and its
    /// NodeKeys included, so no device can hold its users' keys yet. A
    /// node that keeps no mesh time is always settled.
    pub time_settled: bool,
    /// The physical part of the node's hybrid logical clock (design §13.1):
    /// milliseconds since the Unix epoch. `None` if it keeps no HLC yet.
    ///
    /// The run compares it with the harness's own clock: a node a day-ahead
    /// peer dragged forward shows here, since an HLC never goes back, and
    /// so does one that dated by its own far-off clock before its mesh
    /// time settled (design v1.4 row 48).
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
    /// tie, supports, as design v1.4 §13.2 (row 12) says.
    pub mesh_offset_ms: Option<i64>,
    /// Refusals in its log, in order.
    pub refusals: Vec<Refusal>,
    /// Times it answered "busy" because its disk was full.
    pub busy_answers: u64,
    /// Writes to its stores that failed because its disk was full: the
    /// fault fails real writes, so a node under it that refused none was
    /// never really full.
    pub refused_writes: u64,
    /// Times its per-host refusal bound (design §8.3) blocked a host. In
    /// the run every peer shares one host, so any block locks out honest
    /// nodes too (design v1.4 §19.3 step 6).
    pub hosts_blocked: u64,
    pub first_contact: Option<Contact>,
    pub crash_point_reached: bool,
    /// Every ReceiptEnvelope it holds now as a relay (design v1.4 §19.3
    /// step 4). The run scans these for mailbox ids and device kids, and
    /// compares the sizes of acceptances for one and for two recipients.
    pub relayed_receipts: Vec<StoredReceipt>,
    /// Messages whose acceptance this node dropped after signing custody,
    /// as [`NodeImpl::arm_lose_acceptance`] asked ([`Part::LoseAcceptance`]).
    pub acceptances_dropped: Vec<MsgId>,
    /// Messages for which it answered `have` to an Offer from its delivered
    /// set and queued the stored acceptance toward the origin again (design
    /// v1.4 §10.7), once per such answer.
    pub acceptances_resent: Vec<MsgId>,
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

    /// The node's mail work in hand ([`Backlog`]). `None`: not reported, and
    /// the run waits out its full bound after healing.
    fn backlog(&self, spec: &NodeSpec) -> BoxFut<'_, Result<Option<Backlog>, Error>> {
        let _ = spec;
        Box::pin(std::future::ready(Ok(None)))
    }

    /// Take back [`NodeSpec::crash_at`] while the node runs, so that no
    /// later item makes it crash ([`Part::CrashPoint`]). `Ok(true)` if it
    /// was taken back before the node met it; `Ok(false)` if the node had
    /// met it already, and has crashed or is crashing. A crash already
    /// reached stays reached. The crash point is a fault of the mail phase
    /// alone: the run disarms it when that phase ends without it, as the
    /// node would otherwise stop at a later phase's mail, with nothing
    /// there to restart it.
    fn disarm_crash(&self, spec: &NodeSpec) -> Result<bool, Error> {
        let _ = spec;
        Err("crash-point disarm not built".into())
    }

    /// Make the node's disk full, or free it again ([`Part::DiskFull`]):
    /// while full, every write to the node's stores fails as on a real
    /// full disk.
    fn set_disk_full(&self, spec: &NodeSpec, full: bool) -> Result<(), Error> {
        let _ = (spec, full);
        Err("disk-full control not built".into())
    }

    /// Checks the running node's stores for corruption (SQLite's integrity
    /// check, for a real node): `Ok` if every one is sound.
    fn check_stores(&self, spec: &NodeSpec) -> Result<(), Error> {
        let _ = spec;
        Err("store check not built".into())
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

    /// Test hook ([`Part::SwapK2`]): when this node, as destination, files
    /// message `msg` for `mailbox`, it swaps the escrowed K2 for one of its
    /// own and hashes the swap into `h2` and `wrap_hash`, as a node framing
    /// the sender would (design §19.3 step 7, v1.3). The device then
    /// rejects with code 5. Scoped to that one filing, like
    /// [`arm_wrong_release`](Self::arm_wrong_release); the run arms it
    /// before the sender's device can submit.
    fn arm_swap_k2(&self, spec: &NodeSpec, msg: &MsgId, mailbox: &str) -> Result<(), Error> {
        let _ = (spec, msg, mailbox);
        Err("swap-K2 hook not built".into())
    }

    /// Test hook ([`Part::TwoReleases`]): when this node releases K2 of
    /// message `msg` to a device of `mailbox`, it sends the origin a correct
    /// ReleaseReceipt but gives the device a wrong grant with a second
    /// ReleaseReceipt that matches the wrong grant (design §19.3 step 7,
    /// v1.3). The device rejects with code 4, embedding the second receipt.
    fn arm_two_releases(&self, spec: &NodeSpec, msg: &MsgId, mailbox: &str) -> Result<(), Error> {
        let _ = (spec, msg, mailbox);
        Err("two-releases hook not built".into())
    }

    /// Test hook ([`Part::LoseAcceptance`]): the first time this node takes
    /// custody of the acceptance ReceiptEnvelope of message `msg`, it signs
    /// the CustodyReceipt and then loses the item, as a node whose disk was
    /// restored from an older copy would (design §19.3 step 7, v1.4). It
    /// records the loss in [`NodeView::acceptances_dropped`] and otherwise
    /// behaves honestly, as an origin re-sending the Envelope too.
    fn arm_lose_acceptance(&self, spec: &NodeSpec, msg: &MsgId) -> Result<(), Error> {
        let _ = (spec, msg);
        Err("lose-acceptance hook not built".into())
    }

    /// Test hook ([`Part::SwapList`]): this node, as origin of message
    /// `msg`, puts a sealed list of its own in place of the one the sender's
    /// device sealed for `mailbox`'s destination, with a junk `kw` for that
    /// mailbox (so its device rejects with code 5), recomputes `wraps` to
    /// match, and files a Sent-copy key 9 that matches its own Envelopes
    /// (design §19.3 step 7, v1.4). It signs the SubmissionReceipt over the
    /// Envelopes it built.
    fn arm_swap_list(&self, spec: &NodeSpec, msg: &MsgId, mailbox: &str) -> Result<(), Error> {
        let _ = (spec, msg, mailbox);
        Err("swap-list hook not built".into())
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
    /// device must reject it with code 5. The wrap commitment covers the
    /// junk escrow (design v1.3), so the destination files it.
    pub junk_k2_for: Option<String>,
    /// Test hook ([`Part::UncommittedJunkK2`]): as `junk_k2_for`, but the
    /// Envelope's wrap commitment covers the wrap hash derived from `rs`,
    /// not the junk escrow. The destination must refuse the whole Envelope
    /// with Bounce reason 13 and file nothing (design §19.3 step 7, v1.3).
    pub junk_k2_uncommitted_for: Option<String>,
    /// Test hook ([`Part::MislabelledMek`]): for this recipient address, seal
    /// K1 to one of the recipient's two MEKs ([`Plan::two_meks`]) but name
    /// the other in the entry's `mek`, committing to the wrap as sealed. The
    /// device must reject it with code 2 (design §19.3 step 7, v1.3).
    pub mislabel_mek_for: Option<String>,
    /// Test hook ([`Part::ForgedFrom`]): put this address, another user's on
    /// another node, in the Message's `from` (with that user's mailbox, UIK
    /// and node), while signing with the sender's own certificates (design
    /// §19.3 step 7, v1.3). Recipients must show it as unverified, code 8.
    pub forge_from: Option<String>,
    /// [`Part::DeviceRenewal`]: ask for certified read (design §11.5: the
    /// Submit's `receipts` key 1). Each recipient device signs its
    /// DeliveryReceipt and is released K2 when it pulls the message, but
    /// cannot open it until [`ClientImpl::display`] makes the certified open:
    /// a status-2 ReadReceipt with OpenRelease, which releases K3. Until then
    /// the message is not in [`ClientView::inbox`].
    pub certified_read: bool,
}

/// A message as a recipient device holds it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Received {
    pub msg: MsgId,
    /// The sender's address, built from the verified records (UserCert and
    /// its node's NodeCert), never from the Message's `from` text.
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
    /// The message is shown as unverified with this status-3 reason code
    /// (design §11.4 step 7: 8 for a `from` that the sender's records do
    /// not back); `None` when it is shown as authentic.
    pub unverified: Option<u8>,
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
    /// The time its signer put on it: the milliseconds of its header's
    /// HLC (design §13.1). `None` where the device cannot read it (a read
    /// receipt sealed in its capsule). The run checks that a node dated
    /// each one it signed within two hours of the true time (§19.3 step
    /// 7, design v1.4 row 48).
    pub signed_ms: Option<u64>,
    /// The same for its Stamp, the node's own statement of the time
    /// (§11.7, §13.4).
    pub stamp_ms: Option<u64>,
    /// ReadReceipt status (1 displayed, 2 certified open, 3 rejected, 4
    /// declined).
    pub status: Option<u8>,
    /// The reason code of a status-3 ReadReceipt (design §11.5: 2 the wrap
    /// does not open, 4 the granted K2 does not match `h2`, 5 `kw` does not
    /// open, 8 the sender's records do not back it, ...), or a Bounce's
    /// reason (§11.7: 13 commitment mismatch, ...).
    ///
    /// A reason-13 Bounce names no mailbox, so its `recipient` is `None`.
    pub code: Option<u8>,
}

/// A message as one of its sender's devices holds it: the sealing device's
/// outbox record, or the Sent copy on the sender's other devices.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sent {
    pub msg: MsgId,
    pub receipts: Vec<Receipt>,
    /// Envelopes this device rebuilt byte for byte from the Submission (or,
    /// on another device, from a Sent-copy key 9 it checked against the
    /// Submit) and the SubmissionReceipt's `envelope_hlc`, whose oids are
    /// the receipt's `eids` (design §11.3, "Rebuilding the Envelopes"). No
    /// Envelope travels back to the sender.
    pub rebuilt_envelopes: u32,
    /// The device shows "your server changed this message": a rebuilt
    /// Envelope's oid is not in the receipt's `eids`, or a Sent-copy key 9
    /// fails its check against the Submit (design v1.4 §11.3).
    pub server_changed: bool,
    /// The device shows that it could not check the Sent copy: its node
    /// sent it without the key-9 list, so it is neither "all fine" nor
    /// "your server changed this message", and blames nobody.
    pub unchecked: bool,
}

/// What a client device holds now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientView {
    /// Every message shown in its mailbox; one shown twice appears twice.
    pub inbox: Vec<Received>,
    /// Its user's sent mail: the messages it sent and, synced, the Sent
    /// copies of those its user's other devices sent.
    pub sent: Vec<Sent>,
    /// [`Part::DeviceRenewal`]: the `oid` of this device's newest
    /// DeviceCert, the one a release first made now uses (design §11.4,
    /// v1.4 rows 30 and 31), in the same form as [`GrantCert::cert`];
    /// `None` if the device does not report it.
    pub device_cert: Option<Vec<u8>>,
}

/// Runs and drives client devices.
pub trait ClientImpl: Send + Sync {
    /// Run the device until the harness aborts it; called again on restart.
    fn run(&self, ctx: NodeCtx, spec: ClientSpec) -> BoxFut<'static, ()>;

    /// Compose, sign, seal and queue a message. Must work offline: the
    /// outbox sends it when the home node is reachable.
    ///
    /// The run sends a draft again when this fails or times out, and every
    /// draft it sends carries a random marker, so the same draft from the
    /// same device is a retry: it must name the message an earlier try
    /// queued, if one did, and never queue a second copy.
    fn send(&self, spec: &ClientSpec, draft: Draft) -> BoxFut<'_, Result<MsgId, Error>>;

    /// Show a received message on screen (the trigger for its ReadReceipt).
    /// For a certified message ([`Draft::certified_read`]) that the device
    /// holds unopened, this is the certified open of design §11.5 step 2:
    /// status-2 ReadReceipt, OpenRelease, the K3 grant, then the display and
    /// its status-1 ReadReceipt.
    fn display(&self, spec: &ClientSpec, msg: &MsgId) -> BoxFut<'_, Result<(), Error>>;

    /// What the device holds now.
    fn inspect(&self, spec: &ClientSpec) -> BoxFut<'_, Result<ClientView, Error>>;

    /// The device's mail work in hand ([`Backlog`]). `None`: not reported,
    /// and the run waits out its full bound after healing.
    fn backlog(&self, spec: &ClientSpec) -> BoxFut<'_, Result<Option<Backlog>, Error>> {
        let _ = spec;
        Box::pin(std::future::ready(Ok(None)))
    }

    /// Export the evidence bundle (`.mmevidence`) for one sent message and
    /// one recipient address, disclosing that recipient's wrap secret. Any
    /// device of the sender may be asked, as its own records allow (design
    /// §11.7: the sealing device from its outbox record, another from the
    /// Sent copy).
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

    /// Test hook ([`Part::FalseCode4`]): send a stamped status-3 ReadReceipt
    /// with code 4 for a message this device opened, embedding the correct
    /// ReleaseReceipt it was given, as a device claiming a bad key would
    /// (design §19.3 step 7, v1.4).
    fn send_false_code4(&self, spec: &ClientSpec, msg: &MsgId) -> BoxFut<'_, Result<(), Error>> {
        let _ = (spec, msg);
        Box::pin(std::future::ready(Err::<(), Error>(
            "false-code-4 hook not built".into(),
        )))
    }

    /// Test hook ([`Part::ForeignRelease`]): send a stamped status-3
    /// ReadReceipt with code 4 for message `msg`, which this device opened,
    /// embedding the genuine ReleaseReceipt it was given for another
    /// delivery, message `other` (design §19.3 step 7, v1.4). The verifier
    /// must find it malformed.
    fn send_foreign_release(
        &self,
        spec: &ClientSpec,
        msg: &MsgId,
        other: &MsgId,
    ) -> BoxFut<'_, Result<(), Error>> {
        let _ = (spec, msg, other);
        Box::pin(std::future::ready(Err::<(), Error>(
            "foreign-release hook not built".into(),
        )))
    }

    /// Renew this device's DeviceCert with a fresh KEM key, keeping its
    /// signing key and the old certificate valid until it expires
    /// ([`Part::DeviceRenewal`], design v1.4 row 11). Return only once the
    /// home node has accepted the new certificate (op 28) with status 0, or
    /// 12 if it already held it: the renewal is done then (design v1.4 rows
    /// 30 and 31). While the node answers status 23 (not yet valid: the
    /// certificate's `not_before` is ahead of the node's clock) keep
    /// retrying; the renewal is not done. Releases first made after it use
    /// the new certificate, and [`ClientView::device_cert`] names it. Grants
    /// of a delivery, its K3 grant included, stay sealed to the certificate
    /// chosen at its first release, and the evidence of mail delivered
    /// before the renewal must still verify. Each ReleaseReceipt carries
    /// the DeviceCert its grant is sealed to (key 23, row 31), so the
    /// evidence of mail delivered after the renewal carries the new one.
    fn renew_device(&self, spec: &ClientSpec) -> BoxFut<'_, Result<(), Error>> {
        let _ = spec;
        Box::pin(std::future::ready(Err::<(), Error>(
            "device renewal not built".into(),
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
    /// The recipient's home node: the grant check failed, it gave two
    /// different releases, or the commitment check shows it filed a wrap
    /// the sender did not commit to.
    HomeNode,
    /// The sender's server (the origin): the origin check shows an
    /// Envelope's sealed list is not the one the sender's device committed
    /// to (design v1.3 §11.7).
    SenderServer,
    /// A dispute between the recipient and its home node.
    Dispute,
}

/// How one of the verifier's checks came out (design v1.3 §11.7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CheckResult {
    /// The file lacks what the check needs.
    #[default]
    NotMade,
    Passed,
    Failed,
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
    /// Envelope bodies in the file that count (key 4: rebuilt on the
    /// sender's device, each among the SubmissionReceipt's `eids`).
    pub envelopes: u32,
    /// The file carries the Submission's list hashes (key 9) and they give
    /// the Submit's `lists`.
    pub list_hashes: bool,
    /// The file carries the committed wrap hashes (key 10) for this
    /// recipient's Envelope, sorted, and they give its `wraps`.
    pub committed_wraps: bool,
    /// The origin check: every counting Envelope's list is the one the
    /// sender's device committed to (from key 9, or from every Envelope).
    pub origin_check: CheckResult,
    /// The commitment check: the AcceptReceipt's `wrap_hash` is among the
    /// committed wrap hashes.
    pub commitment_check: CheckResult,
    /// Two different ReleaseReceipts from one node for one predecessor and
    /// `which`, the file's and those a rejection embeds, flagged as that
    /// node's misbehaviour.
    pub two_releases: bool,
    /// A stamped status-3 receipt is present but malformed (design v1.4
    /// §11.5: for example it embeds another delivery's ReleaseReceipt), so
    /// it is listed and not counted.
    pub malformed_rejection: bool,
    /// [`Part::DeviceRenewal`]: for each grant the grant check recomputed,
    /// the DeviceCert whose KEM key recomputed it: the one its
    /// ReleaseReceipt carries in key 23, which the verifier uses alone
    /// (design v1.4 §11.7, row 31). Empty when no grant recomputes.
    pub grant_certs: Vec<GrantCert>,
}

/// One grant the verifier recomputed, and the certificate it used.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GrantCert {
    /// The ReleaseReceipt's `which`: 2 for the K2 grant, 3 for the K3 grant
    /// of a certified open.
    pub which: u8,
    /// The `oid` of the DeviceCert whose KEM key recomputed the grant: the
    /// one the ReleaseReceipt carries (key 23, design v1.4 row 31).
    pub cert: Vec<u8>,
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
    /// Names of the nodes to dial, in this order; reach each with
    /// `ctx.peer(name)`.
    pub targets: Vec<String>,
}

/// One session the rogue tried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RogueSession {
    pub target: String,
    /// The application close code it got, if the peer closed.
    pub close_code: Option<u64>,
    /// The length of the reason the peer gave with its close. A refusal
    /// gives none: the close code is all a refused peer learns.
    pub close_reason_bytes: u64,
    /// Bytes it received on any application stream.
    pub app_bytes: u64,
    /// Stream and datagram frames the peer sent it (QUIC STREAM,
    /// RESET_STREAM, STOP_SENDING and DATAGRAM frames, as the connection
    /// counted them). A refusal sends none: it keeps both halves of the
    /// auth stream open until it closes. Counted below the stream API, so
    /// bytes that came in just before a close, which the close keeps from
    /// ever being read, still show.
    pub stream_frames: u64,
    /// The peer sent it an AuthAccept (design §8.3).
    pub auth_accepted: bool,
    /// How long after the peer had the rogue's whole AuthInit (its ACK of
    /// the auth stream reached the rogue) the peer's close reached it. A
    /// node that judges the AuthInit refuses within its refusal delay
    /// (§8.3); one that leaves the rogue to its authentication timer
    /// takes that timer's whole length. `None` when no close came, or the
    /// close came before that ACK.
    pub close_after_ack: Option<Duration>,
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
    /// Its own key id.
    pub identity: Vec<u8>,
    /// The id of every object it presented in its AuthInit: its bundle
    /// and a canary, an object of its own that no node holds before. A node
    /// that refused it must hold none of them that it did not hold before.
    pub presented: BTreeSet<Vec<u8>>,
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
