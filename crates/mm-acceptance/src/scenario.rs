//! The acceptance run of design §19.3, phase by phase, scoring each check.
//!
//! Phases: genesis, mail under faults, heal and verify, the cheating cases,
//! a relayed acceptance, joiner, rogues. A
//! phase runs only if the parts its checks need are built; a check whose
//! parts are missing stays "not built", and one whose prerequisite check
//! failed fails too, without running.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mm_testkit::rng::Rng;
use mm_testkit::{Mesh, Schedule, Seed};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

use crate::lan::LanSegment;
use crate::score::{CheckId, Outcome, Scoreboard};
use crate::sut::*;
use crate::topology::{self, GENESIS, JOINER, JOINER_USER, LAN, OPERATORS, USERS};

/// How long and how large a run is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// For CI: outages at 1/60 of the design's durations over a 2-minute
    /// window, and a 256 KiB attachment.
    Ci,
    /// Closer to the design: outages at 1/10 over 15 minutes, and the 1 MiB
    /// attachment of §19.3.
    Full,
    /// For testing the run itself against stand-ins: a 6-second window,
    /// outages at 1/600, a 4 KiB attachment, and every wait cut to 20 s.
    Smoke,
}

impl Mode {
    /// `MM_ACCEPT_MODE=full` selects [`Mode::Full`]; anything else CI.
    pub fn from_env() -> Self {
        match std::env::var("MM_ACCEPT_MODE").as_deref() {
            Ok("full") => Self::Full,
            _ => Self::Ci,
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Ci => "ci",
            Self::Full => "full",
            Self::Smoke => "smoke",
        }
    }

    /// Real seconds per protocol second, for outage durations.
    pub fn time_scale(self) -> f64 {
        match self {
            Self::Ci => 1.0 / 60.0,
            Self::Full => 1.0 / 10.0,
            Self::Smoke => 1.0 / 600.0,
        }
    }

    /// How long the mail phase runs with faults before healing.
    pub fn window(self) -> Duration {
        match self {
            Self::Ci => Duration::from_secs(120),
            Self::Full => Duration::from_secs(15 * 60),
            Self::Smoke => Duration::from_secs(6),
        }
    }

    pub fn attachment_bytes(self) -> usize {
        match self {
            Self::Ci => 256 * 1024,
            Self::Full => 1024 * 1024,
            Self::Smoke => 4 * 1024,
        }
    }

    /// How long to let the mesh settle before checking that something did
    /// not happen: long enough for a stray filing or receipt to land.
    pub fn settle(self) -> Duration {
        match self {
            Self::Smoke => Duration::from_secs(1),
            _ => topology::LONGEST_RTT * 4,
        }
    }

    /// The longest any one wait may take, if this mode caps waits.
    pub fn wait_cap(self) -> Option<Duration> {
        match self {
            Self::Smoke => Some(Duration::from_secs(20)),
            _ => None,
        }
    }

    /// How long every node and device must report no mail work in hand
    /// before a post-heal wait ends short of its bound (see
    /// [`Backlog`]): five of the longest round trips, so a device's sync
    /// passes and a node's retries both fit inside it. Each device must also
    /// finish two sync passes within it. `MM_ACCEPT_QUIET=off` keeps every
    /// wait to its full bound, for comparing the two.
    pub fn quiet_time(self) -> Option<Duration> {
        if std::env::var("MM_ACCEPT_QUIET").as_deref() == Ok("off") {
            return None;
        }
        Some(match self {
            Self::Smoke => Duration::from_secs(2),
            _ => topology::LONGEST_RTT * 5,
        })
    }
}

/// One run's settings.
#[derive(Clone, Debug)]
pub struct RunConfig {
    pub seed: Seed,
    pub mode: Mode,
    /// A folder for the nodes' and clients' data; emptied first.
    pub data_root: PathBuf,
}

/// Run the acceptance scenario against `system` and score it.
pub async fn run(system: &System, cfg: &RunConfig) -> Scoreboard {
    let mut board = Scoreboard::new(cfg.seed.0, cfg.mode.key());
    // A built check starts open: "not built" with nothing missing, until a
    // phase decides it.
    for check in CheckId::ALL {
        board.set(check, Outcome::NotBuilt(system.missing(check.needs())));
    }
    if CheckId::ALL
        .iter()
        .all(|c| !system.missing(c.needs()).is_empty())
    {
        return board;
    }
    let _ = std::fs::remove_dir_all(&cfg.data_root);
    let mut run = Run::new(system.clone(), cfg.clone(), board);
    tracing::info!("phase: genesis");
    run.genesis().await;
    tracing::info!("phase: mail under faults");
    run.mail().await;
    tracing::info!("phase: cheating cases");
    run.cheats().await;
    tracing::info!("phase: relayed acceptance");
    run.relay().await;
    tracing::info!("phase: joiner");
    run.joiner().await;
    tracing::info!("phase: rogues");
    run.rogues().await;
    tracing::info!("phase: done");
    run.mesh.shutdown().await;
    for check in CheckId::ALL {
        if run.board_open(check) {
            run.board.set(
                check,
                Outcome::Fail("the run never reached this check".into()),
            );
        }
    }
    run.board
}

/// The rogue checks against N4 alone, before it has met the mesh: the run
/// founds the mesh, starts N4 and nothing else, and has each of `variants`
/// dial it, judged exactly as the scoreboard's rogue checks judge (design
/// v1.4 §19.3 step 6). No genesis node runs, so N4 never syncs: whatever it
/// refuses with, it knows from its join kit alone. For rogue (e) that is
/// the point: in the scoreboard it dials N4 after N4 has joined and synced,
/// so there the refusal could rest on what the mesh told N4; here only
/// the kit's own Revocation (kit key 7) can make N4 answer 0x11. N4 must
/// also still report no first contact afterwards.
pub async fn lone_joiner_rogues(
    system: &System,
    cfg: &RunConfig,
    variants: &[RogueVariant],
) -> Result<Vec<(RogueVariant, Result<(), String>)>, String> {
    let _ = std::fs::remove_dir_all(&cfg.data_root);
    let board = Scoreboard::new(cfg.seed.0, cfg.mode.key());
    let mut run = Run::new(system.clone(), cfg.clone(), board);
    let r = run.lone_joiner(variants).await;
    run.mesh.shutdown().await;
    r
}

/// A message the run sends, and what it expects of it.
#[derive(Clone, Debug)]
struct ExpMsg {
    label: String,
    id: MsgId,
    sender_device: String,
    sender_addr: String,
    draft: Draft,
    /// The subject every recipient must see: the draft's, after the
    /// stream-safe process of design v1.4 row 10.
    want_subject: String,
    /// Plaintext pieces no node may store: the body's marker line and a
    /// slice of each attachment.
    markers: Vec<Vec<u8>>,
    rcpts: Vec<ExpRcpt>,
}

#[derive(Clone, Debug)]
struct ExpRcpt {
    user: String,
    addr: String,
    home: String,
    devices: Vec<String>,
    /// The sender sealed a junk wrap for this recipient.
    junk: bool,
}

impl ExpMsg {
    fn normal_rcpts(&self) -> impl Iterator<Item = &ExpRcpt> {
        self.rcpts.iter().filter(|r| !r.junk)
    }

    /// How many Envelopes its Submissions make: one per destination node
    /// (design §11.3 step 6; no list here is large enough to split) for the
    /// visible variant (To and Cc), and one for each Bcc recipient's own
    /// variant (design §11.2: each is sealed and submitted on its own).
    fn envelopes(&self) -> u32 {
        let bcc = self.rcpts.iter().filter(|r| self.is_bcc(r)).count() as u32;
        self.visible_envelopes() + bcc
    }

    /// How many Envelopes the variant sealed to `r` makes: those its
    /// evidence file carries.
    fn envelopes_for(&self, r: &ExpRcpt) -> u32 {
        if self.is_bcc(r) {
            1
        } else {
            self.visible_envelopes()
        }
    }

    fn visible_envelopes(&self) -> u32 {
        let homes: BTreeSet<&str> = self
            .rcpts
            .iter()
            .filter(|r| !self.is_bcc(r))
            .map(|r| r.home.as_str())
            .collect();
        homes.len() as u32
    }

    /// `r` is only in Bcc, so it gets a variant of its own.
    fn is_bcc(&self, r: &ExpRcpt) -> bool {
        let d = &self.draft;
        d.bcc.contains(&r.addr) && !d.to.contains(&r.addr) && !d.cc.contains(&r.addr)
    }

    fn involves_node(&self, node: &str, homes: &BTreeMap<String, String>) -> bool {
        self.rcpts.iter().any(|r| r.home == node)
            || homes.get(&self.sender_addr).is_some_and(|h| h == node)
    }
}

/// A cheating case of §19.3 step 7, run on its own after the mail phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cheat {
    /// A sender escrows a junk K2, covered by its wrap commitment.
    JunkK2,
    /// A sender escrows a junk K2 but commits to the honest wrap hash
    /// (v1.3: Bounce reason 13).
    UncommittedJunkK2,
    /// A home node releases a wrong K2.
    WrongRelease,
    /// A device sends a false code-5 rejection.
    FalseRejection,
    /// A sender seals K1 to one MEK and names another (v1.3).
    MislabelledMek,
    /// A destination swaps the escrowed K2 when filing (v1.3).
    SwappedK2,
    /// A home node gives the origin a correct release and the device a
    /// wrong grant with a second release (v1.3).
    TwoReleases,
    /// A Message names another sender in `from` (v1.3).
    ForgedFrom,
    /// A device sends a false code 4 embedding the correct release (v1.4).
    FalseCode4,
    /// A device embeds another delivery's release in a code 4 (v1.4).
    ForeignRelease,
    /// An origin swaps a sealed list and files a matching key 9 (v1.4).
    ListSwap,
}

/// Which node a cheating case arms, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arm {
    WrongRelease,
    SwapK2,
    TwoReleases,
    SwapList,
}

impl Cheat {
    const ALL: [Self; 11] = [
        Self::JunkK2,
        Self::UncommittedJunkK2,
        Self::WrongRelease,
        Self::FalseRejection,
        Self::MislabelledMek,
        Self::SwappedK2,
        Self::TwoReleases,
        Self::ForgedFrom,
        Self::FalseCode4,
        Self::ForeignRelease,
        Self::ListSwap,
    ];

    fn check(self) -> CheckId {
        match self {
            Self::JunkK2 => CheckId::JunkK2Refused,
            Self::UncommittedJunkK2 => CheckId::UncommittedJunkK2Bounced,
            Self::WrongRelease => CheckId::WrongReleaseBlamed,
            Self::FalseRejection => CheckId::FalseRejectionRefuted,
            Self::MislabelledMek => CheckId::MislabelledMekBlamed,
            Self::SwappedK2 => CheckId::SwappedK2Blamed,
            Self::TwoReleases => CheckId::TwoReleasesBlamed,
            Self::ForgedFrom => CheckId::ForgedFromUnverified,
            Self::FalseCode4 => CheckId::FalseCode4Disputed,
            Self::ForeignRelease => CheckId::ForeignReleaseNotCounted,
            Self::ListSwap => CheckId::ListSwapBlamed,
        }
    }

    /// (label, sender device, recipient user). Each crosses nodes. The
    /// list swap is sent by user a1, who has a second device to show the
    /// warning; every recipient has one device.
    fn mail(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::JunkK2 => ("junk K2", "A2", "c2"),
            Self::UncommittedJunkK2 => ("uncommitted junk K2", "B1", "c2"),
            Self::WrongRelease => ("wrong release", "C1", "a2"),
            Self::FalseRejection => ("false rejection", "A2", "c1"),
            Self::MislabelledMek => ("mislabelled MEK", "B2", "a2"),
            Self::SwappedK2 => ("swapped K2", "A2", "b1"),
            Self::TwoReleases => ("two releases", "C2", "b2"),
            Self::ForgedFrom => ("forged from", "A2", "c1"),
            Self::FalseCode4 => ("false code 4", "B1", "c2"),
            Self::ForeignRelease => ("foreign release", "C1", "b1"),
            Self::ListSwap => ("swapped list", "A1", "b2"),
        }
    }

    /// The status-3 reason code the recipient device sends; `None` when the
    /// Envelope is refused and nothing reaches a device.
    fn code(self) -> Option<u8> {
        match self {
            Self::UncommittedJunkK2 => None,
            Self::MislabelledMek => Some(2),
            Self::WrongRelease | Self::TwoReleases | Self::FalseCode4 | Self::ForeignRelease => {
                Some(4)
            }
            Self::JunkK2 | Self::FalseRejection | Self::SwappedK2 | Self::ListSwap => Some(5),
            Self::ForgedFrom => Some(8),
        }
    }

    /// The node hook the case arms, if any.
    fn arm(self) -> Option<Arm> {
        match self {
            Self::WrongRelease => Some(Arm::WrongRelease),
            Self::SwappedK2 => Some(Arm::SwapK2),
            Self::TwoReleases => Some(Arm::TwoReleases),
            Self::ListSwap => Some(Arm::SwapList),
            _ => None,
        }
    }

    /// Whether the recipient device lies, once the message shows on it.
    fn lies(self) -> bool {
        matches!(
            self,
            Self::FalseRejection | Self::FalseCode4 | Self::ForeignRelease
        )
    }

    /// The user whose address a forged `from` names: on a third node.
    const FORGED_AS: &'static str = "b1";
    /// The sender's second device, which exports the list swap's evidence.
    const SECOND_DEVICE: &'static str = "A1b";

    /// The sender's device that exports the case's evidence.
    fn exporter(self, m: &ExpMsg) -> &str {
        if self == Self::ListSwap {
            Self::SECOND_DEVICE
        } else {
            m.sender_device.as_str()
        }
    }
}

/// Problems found by one check; reported as a count and the first few.
#[derive(Default)]
struct Problems(Vec<String>);

impl Problems {
    fn push(&mut self, p: impl Into<String>) {
        self.0.push(p.into());
    }

    fn result(self) -> Result<(), String> {
        if self.0.is_empty() {
            return Ok(());
        }
        let shown: Vec<_> = self.0.iter().take(4).cloned().collect();
        let more = self.0.len().saturating_sub(shown.len());
        let tail = if more > 0 {
            format!("; and {more} more")
        } else {
            String::new()
        };
        Err(format!(
            "{} problem(s): {}{tail}",
            self.0.len(),
            shown.join("; ")
        ))
    }
}

fn outcome(r: Result<(), String>) -> Outcome {
    match r {
        Ok(()) => Outcome::Pass,
        Err(e) => Outcome::Fail(e),
    }
}

/// Restarts N2 after its crash point: the node is gone mid-step, and
/// starts again from its data folder, not armed again. `crash_at` is
/// cleared only with the start, with no wait between: a caller aborted in
/// the pause leaves N2 stopped but still marked armed, so the end of the
/// mail phase ([`Run::end_crash_point`]) restarts it.
async fn restart_n2(mesh: &Mesh, n2: &Mutex<NodeSpec>) {
    mesh.set_offline("N2", true);
    mesh.stop("N2").await;
    sleep(Duration::from_secs(1)).await;
    lock(n2).crash_at = None;
    let _ = mesh.start("N2");
    mesh.set_offline("N2", false);
}

/// What the run observed of the faults it injected.
#[derive(Default)]
struct FaultRecord {
    offline_done: Mutex<BTreeSet<String>>,
    crashed: AtomicBool,
    saw_unsynced: AtomicBool,
    disk_error: Mutex<Option<String>>,
    busy_before: AtomicU64,
    refused_before: AtomicU64,
}

/// The device that renews its DeviceCert once the mail phase is scored
/// (design v1.4 row 11), and its user, who has no other device: every grant
/// for that user's mail is this device's.
const RENEWING_DEVICE: &str = "A2";
const RENEWING_USER: &str = "a2";
/// A certified-read message delivered to A2 before its renewal and opened
/// after it, so its K3 grant is released under the new certificate's
/// lifetime and must still use the old one (design v1.4 row 11).
const CERTIFIED_ACROSS: &str = "certified, opened after A2's renewal";
/// A message delivered to A2 after its renewal, under the new certificate.
const AFTER_RENEWAL: &str = "after A2's renewal";

const INSPECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the run waits for every genesis node's mesh time to settle
/// before it judges the clients (design v1.4 row 48): the nodes' settle
/// wait (`time_settle_wait`, two minutes by default), after which a node
/// with no decision dates by its own clock, and a margin for slow
/// inspections. The nodes started before this wait does, so a node with
/// that wait always settles within it; the run notes how long it took.
const TIME_SETTLE_BOUND: Duration = Duration::from_secs(150);
/// The origin's re-send timer at its floor (design §10.5, `e2e_timeout`:
/// at least an hour).
const E2E_TIMEOUT: Duration = Duration::from_secs(60 * 60);
/// The per-host refusal bound every node gets (design v1.4 §19.3 step 6):
/// far above what five rogues and the honest nodes' retries can reach in a
/// minute, since every peer comes through the loopback relays.
pub(crate) const REFUSAL_HOST_LIMIT: u32 = 10_000;

/// How long after a node has a rogue's whole AuthInit its refusal may take
/// to reach the rogue: the node's longest refusal delay (§8.3), and two
/// round trips of the slowest link for its ACK and its close to travel. A
/// node that judges the AuthInit refuses well within it; one that never
/// decides and leaves the rogue to its authentication timer (10 s) does
/// not, though the timer's close carries the same code.
pub(crate) fn refusal_promptness() -> Duration {
    crate::mail::node_params(REFUSAL_HOST_LIMIT).refusal_delay.1 + topology::LONGEST_RTT * 2
}
/// N3's clock is a day ahead (§19.3 step 7).
const N3_CLOCK_OFFSET_MS: i64 = 86_400_000;
/// How far a node's time may be from the truth and still count as right:
/// one hour for an unsynced responder's radius (§13.2) plus one hour for
/// how far an unsynced HLC may run ahead of its clock (Δ, §13.1). A day off
/// is far outside it. The same bound holds for the time on every receipt
/// a node signs (design v1.4 row 48).
const CLOCK_TOLERANCE_MS: i64 = 2 * 3_600_000;
const POLL: Duration = Duration::from_millis(500);
/// `min_padded_receipts` (design v1.4 §11.7, §16): the least a sealed
/// ReceiptEnvelope's items are padded to.
const MIN_PADDED_RECEIPTS: usize = 1280;

/// The label of the mail phase's stream-safe message (design v1.4 row 10).
const STREAM_SAFE_LABEL: &str = "stream-safe text";
/// Its subject as drafted: one base letter and a run of 40 U+0301
/// COMBINING ACUTE ACCENT, more than the 30 non-starters a stream-safe text
/// may hold in a row (UAX #15 D4).
const STREAM_SAFE_DRAFTED: &str = concat!(
    "stream-safe a",
    "\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}",
    "\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}",
    "\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}",
    "\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}",
);
/// What every recipient must show (design v1.4 §3.1): U+034F COMBINING
/// GRAPHEME JOINER inserted after the 30th mark, then NFC, which composes
/// the letter with the first mark. Checked with Python's unicodedata.
const STREAM_SAFE_SHOWN: &str = concat!(
    "stream-safe \u{e1}",
    "\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}",
    "\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}",
    "\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}",
    "\u{34f}",
    "\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}",
);

struct Run {
    sys: System,
    cfg: RunConfig,
    mesh: Mesh,
    lan: Arc<LanSegment>,
    board: Scoreboard,
    rng: Rng,
    founding: Founding,
    nodes: BTreeMap<String, Arc<Mutex<NodeSpec>>>,
    clients: BTreeMap<String, ClientSpec>,
    /// Address to home node name.
    homes: BTreeMap<String, String>,
    /// The harness's clock when the run began: nothing in it was signed
    /// earlier.
    started_ms: i64,
}

impl Run {
    fn new(sys: System, cfg: RunConfig, board: Scoreboard) -> Self {
        let mesh = Mesh::builder()
            .seed(cfg.seed)
            .default_profile(topology::p2())
            .build();
        let rng = Rng::new(cfg.seed.derive(&["acceptance"]));
        Self {
            sys,
            cfg,
            mesh,
            lan: LanSegment::new(LAN),
            board,
            rng,
            founding: Founding::default(),
            nodes: BTreeMap::new(),
            clients: BTreeMap::new(),
            started_ms: wall_clock_ms(),
            homes: BTreeMap::new(),
        }
    }

    // ---- bookkeeping -----------------------------------------------------

    /// Whether `check` should run now: built, not yet decided, and no
    /// prerequisite failed (if one did, it fails here too).
    fn ready(&mut self, check: CheckId) -> bool {
        if !matches!(self.board.get(check), Outcome::NotBuilt(p) if p.is_empty()) {
            return false;
        }
        if let Some(dep) = check
            .after()
            .iter()
            .find(|d| !matches!(self.board.get(**d), Outcome::Pass))
        {
            let why = match self.board.get(*dep) {
                Outcome::Fail(_) => format!("blocked: {dep} failed"),
                _ => format!("blocked: {dep} did not pass"),
            };
            self.board.set(check, Outcome::Fail(why));
            return false;
        }
        true
    }

    /// Fail every still-open check in `checks` with `why`.
    fn fail_all(&mut self, checks: &[CheckId], why: &str) {
        for c in checks {
            if matches!(self.board.get(*c), Outcome::NotBuilt(p) if p.is_empty()) {
                self.board.set(*c, Outcome::Fail(why.to_string()));
            }
        }
    }

    /// `d`, cut to the mode's cap.
    fn bound(&self, d: Duration) -> Duration {
        self.cfg.mode.wait_cap().map_or(d, |c| d.min(c))
    }

    fn time_scale(&self) -> f64 {
        self.cfg.mode.time_scale()
    }

    fn plan(&self) -> Plan {
        let users = USERS
            .iter()
            .chain(std::iter::once(&JOINER_USER))
            .map(|(name, home, devices)| UserPlan {
                name: name.to_string(),
                home: home.to_string(),
                devices: devices.iter().map(|d| d.to_string()).collect(),
            })
            .collect();
        Plan {
            seed: self.cfg.seed.derive(&["founding"]),
            quorum: 2,
            operators: OPERATORS.iter().map(|o| o.to_string()).collect(),
            genesis_nodes: GENESIS
                .iter()
                .zip(OPERATORS)
                .map(|(n, op)| NodePlan {
                    name: n.to_string(),
                    operator: op.to_string(),
                    endorsers: Vec::new(),
                    stale_contacts: false,
                })
                .collect(),
            joiner: NodePlan {
                name: JOINER.to_string(),
                operator: OPERATORS[3].to_string(),
                endorsers: vec![OPERATORS[0].to_string(), OPERATORS[1].to_string()],
                stale_contacts: true,
            },
            users,
            rogues: RogueVariant::ALL.to_vec(),
            time_scale: self.time_scale(),
            two_meks: vec![Cheat::MislabelledMek.mail().2.to_string()],
        }
    }

    fn data_dir(&self, name: &str) -> PathBuf {
        self.cfg.data_root.join(name)
    }

    fn start_node(&mut self, name: &str) -> Result<(), String> {
        let node = self.sys.node.clone().ok_or("no node")?;
        let kit = self
            .founding
            .nodes
            .get(name)
            .cloned()
            .ok_or_else(|| format!("genesis made no kit for {name}"))?;
        let on_lan = name == "N2" || name == JOINER;
        let spec = NodeSpec {
            name: name.to_string(),
            kit: Arc::new(kit),
            data_dir: self.data_dir(name),
            lan: (on_lan && self.sys.has(Part::Beacons)).then(|| self.lan.port(name)),
            clock_offset_ms: if name == "N3" && self.sys.has(Part::ClockSkew) {
                N3_CLOCK_OFFSET_MS
            } else {
                0
            },
            // Armed only when the mail phase, which watches for it, can run.
            crash_at: (name == "N2"
                && self.sys.has(Part::CrashPoint)
                && self.sys.has(Part::Client))
            .then_some(CrashPoint::AfterCommitBeforeReceipt),
            time_scale: self.time_scale(),
            refusal_host_limit: REFUSAL_HOST_LIMIT,
        };
        let _ = std::fs::create_dir_all(&spec.data_dir);
        let spec = Arc::new(Mutex::new(spec));
        self.nodes.insert(name.to_string(), spec.clone());
        self.mesh
            .add_task(name, move |ctx| {
                let s = lock(&spec).clone();
                node.run(ctx, s)
            })
            .map_err(|e| format!("could not start {name}: {e}"))
    }

    async fn inspect_node(&self, name: &str) -> Result<NodeView, String> {
        let node = self.sys.node.as_ref().ok_or("no node")?;
        let spec = lock(self.nodes.get(name).ok_or("unknown node")?).clone();
        match timeout(INSPECT_TIMEOUT, node.inspect(&spec)).await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(format!("inspecting {name}: {e}")),
            Err(_) => Err(format!("inspecting {name} timed out")),
        }
    }

    async fn inspect_nodes(&self, names: &[&str]) -> Result<BTreeMap<String, NodeView>, String> {
        let mut out = BTreeMap::new();
        for n in names {
            out.insert(n.to_string(), self.inspect_node(n).await?);
        }
        Ok(out)
    }

    /// Waits until every node in `names` reports its mesh time settled
    /// ([`NodeView::time_settled`]), up to [`TIME_SETTLE_BOUND`].
    async fn wait_time_settled(&self, names: &[&str]) -> Result<(), String> {
        let bound = self.bound(TIME_SETTLE_BOUND);
        let start = Instant::now();
        loop {
            let last = match self.inspect_nodes(names).await {
                Ok(views) => {
                    let waiting: Vec<&String> = views
                        .iter()
                        .filter(|(_, v)| !v.time_settled)
                        .map(|(n, _)| n)
                        .collect();
                    if waiting.is_empty() {
                        let after = start.elapsed().as_secs_f64();
                        tracing::info!(after_s = after, "mesh time settled on {names:?}");
                        self.mesh
                            .net()
                            .note(format!("mesh time settled on {names:?} after {after:.1}s"));
                        return Ok(());
                    }
                    format!("mesh time not settled on {waiting:?}")
                }
                Err(e) => e,
            };
            if start.elapsed() >= bound {
                return Err(format!("within {}s: {last}", bound.as_secs()));
            }
            sleep(POLL).await;
        }
    }

    fn ensure_client(&mut self, device: &str) -> Result<(), String> {
        if self.clients.contains_key(device) {
            return Ok(());
        }
        let client = self.sys.client.clone().ok_or("no client")?;
        let (user, home) = USERS
            .iter()
            .chain(std::iter::once(&JOINER_USER))
            .find(|(_, _, ds)| ds.contains(&device))
            .map(|(u, h, _)| (u.to_string(), h.to_string()))
            .ok_or_else(|| format!("no user has device {device}"))?;
        let address = self
            .founding
            .addresses
            .get(&user)
            .cloned()
            .ok_or_else(|| format!("genesis made no address for {user}"))?;
        let kit = self
            .founding
            .devices
            .get(device)
            .cloned()
            .ok_or_else(|| format!("genesis made no kit for device {device}"))?;
        let spec = ClientSpec {
            name: device.to_string(),
            user,
            address,
            home: home.clone(),
            kit: Arc::new(kit),
            data_dir: self.data_dir(device),
            time_scale: self.time_scale(),
        };
        let _ = std::fs::create_dir_all(&spec.data_dir);
        self.mesh
            .net()
            .set_profile_both(device, &home, topology::p2());
        self.clients.insert(device.to_string(), spec.clone());
        self.mesh
            .add_task(device, move |ctx| client.run(ctx, spec.clone()))
            .map_err(|e| format!("could not start {device}: {e}"))
    }

    async fn inspect_client(&self, device: &str) -> Result<ClientView, String> {
        let client = self.sys.client.as_ref().ok_or("no client")?;
        let spec = self.clients.get(device).ok_or("unknown client")?;
        match timeout(INSPECT_TIMEOUT, client.inspect(spec)).await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(format!("inspecting {device}: {e}")),
            Err(_) => Err(format!("inspecting {device} timed out")),
        }
    }

    async fn inspect_clients(&self) -> Result<BTreeMap<String, ClientView>, String> {
        let mut out = BTreeMap::new();
        for d in self.clients.keys() {
            out.insert(d.clone(), self.inspect_client(d).await?);
        }
        Ok(out)
    }

    fn rcpt(&self, user: &str, junk: bool) -> ExpRcpt {
        let (_, home, devices) = USERS
            .iter()
            .chain(std::iter::once(&JOINER_USER))
            .find(|(u, _, _)| *u == user)
            .expect("known user");
        ExpRcpt {
            user: user.to_string(),
            addr: self.founding.addresses[user].clone(),
            home: home.to_string(),
            devices: devices.iter().map(|d| d.to_string()).collect(),
            junk,
        }
    }

    // ---- phase 1: genesis --------------------------------------------------

    async fn genesis(&mut self) {
        if !self.ready(CheckId::Genesis) {
            return;
        }
        let r = self.genesis_inner().await;
        self.board.set(CheckId::Genesis, outcome(r));
    }

    /// Founds the mesh: every kit, the joiner's and the rogues' included.
    /// Starts nothing.
    fn found(&mut self) -> Result<(), String> {
        let admin = self.sys.admin.clone().ok_or("no admin")?;
        self.founding = admin
            .found(&self.plan())
            .map_err(|e| format!("founding failed: {e}"))?;
        for (user, addr) in &self.founding.addresses {
            if let Some((_, home, _)) = USERS
                .iter()
                .chain(std::iter::once(&JOINER_USER))
                .find(|(u, _, _)| u == user)
            {
                self.homes.insert(addr.clone(), home.to_string());
            }
        }
        Ok(())
    }

    async fn genesis_inner(&mut self) -> Result<(), String> {
        self.found()?;
        for (a, b, profile) in topology::backbone() {
            self.mesh.net().set_profile_both(a, b, profile);
        }
        for n in GENESIS {
            self.start_node(n)?;
        }
        let bound = self.bound(Duration::from_secs(60) + topology::LONGEST_RTT * 20);
        let mut last = String::new();
        let deadline = Instant::now() + bound;
        while Instant::now() < deadline {
            match self.inspect_nodes(&GENESIS).await {
                Ok(views) => {
                    let mut p = Problems::default();
                    for (n, v) in &views {
                        for other in GENESIS.iter().filter(|o| *o != n) {
                            if !v.allied.contains(*other) {
                                p.push(format!("{n} does not see {other} as allied"));
                            }
                        }
                    }
                    match p.result() {
                        Ok(()) => return Ok(()),
                        Err(e) => last = e,
                    }
                }
                Err(e) => last = e,
            }
            sleep(POLL).await;
        }
        Err(format!("not allied within {}s: {last}", bound.as_secs()))
    }

    // ---- phase 2 and 3: mail under faults, heal, check ----------------------

    const MAIL_CHECKS: [CheckId; 13] = [
        CheckId::MailDelivered,
        CheckId::EndToEndEncrypted,
        CheckId::SenderSignatures,
        CheckId::SendReceipts,
        CheckId::DeliveryReceipts,
        CheckId::ReadReceipts,
        CheckId::EvidenceVerifies,
        CheckId::Converged,
        CheckId::CrashSafe,
        CheckId::ClockSkew,
        CheckId::DiskFull,
        CheckId::JunkWrapRefused,
        CheckId::EvidenceAfterRenewal,
    ];

    async fn mail(&mut self) {
        let run: Vec<CheckId> = Self::MAIL_CHECKS
            .into_iter()
            .filter(|c| self.ready(*c))
            .collect();
        if !run.is_empty()
            && let Err(e) = self.mail_inner().await
        {
            self.fail_all(&run, &e);
        }
        self.end_crash_point().await;
    }

    /// Ends N2's crash point with the mail phase. N2 runs armed from its
    /// start ([`NodeSpec::crash_at`]), and only that phase watches for the
    /// crash and restarts N2 ([`Self::spawn_monitor`]). Left armed, the
    /// first item filed on N2 in a later phase would stop it for the rest
    /// of the run, and every later check through N2 would fail for that
    /// alone. So when the phase ends without the crash (it failed before
    /// its mail, or no item met the point), N2 is disarmed; one that
    /// crashed all the same, or that cannot be disarmed, is restarted
    /// unarmed, as the monitor restarts it.
    async fn end_crash_point(&mut self) {
        let (Some(node), Some(n2)) = (self.sys.node.clone(), self.nodes.get("N2").cloned()) else {
            return;
        };
        if lock(&n2).crash_at.is_none() {
            // Never armed, or crashed and restarted unarmed already.
            return;
        }
        let spec = lock(&n2).clone();
        match node.disarm_crash(&spec) {
            // Taken back before N2 met it: no crash can come now.
            Ok(true) => {
                lock(&n2).crash_at = None;
                tracing::info!("mail phase ended without N2's crash: crash point disarmed");
                self.mesh
                    .net()
                    .note("N2's crash point disarmed: the mail phase ended without it");
            }
            // N2 met it already (or is stopped mid-restart), or the hook is
            // missing: restart it unarmed.
            other => {
                tracing::warn!(
                    "N2's crash point not taken back ({other:?}): restarting N2 unarmed"
                );
                self.mesh
                    .net()
                    .note("N2 restarted unarmed at the end of the mail phase");
                restart_n2(&self.mesh, &n2).await;
            }
        }
    }

    async fn mail_inner(&mut self) -> Result<(), String> {
        let client = self.sys.client.clone().ok_or("no client")?;
        let devices: Vec<&str> = USERS
            .iter()
            .flat_map(|(_, _, d)| d.iter().copied())
            .collect();
        for d in &devices {
            self.ensure_client(d)?;
        }
        // A node signs nothing before its mesh time settles (design v1.4
        // row 48), its users' UserCerts and its NodeKeys included, so no
        // device holds its users' keys before. With N3 a day off, N1 and N2
        // settle by a decision only once N3 has stepped and they have
        // sampled it again, and at the latest when their settle wait runs
        // out (in one seed-11 run N2 settled 57 s after start, too late for
        // a minute counted from genesis). Each client's minute below starts
        // once every node has settled.
        self.wait_time_settled(&GENESIS).await?;
        // Every client answers before faults start.
        let start_bound = self.bound(Duration::from_secs(60));
        for d in &devices {
            let deadline = Instant::now() + start_bound;
            loop {
                match self.inspect_client(d).await {
                    Ok(_) => break,
                    Err(e) if Instant::now() > deadline => {
                        return Err(format!("client {d} never started: {e}"));
                    }
                    Err(_) => sleep(POLL).await,
                }
            }
        }

        let window = self.cfg.mode.window();
        let scale = self.time_scale();
        let faults = Arc::new(FaultRecord::default());

        // Outages on every inter-node and client link.
        let mut links: Vec<(String, String)> = topology::backbone()
            .iter()
            .map(|(a, b, _)| (a.to_string(), b.to_string()))
            .collect();
        for (_, home, ds) in USERS {
            for d in ds {
                links.push((d.to_string(), home.to_string()));
            }
        }
        for (a, b) in &links {
            let script = topology::outage_script(&mut self.rng, window, scale);
            self.mesh.net().schedule(a, b, Schedule::Script(script));
        }

        // Every node and client also goes offline once (cable pulled).
        let mut offline_tasks: Vec<JoinHandle<()>> = Vec::new();
        let who: Vec<String> = GENESIS
            .iter()
            .map(|n| n.to_string())
            .chain(devices.iter().map(|d| d.to_string()))
            .collect();
        for name in who.clone() {
            // Down 1–30 min (scaled), and back before the window ends.
            let minutes = 1.0 + 29.0 * self.rng.next_f64();
            let len = Duration::from_secs_f64(minutes * 60.0 * scale).min(window / 4);
            let at = (window - len).mul_f64(0.9 * self.rng.next_f64());
            let mesh = self.mesh.clone();
            let faults = faults.clone();
            offline_tasks.push(tokio::spawn(async move {
                sleep(at).await;
                mesh.set_offline(&name, true);
                sleep(len).await;
                mesh.set_offline(&name, false);
                lock(&faults.offline_done).insert(name);
            }));
        }

        // Watch for the crash point and N3's clock state.
        let monitor = self.spawn_monitor(faults.clone());

        // A full disk on N1 from a third of the window, for at least a third
        // and until N1 has answered busy (the task polls N1's count of busy
        // answers). Under the link outages, N1's neighbours may get no offer
        // through to it for the rest of the window, so the disk stays full
        // past the heal, until N1 has answered busy or the post-heal hold
        // below ends: the check then rests on N1's answer to an offer, not
        // on whether a short up spell happened to carry one while the disk
        // was full.
        let disk_task = if self.sys.has(Part::DiskFull) {
            let node = self.sys.node.clone().ok_or("no node")?;
            let spec = self.nodes["N1"].clone();
            let faults = faults.clone();
            let (before, refused) = self
                .inspect_node("N1")
                .await
                .map(|v| (v.busy_answers, v.refused_writes))
                .unwrap_or((0, 0));
            faults.busy_before.store(before, Ordering::Relaxed);
            faults.refused_before.store(refused, Ordering::Relaxed);
            Some(tokio::spawn(async move {
                sleep(window / 3).await;
                let s = lock(&spec).clone();
                if let Err(e) = node.set_disk_full(&s, true) {
                    *lock(&faults.disk_error) = Some(format!("filling N1's disk: {e}"));
                    return;
                }
                sleep(window / 3).await;
                loop {
                    let s = lock(&spec).clone();
                    let busy = timeout(INSPECT_TIMEOUT, node.inspect(&s))
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .map_or(0, |v| v.busy_answers);
                    if busy > before {
                        break;
                    }
                    sleep(Duration::from_millis(250)).await;
                }
                let s = lock(&spec).clone();
                if let Err(e) = node.set_disk_full(&s, false) {
                    *lock(&faults.disk_error) = Some(format!("freeing N1's disk: {e}"));
                }
            }))
        } else {
            None
        };

        // Send, spread over the first two thirds of the window.
        let started = Instant::now();
        let plan = self.mail_plan();
        let mut msgs = Vec::new();
        let mut send_error = None;
        for (at, label, sender_device, draft, want_subject, rcpts) in plan {
            tokio::time::sleep_until(started + at).await;
            let spec = self.clients[&sender_device].clone();
            let id = match timeout(INSPECT_TIMEOUT, client.send(&spec, draft.clone())).await {
                Ok(Ok(id)) => id,
                Ok(Err(e)) => {
                    send_error = Some(format!("sending {label} failed: {e}"));
                    break;
                }
                Err(_) => {
                    send_error = Some(format!("sending {label} timed out"));
                    break;
                }
            };
            let markers = markers_of(&draft);
            msgs.push(ExpMsg {
                label,
                id,
                sender_device,
                sender_addr: spec.address.clone(),
                draft,
                want_subject,
                markers,
                rcpts,
            });
        }
        if send_error.is_none() {
            tokio::time::sleep_until(started + window).await;
        }

        // Heal, on every path: every link up, everyone online, no fault task
        // left running into later phases. N1's disk stays full until it has
        // answered busy or the post-heal hold below ends.
        for t in &offline_tasks {
            t.abort();
        }
        for (a, b) in &links {
            self.mesh.net().stop_schedule(a, b);
        }
        for name in &who {
            self.mesh.set_offline(name, false);
        }
        if let Some(e) = send_error {
            self.free_disk(disk_task, &faults);
            monitor.abort();
            return Err(e);
        }
        let healed = Instant::now();
        let bound = self.bound(heal_bound(&msgs));
        self.mesh.net().note(format!(
            "healed; waiting up to {}s for quiet",
            bound.as_secs()
        ));

        // Hold N1's disk full past the heal until N1 has answered busy, for
        // at most the window plus the heal bound of an empty queue (its
        // round-trip term alone: an offer carries no queued mail). A
        // session that outlived a blackout probes its link again at most
        // about the blackout's length after it ends, as loss probes back
        // off by doubling, and no blackout outlasts the window; a session
        // that died is redialled within the round-trip term. So an honest
        // N1 gets an offer inside the hold, and a node that holds mail back
        // without answering busy fails within minutes of the heal, not
        // after the whole arrivals bound.
        let mut deadline = healed + bound;
        let mut arrivals = "arrivals";
        if let Some(mut task) = disk_task {
            let hold = self.bound(window + heal_bound(&[]));
            let answered = timeout(hold, &mut task).await.is_ok();
            self.free_disk(Some(task), &faults);
            if answered {
                self.wait_ended(format!(
                    "N1's full-disk hold: ended {}s after the heal",
                    healed.elapsed().as_secs()
                ));
            } else {
                // N1 held mail back without answering busy: the full-disk
                // check fails on that alone.
                self.wait_ended(format!(
                    "N1's full-disk hold: N1 never answered busy within {}s of \
                     the heal; its disk is freed",
                    hold.as_secs()
                ));
                arrivals = "arrivals after freeing N1's disk";
            }
            // Mail N1 held back gets the whole arrivals bound once its disk
            // is free, so the checks after this one judge delivery, not the
            // disk.
            deadline = deadline.max(Instant::now() + bound);
        }

        // Wait for every copy to show, display each once per recipient, then
        // wait for every receipt.
        let _ = self
            .wait_settled(deadline, arrivals, |_, clients| {
                check_arrived(&msgs, clients)
            })
            .await;
        let mut display_errors = Problems::default();
        for m in &msgs {
            for r in m.normal_rcpts() {
                let device = &r.devices[0];
                let spec = &self.clients[device];
                let shown = timeout(INSPECT_TIMEOUT, client.display(spec, &m.id)).await;
                if !matches!(shown, Ok(Ok(()))) {
                    display_errors.push(format!("{}: {device} could not display it", m.label));
                }
            }
        }
        let junk_on = self.sys.has(Part::JunkWrap);
        // Receipts get their own time after display, so a slow delivery
        // doesn't starve them.
        let receipts_deadline =
            deadline.max(Instant::now() + self.bound(topology::LONGEST_RTT * 20));
        let _ = self
            .wait_settled(receipts_deadline, "receipts", |_, clients| {
                check_arrived(&msgs, clients)?;
                check_send_receipts(&msgs, clients)?;
                check_delivery_receipts(&msgs, clients)?;
                check_read_receipts(&msgs, clients)?;
                if junk_on {
                    check_junk_receipt(&msgs, clients)?;
                }
                Ok(())
            })
            .await;
        monitor.abort();

        // Score.
        // Taken just before the read: an HLC can only be later than this.
        let nodes_read_at_ms = wall_clock_ms();
        let nodes = self.inspect_nodes(&GENESIS).await?;
        let clients = self.inspect_clients().await?;
        // Every receipt the clients hold was signed before this.
        let clients_read_at_ms = wall_clock_ms();
        let offline_done = lock(&faults.offline_done).clone();
        let fault_plan = {
            let mut p = Problems::default();
            for name in &who {
                if !offline_done.contains(name) {
                    p.push(format!("{name} never went offline"));
                }
            }
            p.result()
        };
        let delivered = fault_plan
            .clone()
            .and_then(|()| check_delivered(&msgs, &nodes, &clients, None));
        self.score(CheckId::MailDelivered, delivered.clone());
        let e2e = check_e2e(&msgs, &clients, &self.cfg.data_root, &GENESIS);
        self.score(CheckId::EndToEndEncrypted, e2e);
        self.score(CheckId::SenderSignatures, check_signatures(&msgs, &clients));
        self.score(CheckId::SendReceipts, check_send_receipts(&msgs, &clients));
        self.score(
            CheckId::DeliveryReceipts,
            check_delivery_receipts(&msgs, &clients),
        );
        let read = display_errors
            .result()
            .and_then(|()| check_read_receipts(&msgs, &clients));
        self.score(CheckId::ReadReceipts, read);

        if self.board_open(CheckId::EvidenceVerifies) {
            let r = self
                .check_evidence(&msgs, &clients, |_, _| true, |_, _| Ok(()))
                .await;
            self.score(CheckId::EvidenceVerifies, r);
        }
        if self.board_open(CheckId::CrashSafe) {
            let r = if faults.crashed.load(Ordering::Relaxed) {
                delivered.clone()
            } else {
                Err("N2 never reached the crash point".into())
            };
            self.score(CheckId::CrashSafe, r);
        }
        if self.board_open(CheckId::ClockSkew) {
            let r = if faults.saw_unsynced.load(Ordering::Relaxed) {
                let on_n3: Vec<ExpMsg> = msgs
                    .iter()
                    .filter(|m| m.involves_node("N3", &self.homes))
                    .cloned()
                    .collect();
                check_clocks(&nodes, self.started_ms, nodes_read_at_ms)
                    .and_then(|()| {
                        check_receipt_dates(
                            &clients,
                            &self.homes,
                            self.started_ms,
                            clients_read_at_ms,
                        )
                    })
                    .and_then(|()| check_delivered(&on_n3, &nodes, &clients, None))
            } else {
                Err("N3, a day ahead, never reported loose or unsynced time".into())
            };
            self.score(CheckId::ClockSkew, r);
        }
        if self.board_open(CheckId::DiskFull) {
            let busy = nodes["N1"].busy_answers;
            let refused = nodes["N1"].refused_writes;
            let r = if let Some(e) = lock(&faults.disk_error).clone() {
                Err(e)
            } else if refused <= faults.refused_before.load(Ordering::Relaxed) {
                Err("no write to N1's stores failed while its disk was full".into())
            } else if busy <= faults.busy_before.load(Ordering::Relaxed) {
                Err("N1 never answered busy while its disk was full".into())
            } else {
                // Nothing lost (every message delivered, as checked) and
                // nothing corrupted: N1's stores pass SQLite's own check.
                let s = lock(&self.nodes["N1"]).clone();
                match self.sys.node.as_ref().map(|n| n.check_stores(&s)) {
                    Some(Ok(())) => delivered.clone(),
                    Some(Err(e)) => Err(format!("N1's stores after the full disk: {e}")),
                    None => Err("no node".into()),
                }
            };
            self.score(CheckId::DiskFull, r);
        }
        if self.board_open(CheckId::JunkWrapRefused) {
            let r = match check_junk_receipt(&msgs, &clients) {
                Ok(()) => self.check_junk_evidence(&msgs).await,
                Err(e) => Err(e),
            };
            self.score(CheckId::JunkWrapRefused, r);
        }
        if self.board_open(CheckId::Converged) {
            let r = self
                .wait_views(
                    receipts_deadline.max(Instant::now() + self.bound(Duration::from_secs(30))),
                    |nodes, _| check_converged(nodes),
                )
                .await;
            self.score(CheckId::Converged, r);
        }
        // Last, on the healed and scored mesh, so it changes no timing above.
        if self.board_open(CheckId::EvidenceAfterRenewal) {
            let r = self.renewal(&msgs).await;
            self.score(CheckId::EvidenceAfterRenewal, r);
        }
        Ok(())
    }

    /// Design v1.4 row 11, on its own after the mail phase: A2 holds the
    /// mail phase's mail and a certified message it has not opened, all
    /// released to it under its current DeviceCert. It renews; a new
    /// message reaches it; it opens the certified one. Every grant must use
    /// the certificate valid at that delivery's first release: the old one
    /// for the earlier mail, the certified message's K3 grant included, the
    /// new one for the later message. The verifier must say so, and every
    /// bundle must still verify.
    async fn renewal(&mut self, msgs: &[ExpMsg]) -> Result<(), String> {
        let client = self.sys.client.clone().ok_or("no client")?;
        let a2 = RENEWING_DEVICE;
        let to_a2 = |r: &ExpRcpt| r.user == RENEWING_USER;
        let held = self.inspect_client(a2).await?;
        let mut before: Vec<ExpMsg> = msgs
            .iter()
            .filter(|m| m.normal_rcpts().any(to_a2))
            .filter(|m| held.inbox.iter().any(|x| x.msg == m.id))
            .cloned()
            .collect();
        if before.is_empty() {
            return Err("no mail had reached A2 when its renewal was due".into());
        }
        // The certified message: delivered and its K2 released before the
        // renewal, as the sender's receipts show, but not opened.
        let certified = self
            .send_one(
                CERTIFIED_ACROSS,
                "B1",
                &[RENEWING_USER],
                Draft {
                    certified_read: true,
                    ..Draft::default()
                },
            )
            .await?;
        let deadline = Instant::now() + self.bound(heal_bound(std::slice::from_ref(&certified)));
        loop {
            let v = self.inspect_client(&certified.sender_device).await?;
            let one = BTreeMap::from([(certified.sender_device.clone(), v)]);
            let r = check_delivery_receipts(std::slice::from_ref(&certified), &one);
            if r.is_ok() {
                break;
            }
            if Instant::now() >= deadline {
                return r.map_err(|e| format!("before A2's renewal: {e}"));
            }
            sleep(POLL).await;
        }
        // Still unopened at the renewal, so its K3 release comes after it:
        // that late release is what the step tests. A system that ignores
        // certified read and opens the message on delivery would otherwise
        // skip it and pass.
        let held = self.inspect_client(a2).await?;
        if held.inbox.iter().any(|x| x.msg == certified.id) {
            return Err(format!(
                "{}: A2 shows it before its renewal, so it was opened on delivery and \
                 its K3 was released before the renewal (certified read ignored)",
                certified.label
            ));
        }
        let v = self.inspect_client(&certified.sender_device).await?;
        let early = sent_receipts(
            &BTreeMap::from([(certified.sender_device.clone(), v)]),
            &certified,
        )
        .unwrap_or_default()
        .iter()
        .any(|x| x.kind == ReceiptKind::ReadReceipt && x.device.as_deref() == Some(a2));
        if early {
            return Err(format!(
                "{}: the sender holds a ReadReceipt from A2 before A2's renewal, so it was \
                 opened before its K3 release could cross the renewal",
                certified.label
            ));
        }
        let old = self
            .inspect_client(a2)
            .await?
            .device_cert
            .ok_or("A2 reports no device certificate")?;
        let spec = self.clients[a2].clone();
        match timeout(INSPECT_TIMEOUT * 3, client.renew_device(&spec)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(format!("renewing A2's certificate: {e}")),
            Err(_) => return Err("renewing A2's certificate timed out".into()),
        }
        let new = self
            .inspect_client(a2)
            .await?
            .device_cert
            .ok_or("A2 reports no device certificate after its renewal")?;
        if new == old {
            return Err(format!(
                "A2's device certificate is still {} after its renewal",
                hex(&old)
            ));
        }
        let after = self
            .send_one(AFTER_RENEWAL, "B1", &[RENEWING_USER], Draft::default())
            .await?;
        // Its own deadline: the mail phase's is long past and stays so.
        let deadline = Instant::now() + self.bound(heal_bound(std::slice::from_ref(&after)));
        self.wait_views(deadline, |_, clients| {
            check_arrived(std::slice::from_ref(&after), clients)
        })
        .await
        .map_err(|e| format!("after A2's renewal: {e}"))?;
        // Opening the certified message releases its K3 now, after the
        // renewal. The open is the user's act: A2 signs its status-2
        // receipt at once, and its next sync pass hands it to N1
        // (OpenRelease, design §11.5 step 2), whose K3 grant opens the
        // message. Over P2 that is the rest of the pass in hand and the
        // next one's calls, each a 1.2 s round trip or more, and a lost
        // packet adds a retransmit: one display, which looks for about 6 s,
        // is no bound for it. So A2 looks again, as a user would, until the
        // message opens, within the round trips receipts get after display.
        // The receipt is signed once however often it looks.
        let spec = &self.clients[a2];
        let started = Instant::now();
        let bound = self.bound(topology::LONGEST_RTT * 20);
        let deadline = started + bound;
        let passes = |b: Result<Option<Backlog>, Error>| b.ok().flatten().map_or(0, |b| b.passes);
        let passes_before = passes(client.backlog(spec).await);
        for m in [&certified, &after] {
            let mut tries = 0;
            loop {
                tries += 1;
                let failed = match timeout(INSPECT_TIMEOUT, client.display(spec, &m.id)).await {
                    Ok(Ok(())) => break,
                    Ok(Err(e)) => format!("{}: A2 could not open it: {e}", m.label),
                    Err(_) => format!("{}: A2 timed out opening it", m.label),
                };
                if Instant::now() >= deadline {
                    self.wait_ended(format!(
                        "A2's opens after its renewal: bound of {}s reached",
                        bound.as_secs()
                    ));
                    return Err(format!(
                        "{failed} (tried {tries} times in {}s)",
                        started.elapsed().as_secs()
                    ));
                }
                // A look that fails at once (not filed yet, say) waits too.
                sleep(POLL).await;
            }
            if m.label == CERTIFIED_ACROSS {
                let made = passes(client.backlog(spec).await).saturating_sub(passes_before);
                self.wait_ended(format!(
                    "A2's certified open after its renewal: met after {:.1}s of up to {}s \
                     ({tries} looks, {made} sync passes)",
                    started.elapsed().as_secs_f64(),
                    bound.as_secs()
                ));
            }
        }
        let both = [certified.clone(), after.clone()];
        let deadline = Instant::now() + self.bound(topology::LONGEST_RTT * 20);
        self.wait_views(deadline, |_, clients| {
            check_e2e_received(&both, clients)?;
            check_delivery_receipts(&both, clients)?;
            check_read_receipts(&both, clients)?;
            check_certified_open(&certified, clients)
        })
        .await?;
        before.push(certified);
        let clients = self.inspect_clients().await?;
        let mut all = before;
        all.push(after);
        self.check_evidence(
            &all,
            &clients,
            |_, r| to_a2(r),
            |m, v| {
                let (want, which_cert) = if m.label == AFTER_RENEWAL {
                    (&new, "the new")
                } else {
                    (&old, "the old")
                };
                let mut whiches = vec![2];
                if m.draft.certified_read {
                    whiches.push(3);
                }
                for which in whiches {
                    let used: BTreeSet<&[u8]> = v
                        .grant_certs
                        .iter()
                        .filter(|g| g.which == which)
                        .map(|g| g.cert.as_slice())
                        .collect();
                    if used != BTreeSet::from([want.as_slice()]) {
                        let named: Vec<String> = used.iter().map(|c| hex(c)).collect();
                        // The verifier uses the DeviceCert each
                        // ReleaseReceipt carries (key 23, design v1.4 row
                        // 31), so for mail after the renewal the node's own
                        // signed receipts must name the new one.
                        return Err(format!(
                            "its which-{which} grant should recompute with {which_cert} \
                             certificate {} alone; the verifier names [{}]",
                            hex(want),
                            named.join(", ")
                        ));
                    }
                }
                Ok(())
            },
        )
        .await
    }

    fn board_open(&self, check: CheckId) -> bool {
        matches!(self.board.get(check), Outcome::NotBuilt(p) if p.is_empty())
    }

    fn score(&mut self, check: CheckId, r: Result<(), String>) {
        if self.board_open(check) {
            self.board.set(check, outcome(r));
        }
    }

    /// Poll every genesis node and client until `cond` holds or `deadline`
    /// passes; the last result either way.
    async fn wait_views(
        &self,
        deadline: Instant,
        mut cond: impl FnMut(
            &BTreeMap<String, NodeView>,
            &BTreeMap<String, ClientView>,
        ) -> Result<(), String>,
    ) -> Result<(), String> {
        loop {
            let r = match (
                self.inspect_nodes(&GENESIS).await,
                self.inspect_clients().await,
            ) {
                (Ok(n), Ok(c)) => cond(&n, &c),
                (Err(e), _) | (_, Err(e)) => Err(e),
            };
            if r.is_ok() || Instant::now() >= deadline {
                return r;
            }
            sleep(Duration::from_secs(1)).await;
        }
    }

    /// [`Self::wait_views`] for a wait after healing: it also ends once the
    /// mesh is quiet, that is when every genesis node and every device
    /// reports no mail work in hand ([`Backlog::moving`] zero) at each poll
    /// for the mode's [`Mode::quiet_time`], and each device has finished
    /// two sync passes since the quiet began. A copy still queued, offered,
    /// being transferred, waiting for its acceptance or not yet pulled keeps
    /// the wait going to its bound; only mail that can no longer arrive
    /// ends it early. One part that reports nothing, or can't be read,
    /// keeps the full bound too. Says on stderr how the wait ended.
    async fn wait_settled(
        &self,
        deadline: Instant,
        what: &str,
        mut cond: impl FnMut(
            &BTreeMap<String, NodeView>,
            &BTreeMap<String, ClientView>,
        ) -> Result<(), String>,
    ) -> Result<(), String> {
        let started = Instant::now();
        let quiet_time = self.cfg.mode.quiet_time();
        // When the quiet began, and each device's passes then.
        let mut quiet: Option<(Instant, BTreeMap<String, u64>)> = None;
        let mut peak = 0u64;
        loop {
            let (r, read) = match (
                self.inspect_nodes(&GENESIS).await,
                self.inspect_clients().await,
            ) {
                (Ok(n), Ok(c)) => (cond(&n, &c), true),
                (Err(e), _) | (_, Err(e)) => (Err(e), false),
            };
            let waited = started.elapsed().as_secs();
            let bound = deadline.saturating_duration_since(started).as_secs();
            if r.is_ok() {
                self.wait_ended(format!("{what}: met after {waited}s of up to {bound}s"));
                return r;
            }
            if Instant::now() >= deadline {
                self.wait_ended(format!("{what}: bound of {bound}s reached"));
                return r;
            }
            if let Some(q) = quiet_time {
                match self.backlogs().await {
                    Some((0, passes)) => {
                        let (since, at) =
                            quiet.get_or_insert_with(|| (Instant::now(), passes.clone()));
                        let two_passes = at
                            .iter()
                            .all(|(d, p0)| passes.get(d).is_some_and(|p| *p >= p0 + 2));
                        // Only on views read whole: a failed read ends nothing.
                        if since.elapsed() >= q && two_passes && read {
                            // The views above predate the backlog reading:
                            // check once more, so a copy that landed between
                            // the two counts. A failed read confirms nothing:
                            // the quiet starts over.
                            let again = match (
                                self.inspect_nodes(&GENESIS).await,
                                self.inspect_clients().await,
                            ) {
                                (Ok(n), Ok(c)) => cond(&n, &c),
                                _ => {
                                    quiet = None;
                                    sleep(Duration::from_secs(1)).await;
                                    continue;
                                }
                            };
                            let waited = started.elapsed().as_secs();
                            if again.is_ok() {
                                self.wait_ended(format!(
                                    "{what}: met after {waited}s of up to {bound}s"
                                ));
                            } else {
                                self.wait_ended(format!(
                                    "{what}: quiet for {}s (nothing queued or moving \
                                     anywhere; most in hand at one poll: {peak}), ended \
                                     after {waited}s of up to {bound}s",
                                    since.elapsed().as_secs()
                                ));
                            }
                            return again;
                        }
                    }
                    Some((moving, _)) => {
                        peak = peak.max(moving);
                        quiet = None;
                    }
                    None => quiet = None,
                }
            }
            sleep(Duration::from_secs(1)).await;
        }
    }

    /// Ends the full-disk fault: stops `task`, if any, and frees N1's
    /// disk. Freeing a disk that is already free does nothing. A failure to
    /// free it is recorded, unless an earlier disk error was, so the
    /// full-disk check names it.
    fn free_disk(&self, task: Option<JoinHandle<()>>, faults: &FaultRecord) {
        let Some(t) = task else {
            return;
        };
        t.abort();
        if let Some(node) = self.sys.node.clone() {
            let s = lock(&self.nodes["N1"]).clone();
            if let Err(e) = node.set_disk_full(&s, false) {
                lock(&faults.disk_error).get_or_insert_with(|| format!("freeing N1's disk: {e}"));
            }
        }
    }

    fn wait_ended(&self, text: String) {
        self.mesh.net().note(format!("wait {text}"));
        eprintln!("acceptance wait {text}");
    }

    /// The mail work every genesis node and device has in hand: the sum,
    /// and each device's passes. `None` if any part reports none or can't
    /// be read.
    async fn backlogs(&self) -> Option<(u64, BTreeMap<String, u64>)> {
        let node = self.sys.node.as_ref()?;
        let client = self.sys.client.as_ref()?;
        let mut moving = 0;
        for name in GENESIS {
            let spec = lock(self.nodes.get(name)?).clone();
            let b = timeout(INSPECT_TIMEOUT, node.backlog(&spec))
                .await
                .ok()?
                .ok()??;
            moving += b.moving;
        }
        let mut passes = BTreeMap::new();
        for (device, spec) in &self.clients {
            let b = timeout(INSPECT_TIMEOUT, client.backlog(spec))
                .await
                .ok()?
                .ok()??;
            moving += b.moving;
            passes.insert(device.clone(), b.passes);
        }
        Some((moving, passes))
    }

    fn spawn_monitor(&self, faults: Arc<FaultRecord>) -> JoinHandle<()> {
        let node = self.sys.node.clone().expect("node built");
        let mesh = self.mesh.clone();
        let n2 = self.nodes["N2"].clone();
        let n3 = self.nodes["N3"].clone();
        let crash = self.sys.has(Part::CrashPoint);
        let skew = self.sys.has(Part::ClockSkew);
        tokio::spawn(async move {
            loop {
                if crash && !faults.crashed.load(Ordering::Relaxed) {
                    let spec = lock(&n2).clone();
                    if let Ok(Ok(v)) = timeout(INSPECT_TIMEOUT, node.inspect(&spec)).await
                        && v.crash_point_reached
                    {
                        mesh.net().note("N2 crashed between commit and receipt");
                        restart_n2(&mesh, &n2).await;
                        faults.crashed.store(true, Ordering::Relaxed);
                    }
                }
                if skew && !faults.saw_unsynced.load(Ordering::Relaxed) {
                    let spec = lock(&n3).clone();
                    if let Ok(Ok(v)) = timeout(INSPECT_TIMEOUT, node.inspect(&spec)).await
                        && v.time != TimeStatus::Synced
                    {
                        faults.saw_unsynced.store(true, Ordering::Relaxed);
                    }
                }
                sleep(Duration::from_millis(250)).await;
            }
        })
    }

    /// The mail of §19.3 step 2: (send offset, label, sender device, draft,
    /// the subject recipients must see, recipients).
    #[allow(clippy::type_complexity)]
    fn mail_plan(&mut self) -> Vec<(Duration, String, String, Draft, String, Vec<ExpRcpt>)> {
        let users: Vec<(&str, &str)> = USERS.iter().map(|(u, _, d)| (*u, d[0])).collect();
        let addr = |u: &str| self.founding.addresses[u].clone();
        let mut plan = Vec::new();
        let mut n = 0usize;
        let mut add = |label: String,
                       device: &str,
                       to: &[&str],
                       cc: &[&str],
                       bcc: &[&str],
                       attach: usize,
                       junk: Option<&str>,
                       rng: &mut Rng| {
            n += 1;
            let mark = format!("mm-accept-{:016x}-{n}", rng.next_u64());
            let mut body = format!("{label}\n{mark}\n").into_bytes();
            body.extend(std::iter::repeat_n(
                b'.',
                200 + (rng.next_u64() % 1500) as usize,
            ));
            let attachments = if attach > 0 {
                let mut bytes = vec![0u8; attach];
                for chunk in bytes.chunks_mut(8) {
                    let r = rng.next_u64().to_le_bytes();
                    chunk.copy_from_slice(&r[..chunk.len()]);
                }
                vec![("random.bin".to_string(), bytes)]
            } else {
                Vec::new()
            };
            let draft = Draft {
                to: to.iter().map(|u| addr(u)).collect(),
                cc: cc.iter().map(|u| addr(u)).collect(),
                bcc: bcc.iter().map(|u| addr(u)).collect(),
                subject: format!("{label} [{n}]"),
                body,
                attachments,
                want_read_receipt: true,
                junk_wrap_for: junk.map(addr),
                ..Draft::default()
            };
            let rcpts: Vec<(String, bool)> = to
                .iter()
                .chain(cc)
                .chain(bcc)
                .map(|u| (u.to_string(), junk == Some(*u)))
                .collect();
            plan.push((label, device.to_string(), draft, rcpts));
        };
        let rng = &mut self.rng;
        // Every user to every other user.
        for (from, device) in &users {
            for (to, _) in users.iter().filter(|(u, _)| u != from) {
                add(
                    format!("{from} to {to}"),
                    device,
                    &[to],
                    &[],
                    &[],
                    0,
                    None,
                    rng,
                );
            }
        }
        add(
            "multi-node".into(),
            "A2",
            &["b1", "c1"],
            &["c2"],
            &[],
            0,
            None,
            rng,
        );
        add("bcc".into(), "B2", &["a2"], &[], &["c2"], 0, None, rng);
        let size = self.cfg.mode.attachment_bytes();
        add(
            "attachment".into(),
            "C1",
            &["a1"],
            &[],
            &[],
            size,
            None,
            rng,
        );
        add(
            "read receipts from all".into(),
            "A1",
            &["a2", "b1", "b2", "c1", "c2"],
            &[],
            &[],
            0,
            None,
            rng,
        );
        // Design v1.4 row 10: a subject with a run of 40 combining marks,
        // which the sender's client must make stream-safe before signing.
        add(
            STREAM_SAFE_LABEL.into(),
            "B2",
            &["a1"],
            &[],
            &[],
            0,
            None,
            rng,
        );
        if self.sys.has(Part::JunkWrap) {
            add(
                "junk wrap".into(),
                "B1",
                &["a2", "c1"],
                &[],
                &[],
                0,
                Some("c1"),
                rng,
            );
        }
        // Spread sends over the first two thirds of the window, in a shuffled
        // order so no node sends all its mail at once.
        let span = self.cfg.mode.window().mul_f64(2.0 / 3.0);
        let mut out: Vec<_> = plan
            .into_iter()
            .map(|(label, device, mut draft, rcpts)| {
                let at = span.mul_f64(self.rng.next_f64());
                let rcpts = rcpts.iter().map(|(u, junk)| self.rcpt(u, *junk)).collect();
                let mut want = draft.subject.clone();
                if label == STREAM_SAFE_LABEL {
                    draft.subject = STREAM_SAFE_DRAFTED.to_string();
                    want = STREAM_SAFE_SHOWN.to_string();
                }
                (at, label, device, draft, want, rcpts)
            })
            .collect();
        out.sort_by_key(|p| p.0);
        out
    }

    /// §19.3 step 4's evidence line: a clean verdict for every message and
    /// recipient, and (v1.3) every Envelope rebuilt on the sender's device
    /// and carried in the bundle with the list hashes and the committed
    /// wrap hashes, the origin and commitment checks passing.
    async fn check_evidence(
        &self,
        msgs: &[ExpMsg],
        clients: &BTreeMap<String, ClientView>,
        keep: impl Fn(&ExpMsg, &ExpRcpt) -> bool,
        more: impl Fn(&ExpMsg, &Verdict) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut p = Problems::default();
        let mut pairs = 0;
        for m in msgs.iter().filter(|m| m.normal_rcpts().any(|r| keep(m, r))) {
            let envelopes = m.envelopes();
            match sent_record(clients, &m.sender_device, &m.id) {
                None => p.push(format!(
                    "{}: not in {}'s sent mail",
                    m.label, m.sender_device
                )),
                Some(s) => {
                    if s.rebuilt_envelopes != envelopes {
                        p.push(format!(
                            "{}: {} rebuilt {} Envelope(s), not {envelopes}",
                            m.label, m.sender_device, s.rebuilt_envelopes
                        ));
                    }
                    if s.server_changed {
                        p.push(format!(
                            "{}: {} says its server changed the message",
                            m.label, m.sender_device
                        ));
                    }
                }
            }
            for r in m.normal_rcpts().filter(|r| keep(m, r)) {
                pairs += 1;
                match self.verdict(m, r, &m.sender_device).await {
                    Ok(v) => {
                        let clean =
                            v.valid && v.delivered && v.could_open && v.displayed && !v.rejected;
                        if !clean {
                            p.push(format!("{}, for {}: verdict {v:?}", m.label, r.user));
                        } else if !v.read_time_attested {
                            p.push(format!(
                                "{}, for {}: read time only the device's claim, not attested",
                                m.label, r.user
                            ));
                        } else if let Err(e) =
                            check_bundle_complete(&v, m.envelopes_for(r)).and_then(|()| more(m, &v))
                        {
                            p.push(format!("{}, for {}: {e}", m.label, r.user));
                        }
                    }
                    Err(e) => p.push(format!("{}, for {}: {e}", m.label, r.user)),
                }
            }
        }
        if pairs == 0 {
            p.push("no message to check");
        }
        p.result()
    }

    async fn check_junk_evidence(&self, msgs: &[ExpMsg]) -> Result<(), String> {
        let mut p = Problems::default();
        let mut seen = false;
        for m in msgs {
            for r in m.rcpts.iter().filter(|r| r.junk) {
                seen = true;
                match self.verdict(m, r, &m.sender_device).await {
                    Ok(v) => {
                        if let Err(e) = check_standing_rejection(&v, Party::Sender)
                            .and_then(|()| check_both_checks_pass(&v))
                        {
                            p.push(format!("junk wrap for {}: {e}", r.user));
                        }
                    }
                    Err(e) => p.push(format!("junk wrap evidence: {e}")),
                }
            }
        }
        if !seen {
            p.push("no junk-wrap message was sent");
        }
        p.result()
    }

    /// The verifier's verdict on the bundle that `device`, one of the
    /// sender's, exports for message `m` and recipient `r`.
    async fn verdict(&self, m: &ExpMsg, r: &ExpRcpt, device: &str) -> Result<Verdict, String> {
        let client = self.sys.client.as_ref().ok_or("no client")?;
        let evidence = self.sys.evidence.as_ref().ok_or("no verifier")?;
        let spec = self.clients.get(device).ok_or("unknown device")?;
        let bundle = timeout(
            INSPECT_TIMEOUT,
            client.export_evidence(spec, &m.id, &r.addr),
        )
        .await
        .map_err(|_| "export timed out".to_string())?
        .map_err(|e| format!("export failed: {e}"))?;
        evidence
            .verify(&bundle)
            .map_err(|e| format!("verifier error: {e}"))
    }

    // ---- phase 4: the cheating cases of §19.3 step 7 -------------------------

    async fn cheats(&mut self) {
        for cheat in Cheat::ALL {
            let check = cheat.check();
            if self.ready(check) {
                let r = self.cheat(cheat).await;
                self.board.set(check, outcome(r));
            }
        }
    }

    /// Send one message from `sender` to user `to` on the healed mesh,
    /// retrying while the client refuses, and return what the run expects.
    /// A retry is the same draft, so it waits on the message a refused try
    /// may have queued ([`ClientImpl::send`]) and never sends a copy.
    async fn send_one(
        &mut self,
        label: &str,
        sender: &str,
        to: &[&str],
        draft: Draft,
    ) -> Result<ExpMsg, String> {
        let client = self.sys.client.clone().ok_or("no client")?;
        let rcpts: Vec<ExpRcpt> = to.iter().map(|u| self.rcpt(u, false)).collect();
        self.ensure_client(sender)?;
        for r in &rcpts {
            for d in &r.devices {
                self.ensure_client(d)?;
            }
        }
        let draft = Draft {
            to: rcpts.iter().map(|r| r.addr.clone()).collect(),
            subject: label.to_string(),
            body: format!("{label}\nmm-accept-cheat-{:016x}\n", self.rng.next_u64()).into_bytes(),
            want_read_receipt: true,
            ..draft
        };
        let spec = self.clients[sender].clone();
        let send_deadline = Instant::now() + self.bound(Duration::from_secs(60));
        let id = loop {
            match timeout(INSPECT_TIMEOUT, client.send(&spec, draft.clone())).await {
                Ok(Ok(id)) => break id,
                _ if Instant::now() < send_deadline => sleep(POLL).await,
                Ok(Err(e)) => return Err(format!("sending {label}: {e}")),
                Err(_) => return Err(format!("sending {label} timed out")),
            }
        };
        Ok(ExpMsg {
            label: label.to_string(),
            id,
            sender_device: sender.to_string(),
            sender_addr: spec.address.clone(),
            markers: markers_of(&draft),
            want_subject: draft.subject.clone(),
            draft,
            rcpts,
        })
    }

    /// Poll the device until message `msg` shows opened in its inbox (its
    /// key released and its commitment checked), or fail at `deadline`. A
    /// message shows before it opens: its key comes in a release after it.
    async fn wait_opened(
        &self,
        dev: &str,
        msg: &MsgId,
        label: &str,
        deadline: Instant,
    ) -> Result<Received, String> {
        let mut shown = false;
        loop {
            if let Ok(v) = self.inspect_client(dev).await
                && let Some(x) = v.inbox.iter().find(|x| &x.msg == msg)
            {
                if x.decrypted && x.key_commit_ok {
                    return Ok(x.clone());
                }
                shown = true;
            }
            if Instant::now() >= deadline {
                return Err(if shown {
                    format!("{label}: {dev} could not open it")
                } else {
                    format!("{label}: the message never showed on {dev}")
                });
            }
            sleep(POLL).await;
        }
    }

    /// Filings of `msg` for `addr` at node `home` now.
    async fn filings(&self, home: &str, msg: &MsgId, addr: &str) -> Result<usize, String> {
        let v = self.inspect_node(home).await?;
        Ok(v.filed
            .iter()
            .filter(|f| &f.msg == msg && f.mailbox == addr)
            .count())
    }

    /// One cheating case on the healed mesh: send one message, cheat as the
    /// case says, wait for its outcome to reach the sender, then ask the
    /// verifier and check what the case promises.
    async fn cheat(&mut self, cheat: Cheat) -> Result<(), String> {
        let client = self.sys.client.clone().ok_or("no client")?;
        let (label, sender, to) = cheat.mail();
        let addr_of = |u: &str| self.founding.addresses.get(u).cloned().unwrap_or_default();
        let to_addr = addr_of(to);
        let draft = match cheat {
            Cheat::JunkK2 => Draft {
                junk_k2_for: Some(to_addr.clone()),
                ..Draft::default()
            },
            Cheat::UncommittedJunkK2 => Draft {
                junk_k2_uncommitted_for: Some(to_addr.clone()),
                ..Draft::default()
            },
            Cheat::MislabelledMek => Draft {
                mislabel_mek_for: Some(to_addr.clone()),
                ..Draft::default()
            },
            Cheat::ForgedFrom => Draft {
                forge_from: Some(addr_of(Cheat::FORGED_AS)),
                ..Draft::default()
            },
            _ => Draft::default(),
        };
        if cheat == Cheat::ListSwap {
            self.ensure_client(Cheat::SECOND_DEVICE)?;
        }
        // The foreign release needs a genuine release of another delivery
        // to the same device: an earlier message, opened first.
        let other = if cheat == Cheat::ForeignRelease {
            let m = self
                .send_one(
                    "foreign release: earlier message",
                    sender,
                    &[to],
                    Draft::default(),
                )
                .await?;
            let deadline = Instant::now() + self.bound(heal_bound(std::slice::from_ref(&m)));
            self.wait_opened(&m.rcpts[0].devices[0], &m.id, &m.label, deadline)
                .await
                .map_err(|e| format!("{e}, so it has no genuine release"))?;
            Some(m.id)
        } else {
            None
        };
        // A node hook is armed for this message's id, which exists only once
        // it is sent. The sender's device stays offline until the node is
        // armed, so the Submission cannot leave before: the arm always comes
        // first, however fast the mesh is.
        let arm = cheat.arm();
        if arm.is_some() {
            self.ensure_client(sender)?;
            self.mesh.set_offline(sender, true);
        }
        let sent = self.send_one(label, sender, &[to], draft).await;
        let armed = match (&sent, arm) {
            (Ok(m), Some(arm)) => {
                // Scoped to this message and mailbox, so nothing else can
                // draw it, whether or not this case gets that far.
                let node = self.sys.node.clone().ok_or("no node")?;
                let r = &m.rcpts[0];
                let at = match arm {
                    Arm::SwapList => self.homes.get(&m.sender_addr).cloned().unwrap_or_default(),
                    _ => r.home.clone(),
                };
                let spec = lock(self.nodes.get(&at).ok_or("unknown node")?).clone();
                match arm {
                    Arm::WrongRelease => node.arm_wrong_release(&spec, &m.id, &r.addr),
                    Arm::SwapK2 => node.arm_swap_k2(&spec, &m.id, &r.addr),
                    Arm::TwoReleases => node.arm_two_releases(&spec, &m.id, &r.addr),
                    Arm::SwapList => node.arm_swap_list(&spec, &m.id, &r.addr),
                }
                .map_err(|e| format!("arming {at}'s {arm:?} hook: {e}"))
            }
            _ => Ok(()),
        };
        if arm.is_some() {
            self.mesh.set_offline(sender, false);
        }
        let m = sent?;
        armed?;
        let r = m.rcpts[0].clone();
        let dev = r.devices[0].clone();
        let bound = self.bound(heal_bound(std::slice::from_ref(&m)));
        let deadline = Instant::now() + bound;
        let within = |e: String| format!("{label}: {e} within {}s", bound.as_secs());
        if cheat.lies() {
            // The device lies only about a message it holds and could open.
            self.wait_opened(&dev, &m.id, label, deadline)
                .await
                .map_err(|e| format!("{e}, so it has nothing to lie about"))?;
            let spec = &self.clients[&dev];
            let lied = match (cheat, &other) {
                (Cheat::FalseCode4, _) => {
                    timeout(INSPECT_TIMEOUT, client.send_false_code4(spec, &m.id)).await
                }
                (Cheat::ForeignRelease, Some(o)) => {
                    timeout(INSPECT_TIMEOUT, client.send_foreign_release(spec, &m.id, o)).await
                }
                _ => timeout(INSPECT_TIMEOUT, client.send_false_rejection(spec, &m.id)).await,
            };
            match lied {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(format!("{dev} could not send its lie: {e}")),
                Err(_) => return Err(format!("{dev} timed out sending its lie")),
            }
        }
        // Wait until the exporting device holds the whole outcome: the
        // stamped rejection with what it rests on, or the Bounce; and, for the
        // list swap, the second device's warning. Then the bundle is complete
        // and the verifier is asked once.
        let exporter = cheat.exporter(&m);
        loop {
            let got = match self.inspect_client(exporter).await {
                Ok(v) => match sent_in(&v, &m.id) {
                    None => Err(format!("not in {exporter}'s sent mail")),
                    Some(s) => {
                        let outcome = match cheat.code() {
                            Some(code) => check_rejection_receipt(&s.receipts, &r.addr, code)
                                .and_then(|()| check_rejection_rests_on(&s.receipts, &r, code)),
                            None => check_bounce_13(&s.receipts),
                        };
                        match outcome {
                            Ok(()) if cheat == Cheat::ListSwap && !s.server_changed => {
                                Err(format!(
                                    "{exporter} does not show 'your server changed this message'"
                                ))
                            }
                            other => other.map_err(|e| format!("{e} on {exporter}")),
                        }
                    }
                },
                Err(e) => Err(e),
            };
            if got.is_ok() {
                break;
            }
            if Instant::now() >= deadline {
                return got.map_err(|e| within(format!("{e} (from {})", r.user)));
            }
            sleep(POLL).await;
        }
        if cheat == Cheat::UncommittedJunkK2 {
            // Checking that nothing happened: give a stray filing or receipt
            // time to land first.
            sleep(self.cfg.mode.settle()).await;
            return self
                .check_refused_envelope(&m, &r)
                .await
                .map_err(|e| format!("{label}: {e}"));
        }
        self.cheat_outcome(cheat, &m, &r)
            .await
            .map_err(|e| format!("{label}: {e}"))
    }

    /// What each cheating case promises, once its outcome reached the
    /// sender.
    async fn cheat_outcome(&self, cheat: Cheat, m: &ExpMsg, r: &ExpRcpt) -> Result<(), String> {
        let v = self.verdict(m, r, cheat.exporter(m)).await?;
        match cheat {
            Cheat::JunkK2 | Cheat::MislabelledMek => {
                check_standing_rejection(&v, Party::Sender)?;
                check_both_checks_pass(&v)?;
                // Covered by the commitment, so the destination filed it.
                match self.filings(&r.home, &m.id, &r.addr).await? {
                    1 => Ok(()),
                    k => Err(format!("{} filed it {k} times, not once", r.home)),
                }
            }
            Cheat::UncommittedJunkK2 => self.check_refused_envelope(m, r).await,
            Cheat::WrongRelease => check_standing_rejection(&v, Party::HomeNode),
            Cheat::FalseRejection => check_refuted_rejection(&v),
            Cheat::SwappedK2 => {
                check_standing_rejection(&v, Party::HomeNode)?;
                if v.commitment_check != CheckResult::Failed {
                    return Err(format!(
                        "the commitment check does not flag the node: {v:?}"
                    ));
                }
                Ok(())
            }
            Cheat::TwoReleases => {
                check_standing_rejection(&v, Party::HomeNode)?;
                if !v.two_releases {
                    return Err(format!("the verifier does not flag two releases: {v:?}"));
                }
                Ok(())
            }
            Cheat::ForgedFrom => {
                check_standing_rejection(&v, Party::Sender)?;
                check_both_checks_pass(&v)?;
                let dev = &r.devices[0];
                let shown = self.inspect_client(dev).await?;
                let forged = self
                    .founding
                    .addresses
                    .get(Cheat::FORGED_AS)
                    .cloned()
                    .unwrap_or_default();
                match shown.inbox.iter().find(|x| x.msg == m.id) {
                    None => Err(format!(
                        "{dev} does not show it at all, not even as unverified"
                    )),
                    Some(x) if x.unverified != Some(8) => Err(format!(
                        "{dev} shows it with unverified {:?}, not code 8",
                        x.unverified
                    )),
                    Some(x) if x.from == forged || x.from != m.sender_addr => Err(format!(
                        "{dev} shows the sender as {}, not from its records ({})",
                        x.from, m.sender_addr
                    )),
                    Some(_) => Ok(()),
                }
            }
            Cheat::FalseCode4 => {
                let dispute = v.valid
                    && v.rejected
                    && !v.refuted
                    && !v.could_open
                    && v.blames == Some(Party::Dispute);
                if !dispute {
                    return Err(format!(
                        "it should show as a dispute between recipient and node: {v:?}"
                    ));
                }
                if !v.delivered {
                    return Err(format!(
                        "its DeliveryReceipt no longer counts as delivery: {v:?}"
                    ));
                }
                Ok(())
            }
            Cheat::ForeignRelease => {
                let clean = v.valid && v.delivered && v.could_open && !v.rejected && !v.refuted;
                if !(clean && v.malformed_rejection && v.blames.is_none()) {
                    return Err(format!(
                        "the rejection should be malformed and not counted, the message openable: {v:?}"
                    ));
                }
                Ok(())
            }
            Cheat::ListSwap => {
                check_standing_rejection(&v, Party::SenderServer)?;
                if v.origin_check != CheckResult::Failed {
                    return Err(format!("the origin check does not name the server: {v:?}"));
                }
                if v.list_hashes {
                    return Err(format!(
                        "{}'s file carries the server's list hashes (key 9), though \
                         they do not match what it sent: {v:?}",
                        Cheat::SECOND_DEVICE
                    ));
                }
                if v.envelopes != m.envelopes() {
                    return Err(format!(
                        "{}'s file holds {} Envelope(s), not every one ({}): {v:?}",
                        Cheat::SECOND_DEVICE,
                        v.envelopes,
                        m.envelopes()
                    ));
                }
                Ok(())
            }
        }
    }

    /// The uncommitted junk K2: a reason-13 Bounce came back (waited for
    /// already), and nothing was filed, delivered or shown.
    async fn check_refused_envelope(&self, m: &ExpMsg, r: &ExpRcpt) -> Result<(), String> {
        let mut p = Problems::default();
        let k = self.filings(&r.home, &m.id, &r.addr).await?;
        if k != 0 {
            p.push(format!("{} filed it {k} time(s)", r.home));
        }
        let sender = self.inspect_client(&m.sender_device).await?;
        let rs = sent_in(&sender, &m.id)
            .map(|s| s.receipts.clone())
            .unwrap_or_default();
        for kind in [
            ReceiptKind::AcceptReceipt,
            ReceiptKind::DeliveryReceipt,
            ReceiptKind::ReleaseReceipt,
        ] {
            if rs.iter().any(|x| x.kind == kind) {
                p.push(format!(
                    "the sender holds a {kind:?}, though the Envelope was refused"
                ));
            }
        }
        for d in &r.devices {
            if self
                .inspect_client(d)
                .await?
                .inbox
                .iter()
                .any(|x| x.msg == m.id)
            {
                p.push(format!("it shows on {d}"));
            }
        }
        p.result()
    }

    // ---- phase 4b: a relayed acceptance (§19.3 steps 4 and 7, v1.4) --------

    /// With the N1–N3 link cut, A2 sends c1 one message and c1 and c2
    /// another, so both acceptances pass relay N2; N1 is armed to drop the
    /// first one after signing custody. Then: N2 answers the re-send with
    /// its stored acceptance, and no relay holds a receipt in clear.
    async fn relay(&mut self) {
        let lose = self.ready(CheckId::LostAcceptanceResent);
        let sealed = self.ready(CheckId::ReceiptsSealed);
        if !(lose || sealed) {
            return;
        }
        let net = self.mesh.net().clone();
        net.cut("N1", "N3");
        let r = self.relay_inner(lose).await;
        net.restore("N1", "N3");
        match r {
            Ok((lost, held)) => {
                self.score(CheckId::LostAcceptanceResent, lost);
                self.score(CheckId::ReceiptsSealed, held);
            }
            Err(e) => self.fail_all(
                &[CheckId::LostAcceptanceResent, CheckId::ReceiptsSealed],
                &e,
            ),
        }
    }

    #[allow(clippy::type_complexity)]
    async fn relay_inner(
        &mut self,
        lose: bool,
    ) -> Result<(Result<(), String>, Result<(), String>), String> {
        const SENDER: &str = "A2";
        const RELAY: &str = "N2";
        self.ensure_client(SENDER)?;
        // Offline until N1 is armed: nothing leaves before the arm.
        self.mesh.set_offline(SENDER, true);
        let one = self
            .send_one("relayed, one recipient", SENDER, &["c1"], Draft::default())
            .await;
        let two = self
            .send_one(
                "relayed, two recipients",
                SENDER,
                &["c1", "c2"],
                Draft::default(),
            )
            .await;
        let armed = match (&one, lose) {
            (Ok(m), true) => {
                let node = self.sys.node.clone().ok_or("no node")?;
                let spec = lock(&self.nodes["N1"]).clone();
                node.arm_lose_acceptance(&spec, &m.id)
                    .map_err(|e| format!("arming N1 to lose an acceptance: {e}"))
            }
            _ => Ok(()),
        };
        self.mesh.set_offline(SENDER, false);
        let (one, two) = (one?, two?);
        let msgs = [one.clone(), two.clone()];
        // A lost acceptance comes back only once the origin re-sends, after
        // its `e2e_timeout` (design §10.5), which the run's time scale may
        // shorten as it does the Charter's timers: allow two of them.
        let resend = if lose {
            E2E_TIMEOUT.mul_f64(self.time_scale().min(1.0)) * 2
        } else {
            Duration::ZERO
        };
        let bound = self.bound(heal_bound(&msgs) + resend);
        let start = Instant::now();
        let deadline = start + bound;
        tracing::info!(
            one = ?one.id,
            two = ?two.id,
            bound_s = bound.as_secs(),
            armed = armed.is_ok(),
            "relay phase: sender online, N1-N3 cut"
        );
        // Every relayed receipt seen while waiting, from every genesis node.
        let mut seen: Vec<(String, StoredReceipt)> = Vec::new();
        let mut last;
        let mut said = String::new();
        loop {
            let nodes = self.inspect_nodes(&GENESIS).await;
            let sender = self.inspect_client(SENDER).await;
            last = match (nodes, sender) {
                (Ok(nodes), Ok(sv)) => {
                    for (n, v) in &nodes {
                        for r in &v.relayed_receipts {
                            if !seen.iter().any(|(sn, sr)| sn == n && sr == r) {
                                seen.push((n.clone(), r.clone()));
                            }
                        }
                    }
                    let clients = BTreeMap::from([(SENDER.to_string(), sv)]);
                    let mut p = Problems::default();
                    for m in &msgs {
                        for r in &m.rcpts {
                            let rs = sent_receipts(&clients, m).unwrap_or_default();
                            if !has_receipt(
                                rs,
                                ReceiptKind::AcceptReceipt,
                                Some(&r.addr),
                                None,
                                |_| true,
                            ) {
                                p.push(format!("{}: no AcceptReceipt for {}", m.label, r.user));
                            }
                        }
                        if !seen
                            .iter()
                            .any(|(n, r)| n == RELAY && r.msg.as_ref() == Some(&m.id))
                        {
                            p.push(format!(
                                "{}: {RELAY} holds no relayed acceptance for it",
                                m.label
                            ));
                        }
                    }
                    if lose && !nodes[RELAY].acceptances_resent.contains(&one.id) {
                        p.push(format!(
                            "{RELAY} never answered the re-send with its stored acceptance"
                        ));
                    }
                    p.result().map(|()| (nodes, clients))
                }
                (Err(e), _) | (_, Err(e)) => Err(e),
            };
            let now = match &last {
                Ok(_) => "all there".to_string(),
                Err(e) => e.clone(),
            };
            if now != said {
                let at = start.elapsed().as_secs_f64();
                tracing::info!(at_s = at, "relay phase: {now}");
                said = now;
            }
            if last.is_ok() || Instant::now() >= deadline {
                break;
            }
            sleep(POLL).await;
        }
        // Keep scanning while the DeliveryReceipts and ReleaseReceipts of
        // c1's and c2's devices cross relay N2 too (the N1–N3 link is still
        // cut): they carry device kids, and any caught in a relay's custody
        // is scanned with the rest. Their arrival is the delivery check's
        // business, so this wait fails nothing.
        if last.is_ok() {
            let more = deadline.max(Instant::now() + self.bound(topology::LONGEST_RTT * 20));
            loop {
                if let Ok(nodes) = self.inspect_nodes(&GENESIS).await {
                    for (n, v) in &nodes {
                        for r in &v.relayed_receipts {
                            if !seen.iter().any(|(sn, sr)| sn == n && sr == r) {
                                seen.push((n.clone(), r.clone()));
                            }
                        }
                    }
                }
                let arrived = match self.inspect_client(SENDER).await {
                    Ok(sv) => {
                        let clients = BTreeMap::from([(SENDER.to_string(), sv)]);
                        msgs.iter().all(|m| {
                            let rs = sent_receipts(&clients, m).unwrap_or_default();
                            m.rcpts.iter().all(|r| {
                                r.devices.iter().all(|d| {
                                    [ReceiptKind::DeliveryReceipt, ReceiptKind::ReleaseReceipt]
                                        .into_iter()
                                        .all(|k| {
                                            has_receipt(rs, k, Some(&r.addr), Some(d), |_| true)
                                        })
                                })
                            })
                        })
                    }
                    Err(_) => false,
                };
                if arrived || Instant::now() >= more {
                    break;
                }
                sleep(POLL).await;
            }
            // Score the lost acceptance on what holds after that wait, so a
            // late second filing or Bounce counts.
            if let (Ok(nodes), Ok(sv)) = (
                self.inspect_nodes(&GENESIS).await,
                self.inspect_client(SENDER).await,
            ) {
                last = Ok((nodes, BTreeMap::from([(SENDER.to_string(), sv)])));
            }
        }
        let lost = match (&armed, lose) {
            (_, false) => Err("not built".to_string()),
            (Err(e), true) => Err(e.clone()),
            (Ok(()), true) => match &last {
                Err(e) => Err(format!("within {}s: {e}", bound.as_secs())),
                Ok((nodes, clients)) => check_lost_acceptance(&one, nodes, clients),
            },
        };
        let held = match &last {
            Err(e) if !seen.iter().any(|(n, _)| n == RELAY) => {
                Err(format!("within {}s: {e}", bound.as_secs()))
            }
            _ => check_relayed_receipts(&self.founding, &seen, RELAY, &one, &two),
        };
        Ok((lost, held))
    }

    // ---- phase 5: the joiner ----------------------------------------------

    async fn joiner(&mut self) {
        if self.ready(CheckId::JoinerJoins) {
            let r = self.joiner_joins().await;
            self.board.set(CheckId::JoinerJoins, outcome(r));
        }
        if self.ready(CheckId::JoinerMail) {
            let r = self.joiner_mail().await;
            self.board.set(CheckId::JoinerMail, outcome(r));
        }
    }

    async fn joiner_joins(&mut self) -> Result<(), String> {
        let net = self.mesh.net().clone();
        net.set_profile_both(JOINER, "N2", topology::lan());
        net.set_profile_both(JOINER, "N1", topology::p2());
        net.set_profile_both(JOINER, "N3", topology::p2());
        // §19.3 step 7: N4 joins while one inter-node link is down.
        net.cut("N1", "N3");
        self.start_node(JOINER)?;
        let bound = self.bound(Duration::from_secs(120) + topology::LONGEST_RTT * 20);
        let deadline = Instant::now() + bound;
        let all: [&str; 4] = ["N1", "N2", "N3", JOINER];
        let mut last;
        loop {
            last = match self.inspect_nodes(&all).await {
                Ok(views) => {
                    let mut p = Problems::default();
                    match &views[JOINER].first_contact {
                        Some(Contact {
                            peer,
                            via: ContactSource::Beacon,
                        }) if peer == "N2" => {}
                        other => p.push(format!(
                            "N4's first contact was {other:?}, not N2 by beacon"
                        )),
                    }
                    for n in GENESIS {
                        if !views[n].allied.contains(JOINER) {
                            p.push(format!("{n} does not see N4 as allied"));
                        }
                    }
                    p.result()
                }
                Err(e) => Err(e),
            };
            if last.is_ok() || Instant::now() >= deadline {
                break;
            }
            sleep(POLL).await;
        }
        net.restore("N1", "N3");
        last.map_err(|e| format!("within {}s: {e}", bound.as_secs()))
    }

    async fn joiner_mail(&mut self) -> Result<(), String> {
        let client = self.sys.client.clone().ok_or("no client")?;
        let d1 = JOINER_USER.2[0];
        self.ensure_client(d1)?;
        self.ensure_client("A2")?;
        // As for the genesis nodes before the mail phase: N4 signs d1's
        // records only once its mesh time settles (design v1.4 row 48), and
        // it may be allied well before, so the joining above says nothing
        // of it. Each send's minute below starts once N4 has settled; the
        // wait's bound counts from here, after N4 started, so it holds
        // N4's own settle wait.
        self.wait_time_settled(&[JOINER]).await?;
        let pair = [("d1 to a2", d1, "a2"), ("a2 to d1", "A2", "d1")];
        let mut msgs = Vec::new();
        for (label, device, to) in pair {
            let draft = Draft {
                to: vec![self.founding.addresses[to].clone()],
                subject: label.to_string(),
                body: format!("{label}\nmm-accept-joiner-{:016x}\n", self.rng.next_u64())
                    .into_bytes(),
                want_read_receipt: true,
                ..Draft::default()
            };
            let spec = self.clients[device].clone();
            let deadline = Instant::now() + self.bound(Duration::from_secs(60));
            // The same draft each time: a retry waits on what an earlier
            // try queued ([`ClientImpl::send`]).
            let id = loop {
                match timeout(INSPECT_TIMEOUT, client.send(&spec, draft.clone())).await {
                    Ok(Ok(id)) => break id,
                    _ if Instant::now() < deadline => sleep(POLL).await,
                    Ok(Err(e)) => return Err(format!("sending {label}: {e}")),
                    Err(_) => return Err(format!("sending {label} timed out")),
                }
            };
            msgs.push(ExpMsg {
                label: label.to_string(),
                id,
                sender_device: device.to_string(),
                sender_addr: spec.address.clone(),
                markers: markers_of(&draft),
                want_subject: draft.subject.clone(),
                draft,
                rcpts: vec![self.rcpt(to, false)],
            });
        }
        let names: [&str; 2] = ["N1", JOINER];
        let deadline = Instant::now() + self.bound(heal_bound(&msgs));
        let devices = [d1.to_string(), "A2".to_string()];
        let mut displayed = BTreeSet::new();
        loop {
            let views = self.inspect_nodes(&names).await;
            let mut clients = BTreeMap::new();
            for d in &devices {
                if let Ok(v) = self.inspect_client(d).await {
                    clients.insert(d.clone(), v);
                }
            }
            // Display each message once it shows.
            for m in &msgs {
                let r = &m.rcpts[0];
                let dev = &r.devices[0];
                let shown = clients
                    .get(dev)
                    .is_some_and(|v| v.inbox.iter().any(|x| x.msg == m.id));
                if shown && !displayed.contains(&m.label) {
                    let spec = &self.clients[dev];
                    if matches!(
                        timeout(INSPECT_TIMEOUT, client.display(spec, &m.id)).await,
                        Ok(Ok(()))
                    ) {
                        displayed.insert(m.label.clone());
                    }
                }
            }
            let r = views.and_then(|nodes| {
                check_delivered(&msgs, &nodes, &clients, Some(&names))?;
                check_e2e_received(&msgs, &clients)?;
                check_no_plaintext(&msgs, &self.cfg.data_root, &names)?;
                check_signatures(&msgs, &clients)?;
                check_send_receipts(&msgs, &clients)?;
                check_delivery_receipts(&msgs, &clients)?;
                check_read_receipts(&msgs, &clients)
            });
            if r.is_ok() || Instant::now() >= deadline {
                return r;
            }
            sleep(Duration::from_secs(1)).await;
        }
    }

    // ---- rogues against a lone joiner (see `lone_joiner_rogues`) ------------

    async fn lone_joiner(
        &mut self,
        variants: &[RogueVariant],
    ) -> Result<Vec<(RogueVariant, Result<(), String>)>, String> {
        self.found()?;
        self.start_node(JOINER)?;
        let deadline = Instant::now() + self.bound(Duration::from_secs(30));
        loop {
            match self.inspect_node(JOINER).await {
                Ok(_) => break,
                Err(e) if Instant::now() >= deadline => {
                    return Err(format!("{JOINER} did not start: {e}"));
                }
                // A node starts in well under a second: a short poll, so
                // the rogues dial as soon as it answers.
                Err(_) => sleep(Duration::from_millis(50)).await,
            }
        }
        let mut out = Vec::new();
        for &variant in variants {
            let mut r = self.rogue(variant).await;
            // Nothing but the kit: N4 met no node, before or during the dial.
            let met = match self.inspect_node(JOINER).await {
                Ok(v) => v.first_contact.map(|c| {
                    format!(
                        "{JOINER} met {} ({:?}), so its refusal may not rest on its kit alone",
                        c.peer, c.via
                    )
                }),
                Err(e) => Some(e),
            };
            if let Some(m) = met {
                r = Err(match r {
                    Ok(()) => m,
                    Err(e) => format!("{e}; {m}"),
                });
            }
            out.push((variant, r));
        }
        Ok(out)
    }

    // ---- phase 6: rogues ----------------------------------------------------

    async fn rogues(&mut self) {
        let checks = [
            (RogueVariant::NoCert, CheckId::RogueNoCert),
            (
                RogueVariant::UncertifiedOperator,
                CheckId::RogueUncertifiedOperator,
            ),
            (RogueVariant::StolenKit, CheckId::RogueStolenKit),
            (
                RogueVariant::StolenKitAndDiscoveryKey,
                CheckId::RogueStolenKitAndKey,
            ),
            (
                RogueVariant::RevokedViaJoiner,
                CheckId::RogueRevokedViaJoiner,
            ),
        ];
        for (variant, check) in checks {
            if self.ready(check) {
                let r = self.rogue(variant).await;
                self.board.set(check, outcome(r));
            }
        }
    }

    async fn rogue(&mut self, variant: RogueVariant) -> Result<(), String> {
        let rogue = self.sys.rogue.clone().ok_or("no rogue")?;
        let name = variant.node_name();
        let kit = self
            .founding
            .rogues
            .get(&variant)
            .cloned()
            .ok_or_else(|| format!("genesis made no credentials for rogue {name}"))?;
        let mut targets: Vec<String> = self
            .nodes
            .keys()
            .filter(|n| self.mesh.is_running(n))
            .cloned()
            .collect();
        let revoked = variant == RogueVariant::RevokedViaJoiner;
        if revoked {
            // Rogue (e) tries the joiner first: the node whose kit carries
            // its revocation, still waiting for its signer when exported.
            if !targets.iter().any(|t| t == JOINER) {
                return Err(format!(
                    "{JOINER} is not running, so rogue {name} has no joiner to try"
                ));
            }
            targets.retain(|t| t != JOINER);
            targets.insert(0, JOINER.to_string());
        }
        let code = variant.refusal_code();
        let target_refs: Vec<&str> = targets.iter().map(String::as_str).collect();
        let before = self.inspect_nodes(&target_refs).await?;

        let net = self.mesh.net().clone();
        for t in &targets {
            let on_lan = t == "N2" || t == JOINER;
            let profile = if on_lan {
                topology::lan()
            } else {
                topology::p2()
            };
            net.set_profile_both(name, t, profile);
        }
        let spec = RogueSpec {
            name: name.to_string(),
            variant,
            kit: Arc::new(kit),
            lan: self.lan.port(name),
            data_dir: self.data_dir(name),
            targets: targets.clone(),
        };
        let _ = std::fs::create_dir_all(&spec.data_dir);
        let run_spec = spec.clone();
        let task_rogue = rogue.clone();
        self.mesh
            .add_task(name, move |ctx| task_rogue.run(ctx, run_spec.clone()))
            .map_err(|e| format!("could not start rogue {name}: {e}"))?;
        let bound = self.bound(Duration::from_secs(30) + topology::LONGEST_RTT * 10);
        let _ = self
            .mesh
            .wait_until(bound, "rogue to finish", || rogue.report(&spec).finished)
            .await;
        self.mesh.set_offline(name, true);
        self.mesh.stop(name).await;
        let report = rogue.report(&spec);
        let after = self.inspect_nodes(&target_refs).await?;

        // What some node held before the dial may reach the others by honest
        // sync while the rogue dials (N4's bundle, which rogues (c) and (d)
        // present, if N4 has not spread yet): only what no node held counts,
        // such as the rogue's canary.
        let held_before: BTreeSet<&Vec<u8>> =
            before.values().flat_map(|v| v.trust_held.iter()).collect();
        let mut p = Problems::default();
        if !report.finished {
            p.push(format!(
                "the rogue did not finish within {}s",
                bound.as_secs()
            ));
        }
        for t in &targets {
            let sessions: Vec<_> = report.sessions.iter().filter(|s| &s.target == t).collect();
            if sessions.is_empty() {
                p.push(format!("the rogue never dialled {t}"));
            }
            for s in &sessions {
                if s.close_code != Some(code) {
                    p.push(format!(
                        "{t} closed the rogue with {:?}, not {code:#x}",
                        s.close_code
                    ));
                }
                if s.auth_accepted {
                    p.push(format!("{t} sent the rogue an AuthAccept"));
                }
                let prompt = refusal_promptness();
                if let Some(after) = s.close_after_ack
                    && after > prompt
                {
                    p.push(format!(
                        "{t} closed the rogue {:.1}s after it had the rogue's AuthInit, past \
                         {:.1}s: a timer's close, not a refusal on judgment",
                        after.as_secs_f64(),
                        prompt.as_secs_f64()
                    ));
                }
                if s.close_reason_bytes > 0 {
                    p.push(format!(
                        "{t} closed the rogue with a {}-byte reason",
                        s.close_reason_bytes
                    ));
                }
                if s.stream_frames > 0 {
                    p.push(format!(
                        "{t} sent the rogue {} stream frame(s) before it closed",
                        s.stream_frames
                    ));
                }
            }
            let (b, a) = (&before[t], &after[t]);
            if b.state_fingerprint.is_empty() || a.state_fingerprint.is_empty() {
                p.push(format!(
                    "{t} reports no mesh-state fingerprint, so nothing shows it stored nothing"
                ));
            }
            if a.state_fingerprint != b.state_fingerprint {
                p.push(format!("{t}'s mesh state changed while the rogue dialled"));
            }
            // Who is allied and the directory are not all a refusal could
            // store: an object of the rogue's bundle kept, stored or left
            // waiting for its signer, shows only in the trust store. The
            // honest mesh keeps syncing meanwhile, so only what the rogue
            // presented, and the rogue itself as a peer, count.
            if b.trust_held.is_empty() || a.trust_held.is_empty() {
                p.push(format!(
                    "{t} reports no trust store, so nothing shows it kept nothing"
                ));
            }
            let kept = a
                .trust_held
                .difference(&b.trust_held)
                .filter(|o| report.presented.contains(*o) && !held_before.contains(*o))
                .count();
            if kept > 0 {
                p.push(format!(
                    "{t}'s trust store took {kept} object(s) of the rogue's bundle"
                ));
            }
            if !report.identity.is_empty() && a.trust_peers.contains(&report.identity) {
                p.push(format!("{t}'s trust store keeps the rogue as a peer"));
            }
            if a.filed.len() != b.filed.len() {
                p.push(format!("{t} filed mail while the rogue dialled"));
            }
            if a.allied.contains(name) {
                p.push(format!("{t} sees the rogue as allied"));
            }
            if a.hosts_blocked > 0 {
                p.push(format!(
                    "{t} blocked the shared loopback host {} time(s), which locks out the \
                     honest nodes too (it must use the run's per-host bound, {REFUSAL_HOST_LIMIT})",
                    a.hosts_blocked
                ));
            }
            let new_refusals = a.refusals.get(b.refusals.len()..).unwrap_or_default();
            // §19.3's list for (e) names no log; a refusal it does log
            // must carry the right code all the same.
            if new_refusals.is_empty() && !revoked {
                p.push(format!("{t} logged no refusal"));
            }
            for r in new_refusals {
                if r.code != code {
                    p.push(format!(
                        "{t} logged a refusal with {:#x}, not {code:#x}",
                        r.code
                    ));
                }
            }
        }
        if revoked && report.sessions.first().is_none_or(|s| s.target != JOINER) {
            p.push(format!("the rogue did not dial {JOINER} first"));
        }
        let bytes: u64 = report.sessions.iter().map(|s| s.app_bytes).sum();
        if bytes > 0 {
            p.push(format!("the rogue received {bytes} application bytes"));
        }
        // Every rogue of (a) to (d) listens (19.3 step 6); hearing nothing
        // proves nothing. Rogue (e) is judged on its sessions alone.
        if revoked {
            return p.result();
        }
        if report.beacons_seen == 0 {
            p.push("the rogue heard no beacon, so the beacon test proved nothing");
        }
        if variant.has_discovery_key() {
            // Rogue (d) must really be the stronger attacker: one that can
            // read beacons, and is refused all the same.
            if report.beacons_seen > 0 && report.beacons_verified == 0 {
                p.push("the rogue holds the discovery key but verified no beacon");
            }
        } else if report.beacons_verified > 0 {
            p.push(format!(
                "the rogue verified {} beacon(s)",
                report.beacons_verified
            ));
        }
        p.result()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the plaintext scan looks for: the body's marker line; its random
/// hex token on its own (a compressor turns the shared `mm-accept-` prefix
/// into a back-reference, but random hex stays literal in a raw-literals
/// block); and 32 bytes from the middle of each attachment (random, so they
/// occur nowhere else).
fn markers_of(draft: &Draft) -> Vec<Vec<u8>> {
    let line = draft
        .body
        .split(|b| *b == b'\n')
        .find(|l| l.starts_with(b"mm-accept-"));
    let token = line.and_then(|l| {
        l.split(|b| *b == b'-')
            .find(|w| w.len() >= 16 && w.iter().all(u8::is_ascii_hexdigit))
    });
    let attachments = draft.attachments.iter().filter_map(|(_, a)| {
        let mid = a.len() / 2;
        a.get(mid.saturating_sub(16)..mid + 16).map(<[u8]>::to_vec)
    });
    line.into_iter()
        .chain(token)
        .map(<[u8]>::to_vec)
        .chain(attachments)
        .filter(|m| !m.is_empty())
        .collect()
}

/// §19.3 step 3: T = bytes queued / slowest bandwidth + k × RTT. Bytes are
/// estimated from what was sent: each copy's size plus 16 KiB of envelope,
/// receipts and overhead, over two hops.
fn heal_bound(msgs: &[ExpMsg]) -> Duration {
    let bytes: u64 = msgs
        .iter()
        .map(|m| {
            let size = m.draft.body.len()
                + m.draft
                    .attachments
                    .iter()
                    .map(|(_, a)| a.len())
                    .sum::<usize>()
                + 16 * 1024;
            size as u64 * (m.rcpts.len() as u64 + 1) * 2
        })
        .sum();
    Duration::from_secs(bytes / topology::SLOWEST_BYTES_PER_SEC) + topology::LONGEST_RTT * 50
}

// ---- checks over views ------------------------------------------------------

/// Filed exactly once per recipient mailbox, shown once per device, Bcc
/// hidden. `only_nodes` limits which homes are inspected.
fn check_delivered(
    msgs: &[ExpMsg],
    nodes: &BTreeMap<String, NodeView>,
    clients: &BTreeMap<String, ClientView>,
    only_nodes: Option<&[&str]>,
) -> Result<(), String> {
    let mut p = Problems::default();
    for m in msgs {
        let bcc: BTreeSet<&String> = m.draft.bcc.iter().collect();
        for r in &m.rcpts {
            if only_nodes.is_none_or(|ns| ns.contains(&r.home.as_str())) {
                match nodes.get(&r.home) {
                    Some(v) => {
                        let k = v
                            .filed
                            .iter()
                            .filter(|f| f.msg == m.id && f.mailbox == r.addr)
                            .count();
                        if k != 1 {
                            p.push(format!("{}: filed {k} times for {}", m.label, r.user));
                        }
                    }
                    None => p.push(format!("{}: no view of {}", m.label, r.home)),
                }
            }
            if r.junk {
                continue;
            }
            for d in &r.devices {
                let copies: Vec<&Received> = clients
                    .get(d)
                    .map(|v| v.inbox.iter().filter(|x| x.msg == m.id).collect())
                    .unwrap_or_default();
                if copies.len() != 1 {
                    p.push(format!("{}: shown {} times on {d}", m.label, copies.len()));
                }
                for c in copies {
                    if c.visible_recipients.iter().any(|a| bcc.contains(a)) {
                        p.push(format!("{}: Bcc visible on {d}", m.label));
                    }
                }
            }
        }
    }
    p.result()
}

/// Every recipient device shows at least one copy (what the run waits for;
/// exactly once is scored later).
fn check_arrived(msgs: &[ExpMsg], clients: &BTreeMap<String, ClientView>) -> Result<(), String> {
    let mut p = Problems::default();
    for m in msgs {
        for r in m.normal_rcpts() {
            for d in &r.devices {
                if first_copy(clients, d, &m.id).is_none() {
                    p.push(format!("{}: not on {d}", m.label));
                }
            }
        }
    }
    p.result()
}

fn first_copy<'a>(
    clients: &'a BTreeMap<String, ClientView>,
    device: &str,
    msg: &MsgId,
) -> Option<&'a Received> {
    clients.get(device)?.inbox.iter().find(|x| &x.msg == msg)
}

/// Every device decrypted the exact content with key_commit matching.
fn check_e2e_received(
    msgs: &[ExpMsg],
    clients: &BTreeMap<String, ClientView>,
) -> Result<(), String> {
    let mut p = Problems::default();
    for m in msgs {
        for r in m.normal_rcpts() {
            for d in &r.devices {
                match first_copy(clients, d, &m.id) {
                    None => p.push(format!("{}: not on {d}", m.label)),
                    Some(c) => {
                        if !(c.decrypted && c.key_commit_ok) {
                            p.push(format!(
                                "{}: {d} did not decrypt it with key_commit",
                                m.label
                            ));
                        } else if c.body != m.draft.body
                            || c.subject != m.want_subject
                            || c.attachments != m.draft.attachments
                        {
                            p.push(format!("{}: {d} decrypted different content", m.label));
                        }
                    }
                }
            }
        }
    }
    p.result()
}

/// [`check_e2e_received`], and no node's data holds a plaintext marker.
fn check_e2e(
    msgs: &[ExpMsg],
    clients: &BTreeMap<String, ClientView>,
    data_root: &Path,
    nodes: &[&str],
) -> Result<(), String> {
    check_e2e_received(msgs, clients)?;
    check_no_plaintext(msgs, data_root, nodes)
}

/// No file in the nodes' data folders holds a plaintext marker, either as
/// it is or inside a zstd frame.
///
/// Design §11.3 compresses the signed message with zstd before padding and
/// encryption. A client that compressed but never encrypted would leave the
/// body only in compressed form, where its marker line no longer appears as
/// bytes. So the scan also decodes every zstd frame it finds (they start
/// with a fixed magic number) and looks inside. Frames split across a
/// store's pages, or another compressor, would still hide a marker; the
/// design names zstd only. A frame cut short (a store that splits a row
/// across pages) decodes to nothing, so such a leak is caught only if a
/// marker's hex token survives in a raw-literals block.
fn check_no_plaintext(msgs: &[ExpMsg], data_root: &Path, nodes: &[&str]) -> Result<(), String> {
    let mut p = Problems::default();
    for n in nodes {
        let mut files = Vec::new();
        collect_files(&data_root.join(n), &mut files);
        for f in files {
            let Ok(bytes) = std::fs::read(&f) else {
                continue;
            };
            let frames = zstd_frames(&bytes);
            for m in msgs {
                let found = |hay: &[u8]| m.markers.iter().any(|mk| contains(hay, mk));
                // A marker inside a frame names the leak's form, even when
                // its random token also shows as a raw literal.
                if frames.iter().any(|fr| found(fr)) {
                    p.push(format!(
                        "{}: compressed plaintext found in {n}'s {}",
                        m.label,
                        f.display()
                    ));
                } else if found(&bytes) {
                    p.push(format!(
                        "{}: plaintext found in {n}'s {}",
                        m.label,
                        f.display()
                    ));
                }
            }
        }
    }
    p.result()
}

/// The zstd frame magic number, as it appears in a file (RFC 8878 §3.1.1).
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
/// The most a frame may decode to before the scan stops reading it.
const ZSTD_SCAN_LIMIT: u64 = 64 * 1024 * 1024;

/// Every zstd frame in `bytes` that decodes, as decoded bytes, up to
/// [`ZSTD_SCAN_LIMIT`]. A frame cut short may yield nothing: the decoder
/// holds back a window of output until the frame ends. Random bytes
/// (ciphertext) that happen to hold the magic number fail at the frame
/// header, or decode to nothing that holds a marker.
fn zstd_frames(bytes: &[u8]) -> Vec<Vec<u8>> {
    use std::io::Read as _;
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(i) = find(&bytes[at..], &ZSTD_MAGIC) {
        let start = at + i;
        at = start + 1;
        let Ok(dec) = ruzstd::decoding::StreamingDecoder::new(&bytes[start..]) else {
            continue;
        };
        let mut plain = Vec::new();
        // An error part way still leaves what decoded in `plain`.
        let _ = dec.take(ZSTD_SCAN_LIMIT).read_to_end(&mut plain);
        if !plain.is_empty() {
            out.push(plain);
        }
    }
    out
}

/// The offset of the first `needle` in `hay`.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let path = e.path();
        if path.is_dir() {
            collect_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    find(hay, needle).is_some()
}

fn check_signatures(msgs: &[ExpMsg], clients: &BTreeMap<String, ClientView>) -> Result<(), String> {
    let mut p = Problems::default();
    for m in msgs {
        for r in m.normal_rcpts() {
            for d in &r.devices {
                match first_copy(clients, d, &m.id) {
                    None => p.push(format!("{}: not on {d}", m.label)),
                    Some(c) => {
                        if c.from != m.sender_addr {
                            p.push(format!("{}: {d} shows sender {}", m.label, c.from));
                        }
                        if !c.signature_ok || !c.chain_ok {
                            p.push(format!("{}: signature or chain fails on {d}", m.label));
                        }
                        if let Some(code) = c.unverified {
                            p.push(format!(
                                "{}: {d} shows it as unverified, code {code}",
                                m.label
                            ));
                        }
                    }
                }
            }
        }
    }
    p.result()
}

fn sent_receipts<'a>(
    clients: &'a BTreeMap<String, ClientView>,
    m: &ExpMsg,
) -> Option<&'a [Receipt]> {
    clients
        .get(&m.sender_device)?
        .sent
        .iter()
        .find(|s| s.msg == m.id)
        .map(|s| s.receipts.as_slice())
}

fn has_receipt(
    receipts: &[Receipt],
    kind: ReceiptKind,
    recipient: Option<&str>,
    device: Option<&str>,
    extra: impl Fn(&Receipt) -> bool,
) -> bool {
    receipts.iter().any(|r| {
        r.kind == kind
            && r.verified
            && r.linked
            && recipient.is_none_or(|a| r.recipient.as_deref() == Some(a))
            && device.is_none_or(|d| r.device.as_deref() == Some(d))
            && extra(r)
    })
}

fn check_send_receipts(
    msgs: &[ExpMsg],
    clients: &BTreeMap<String, ClientView>,
) -> Result<(), String> {
    let mut p = Problems::default();
    for m in msgs {
        let Some(rs) = sent_receipts(clients, m) else {
            p.push(format!(
                "{}: not in {}'s sent mail",
                m.label, m.sender_device
            ));
            continue;
        };
        for kind in [ReceiptKind::Submit, ReceiptKind::SubmissionReceipt] {
            if !has_receipt(rs, kind, None, None, |_| true) {
                p.push(format!("{}: no verified, linked {kind:?}", m.label));
            }
        }
    }
    p.result()
}

fn check_delivery_receipts(
    msgs: &[ExpMsg],
    clients: &BTreeMap<String, ClientView>,
) -> Result<(), String> {
    let mut p = Problems::default();
    for m in msgs {
        let Some(rs) = sent_receipts(clients, m) else {
            p.push(format!(
                "{}: not in {}'s sent mail",
                m.label, m.sender_device
            ));
            continue;
        };
        for r in m.normal_rcpts() {
            if !has_receipt(rs, ReceiptKind::AcceptReceipt, Some(&r.addr), None, |_| {
                true
            }) {
                p.push(format!("{}: no AcceptReceipt for {}", m.label, r.user));
            }
            for d in &r.devices {
                for kind in [ReceiptKind::DeliveryReceipt, ReceiptKind::ReleaseReceipt] {
                    if !has_receipt(rs, kind, Some(&r.addr), Some(d), |_| true) {
                        p.push(format!("{}: no {kind:?} from {d}", m.label));
                    }
                }
            }
        }
    }
    p.result()
}

fn check_read_receipts(
    msgs: &[ExpMsg],
    clients: &BTreeMap<String, ClientView>,
) -> Result<(), String> {
    let mut p = Problems::default();
    for m in msgs {
        let Some(rs) = sent_receipts(clients, m) else {
            p.push(format!(
                "{}: not in {}'s sent mail",
                m.label, m.sender_device
            ));
            continue;
        };
        for r in m.normal_rcpts() {
            let ok = has_receipt(rs, ReceiptKind::ReadReceipt, Some(&r.addr), None, |x| {
                x.stamped && x.status == Some(1)
            });
            if !ok {
                p.push(format!(
                    "{}: no stamped ReadReceipt from {}",
                    m.label, r.user
                ));
            }
        }
    }
    p.result()
}

/// The certified open reached the sender: a status-2 ReadReceipt from each
/// recipient device (design §11.5 step 2).
fn check_certified_open(m: &ExpMsg, clients: &BTreeMap<String, ClientView>) -> Result<(), String> {
    let rs = sent_receipts(clients, m)
        .ok_or_else(|| format!("{}: not in {}'s sent mail", m.label, m.sender_device))?;
    let mut p = Problems::default();
    for r in m.normal_rcpts() {
        for d in &r.devices {
            if !has_receipt(rs, ReceiptKind::ReadReceipt, Some(&r.addr), Some(d), |x| {
                x.status == Some(2)
            }) {
                p.push(format!("{}: no status-2 ReadReceipt from {d}", m.label));
            }
        }
    }
    p.result()
}

/// The junk-wrap recipient's device sent a stamped status-3 receipt.
fn check_junk_receipt(
    msgs: &[ExpMsg],
    clients: &BTreeMap<String, ClientView>,
) -> Result<(), String> {
    let mut p = Problems::default();
    let mut seen = false;
    for m in msgs {
        for r in m.rcpts.iter().filter(|r| r.junk) {
            seen = true;
            let rs = sent_receipts(clients, m).unwrap_or_default();
            if let Err(e) = check_rejection_receipt(rs, &r.addr, 2) {
                p.push(format!("junk wrap: {e} from {}", r.user));
            }
        }
    }
    if !seen {
        p.push("no junk-wrap message was sent");
    }
    p.result()
}

/// A verified, linked, stamped status-3 ReadReceipt for `addr` with reason
/// `code` is in the sender's receipts.
fn check_rejection_receipt(rs: &[Receipt], addr: &str, code: u8) -> Result<(), String> {
    let stamped_3 = |x: &Receipt| x.stamped && x.status == Some(3);
    if has_receipt(rs, ReceiptKind::ReadReceipt, Some(addr), None, |x| {
        stamped_3(x) && x.code == Some(code)
    }) {
        return Ok(());
    }
    let codes: Vec<String> = rs
        .iter()
        .filter(|x| {
            x.kind == ReceiptKind::ReadReceipt
                && x.recipient.as_deref() == Some(addr)
                && stamped_3(x)
        })
        .map(|x| x.code.map_or("none".to_string(), |c| c.to_string()))
        .collect();
    if codes.is_empty() {
        Err("no stamped status-3 receipt".into())
    } else {
        Err(format!(
            "stamped status-3 receipt with code {}, not {code} (or not verified and linked)",
            codes.join(", ")
        ))
    }
}

/// What a rejection with `code` rests on is in the sender's receipts too:
/// the AcceptReceipt, and after delivery (codes 4 and up) each device's
/// DeliveryReceipt and ReleaseReceipt.
fn check_rejection_rests_on(rs: &[Receipt], r: &ExpRcpt, code: u8) -> Result<(), String> {
    if !has_receipt(rs, ReceiptKind::AcceptReceipt, Some(&r.addr), None, |_| {
        true
    }) {
        return Err("no AcceptReceipt".into());
    }
    if code >= 4 {
        for d in &r.devices {
            for kind in [ReceiptKind::DeliveryReceipt, ReceiptKind::ReleaseReceipt] {
                if !has_receipt(rs, kind, Some(&r.addr), Some(d), |_| true) {
                    return Err(format!("no {kind:?} from {d}"));
                }
            }
        }
    }
    Ok(())
}

/// The verifier shows a valid bundle whose rejection stands and points to
/// `party`, and refuses to say the device could open the message.
fn check_standing_rejection(v: &Verdict, party: Party) -> Result<(), String> {
    if v.could_open {
        return Err(format!("verifier says the device could open it: {v:?}"));
    }
    if !(v.valid && v.rejected) {
        return Err(format!("verifier shows no valid, stamped rejection: {v:?}"));
    }
    if v.refuted || v.blames != Some(party) {
        return Err(format!(
            "the rejection should stand and point to the {party:?}: {v:?}"
        ));
    }
    Ok(())
}

/// The verifier made both v1.3 checks and both passed: the bundle held the
/// list hashes and the committed wrap hashes, the sender's server built the
/// Envelopes the device committed to, and the node filed a committed wrap.
fn check_both_checks_pass(v: &Verdict) -> Result<(), String> {
    if v.origin_check != CheckResult::Passed || v.commitment_check != CheckResult::Passed {
        return Err(format!(
            "the origin and commitment checks should both pass: {v:?}"
        ));
    }
    Ok(())
}

/// §19.3 step 4 (v1.3): the bundle carries every Envelope body, the list
/// hashes and the committed wrap hashes, and both checks pass.
fn check_bundle_complete(v: &Verdict, envelopes: u32) -> Result<(), String> {
    if v.envelopes != envelopes {
        return Err(format!(
            "the bundle holds {} counting Envelope(s), not {envelopes}",
            v.envelopes
        ));
    }
    if !v.list_hashes {
        return Err("the bundle lacks the list hashes".into());
    }
    if !v.committed_wraps {
        return Err("the bundle lacks the committed wrap hashes".into());
    }
    check_both_checks_pass(v)
}

/// A verified, linked Bounce with reason 13 is in the sender's receipts.
fn check_bounce_13(rs: &[Receipt]) -> Result<(), String> {
    if has_receipt(rs, ReceiptKind::Bounce, None, None, |x| x.code == Some(13)) {
        return Ok(());
    }
    let other: Vec<String> = rs
        .iter()
        .filter(|x| x.kind == ReceiptKind::Bounce)
        .map(|x| x.code.map_or("none".to_string(), |c| c.to_string()))
        .collect();
    if other.is_empty() {
        Err("no Bounce with reason 13".into())
    } else {
        Err(format!(
            "a Bounce with reason {}, not 13 (or not verified and linked)",
            other.join(", ")
        ))
    }
}

/// The record of message `msg` in `device`'s sent mail.
fn sent_record<'a>(
    clients: &'a BTreeMap<String, ClientView>,
    device: &str,
    msg: &MsgId,
) -> Option<&'a Sent> {
    sent_in(clients.get(device)?, msg)
}

/// Bytes as lower-case hex.
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sent_in<'a>(view: &'a ClientView, msg: &MsgId) -> Option<&'a Sent> {
    view.sent.iter().find(|s| &s.msg == msg)
}

/// The lost acceptance (v1.4): N1 really dropped it, relay N2 answered the
/// re-send with its stored copy, the destination filed the message once,
/// and the sender holds its AcceptReceipt and no Bounce.
fn check_lost_acceptance(
    m: &ExpMsg,
    nodes: &BTreeMap<String, NodeView>,
    clients: &BTreeMap<String, ClientView>,
) -> Result<(), String> {
    let mut p = Problems::default();
    if !nodes["N1"].acceptances_dropped.contains(&m.id) {
        p.push("N1 never dropped the acceptance it was armed to lose, so nothing was tested");
    }
    if !nodes["N2"].acceptances_resent.contains(&m.id) {
        p.push("relay N2 never answered the re-send with its stored acceptance");
    }
    let r = &m.rcpts[0];
    let k = nodes[&r.home]
        .filed
        .iter()
        .filter(|f| f.msg == m.id && f.mailbox == r.addr)
        .count();
    if k != 1 {
        p.push(format!("{} filed it {k} times, not once", r.home));
    }
    let rs = sent_receipts(clients, m).unwrap_or_default();
    if !has_receipt(rs, ReceiptKind::AcceptReceipt, Some(&r.addr), None, |_| {
        true
    }) {
        p.push("the sender holds no AcceptReceipt");
    }
    if rs.iter().any(|x| x.kind == ReceiptKind::Bounce) {
        p.push("the sender holds a Bounce for it");
    }
    p.result()
}

/// No relayed ReceiptEnvelope seen in the phase (the stored acceptances,
/// and any later receipt caught in a relay's custody) holds a mailbox id
/// or device kid in clear (v1.4 §19.3 step 4), and `relay`'s acceptances for one recipient and
/// for two are padded alike, to at least `min_padded_receipts`.
fn check_relayed_receipts(
    founding: &Founding,
    seen: &[(String, StoredReceipt)],
    relay: &str,
    one: &ExpMsg,
    two: &ExpMsg,
) -> Result<(), String> {
    let mut p = Problems::default();
    // What to look for. An id that is missing or too short would prove
    // nothing (an empty one is in everything).
    let mut ids: Vec<(String, &[u8])> = Vec::new();
    for (user, _, devices) in USERS {
        match founding.mailbox_ids.get(user) {
            Some(id) if id.len() >= 16 => ids.push((format!("{user}'s mailbox id"), id)),
            _ => p.push(format!(
                "genesis gave no 16-byte mailbox id for {user}, so the scan proves nothing"
            )),
        }
        for d in devices {
            match founding.device_kids.get(*d) {
                Some(id) if id.len() >= 16 => ids.push((format!("{d}'s device kid"), id)),
                _ => p.push(format!(
                    "genesis gave no device kid for {d}, so the scan proves nothing"
                )),
            }
        }
    }
    for (node, r) in seen {
        for (what, id) in &ids {
            if contains(&r.bytes, id) {
                p.push(format!(
                    "{node} holds a relayed receipt with {what} in clear"
                ));
            }
        }
    }
    let sizes = |m: &ExpMsg| -> BTreeSet<usize> {
        seen.iter()
            .filter(|(n, r)| n == relay && r.msg.as_ref() == Some(&m.id))
            .map(|(_, r)| r.bytes.len())
            .collect()
    };
    let (s1, s2) = (sizes(one), sizes(two));
    if s1.is_empty() || s2.is_empty() {
        p.push(format!(
            "{relay} relayed no acceptance for {}, so its padding went unchecked",
            if s1.is_empty() {
                &one.label
            } else {
                &two.label
            }
        ));
    } else {
        let all: BTreeSet<usize> = s1.union(&s2).copied().collect();
        if all.len() > 1 {
            p.push(format!(
                "relayed acceptances differ in size ({all:?} bytes), so a relay can count recipients"
            ));
        }
        if let Some(small) = all.iter().next()
            && *small < MIN_PADDED_RECEIPTS
        {
            p.push(format!(
                "a relayed acceptance is {small} bytes, under min_padded_receipts ({MIN_PADDED_RECEIPTS})"
            ));
        }
    }
    p.result()
}

/// The verifier shows the rejection as refuted, and the message as one the
/// device could open.
fn check_refuted_rejection(v: &Verdict) -> Result<(), String> {
    if !(v.valid && v.rejected) {
        return Err(format!("verifier shows no valid, stamped rejection: {v:?}"));
    }
    if !(v.refuted && v.could_open && v.blames.is_none()) {
        return Err(format!("the rejection should show as refuted: {v:?}"));
    }
    Ok(())
}

/// The harness's own clock, in milliseconds since the Unix epoch.
fn wall_clock_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// §13's real effect, beyond N3's own report: N3 found it is about a day
/// ahead (so it samples mesh time at all), N1 and N2 were not dragged
/// forward by it, and no node's mail clock reads far from the true time
/// (design v1.4 row 48): each HLC's last value lies within the run, give
/// or take [`CLOCK_TOLERANCE_MS`]. A node that never syncs has no offset
/// and fails here; so does one that dated its mail by its own clock a day
/// ahead before its mesh time settled, since its HLC can never come back.
fn check_clocks(
    nodes: &BTreeMap<String, NodeView>,
    from_ms: i64,
    to_ms: i64,
) -> Result<(), String> {
    let mut p = Problems::default();
    let near = |v: i64, want: i64| (v - want).abs() <= CLOCK_TOLERANCE_MS;
    let hours = |ms: i64| ms as f64 / 3_600_000.0;
    match nodes.get("N3").map(|v| v.mesh_offset_ms) {
        None => p.push("no view of N3"),
        Some(None) => p.push("N3 never estimated a mesh-time offset"),
        Some(Some(o)) if !near(o, -N3_CLOCK_OFFSET_MS) => p.push(format!(
            "N3's mesh-time offset is {:+.1} h, not about -24 h",
            hours(o)
        )),
        Some(Some(_)) => {}
    }
    for n in ["N1", "N2", "N3"] {
        let Some(v) = nodes.get(n) else {
            p.push(format!("no view of {n}"));
            continue;
        };
        match v.hlc_ms.map(|h| h as i64) {
            None => p.push(format!("{n} reports no HLC")),
            Some(h) if h - to_ms > CLOCK_TOLERANCE_MS => p.push(if n == "N3" {
                format!(
                    "N3's mail clock is {:+.1} h ahead of the true time: it dated mail by its own clock",
                    hours(h - to_ms)
                )
            } else {
                format!(
                    "{n}'s HLC is {:+.1} h ahead of the true time: dragged by N3's clock",
                    hours(h - to_ms)
                )
            }),
            Some(h) if from_ms - h > CLOCK_TOLERANCE_MS => p.push(format!(
                "{n}'s HLC is {:.1} h before the run began",
                hours(from_ms - h)
            )),
            Some(_) => {}
        }
        if n != "N3"
            && let Some(o) = v.mesh_offset_ms
            && !near(o, 0)
        {
            p.push(format!(
                "{n}'s mesh-time offset is {:+.1} h, though its clock is right",
                hours(o)
            ));
        }
    }
    p.result()
}

/// The times nodes signed on the receipts the senders hold (design v1.4
/// row 48): each SubmissionReceipt, AcceptReceipt, ReleaseReceipt and
/// Bounce, and each Stamp, lies within the run, give or take
/// [`CLOCK_TOLERANCE_MS`]. A receipt dated a day ahead is weak evidence of
/// when a message was taken, delivered or read. Devices' own statements
/// are held to the same bound where their dates can be read. At least one
/// that N3, the node a day ahead, signed must be among them: an
/// AcceptReceipt or ReleaseReceipt for a recipient homed there (`homes`:
/// address to home node).
fn check_receipt_dates(
    clients: &BTreeMap<String, ClientView>,
    homes: &BTreeMap<String, String>,
    from_ms: i64,
    to_ms: i64,
) -> Result<(), String> {
    let mut p = Problems::default();
    let hours = |ms: i64| ms as f64 / 3_600_000.0;
    let mut checked = 0usize;
    let mut by_n3 = 0usize;
    let mut check = |what: String, at: Option<u64>, needed: bool, p: &mut Problems| match at {
        None if needed => p.push(format!("{what} reports no date")),
        None => {}
        Some(at) => {
            checked += 1;
            let at = at as i64;
            if at - to_ms > CLOCK_TOLERANCE_MS {
                p.push(format!(
                    "{what} is dated {:+.1} h ahead of the true time",
                    hours(at - to_ms)
                ));
            } else if from_ms - at > CLOCK_TOLERANCE_MS {
                p.push(format!(
                    "{what} is dated {:.1} h before the run began",
                    hours(from_ms - at)
                ));
            }
        }
    };
    for (device, view) in clients {
        for s in &view.sent {
            for r in &s.receipts {
                let node_signed = matches!(
                    r.kind,
                    ReceiptKind::SubmissionReceipt
                        | ReceiptKind::AcceptReceipt
                        | ReceiptKind::ReleaseReceipt
                        | ReceiptKind::Bounce
                );
                let what = format!(
                    "{device}'s {:?}{}",
                    r.kind,
                    r.recipient
                        .as_deref()
                        .map_or(String::new(), |a| format!(" for {a}"))
                );
                check(what.clone(), r.signed_ms, node_signed, &mut p);
                let n3_signed = matches!(
                    r.kind,
                    ReceiptKind::AcceptReceipt | ReceiptKind::ReleaseReceipt
                ) && r
                    .recipient
                    .as_ref()
                    .and_then(|a| homes.get(a))
                    .is_some_and(|h| h == "N3");
                if n3_signed && r.signed_ms.is_some() {
                    by_n3 += 1;
                }
                if r.stamped {
                    check(format!("the Stamp on {what}"), r.stamp_ms, true, &mut p);
                }
            }
        }
    }
    if checked == 0 {
        p.push("no receipt carries a date to check");
    } else if by_n3 == 0 {
        p.push("no receipt N3 signed carries a date to check");
    }
    p.result()
}

fn check_converged(nodes: &BTreeMap<String, NodeView>) -> Result<(), String> {
    let mut p = Problems::default();
    let mut prints = BTreeSet::new();
    for (n, v) in nodes {
        if v.origin_copies > 0 {
            p.push(format!("{n} still holds {} origin copies", v.origin_copies));
        }
        if v.state_fingerprint.is_empty() {
            p.push(format!("{n} reports no mesh-state fingerprint"));
        }
        prints.insert(v.state_fingerprint.clone());
    }
    if prints.len() > 1 {
        p.push(format!(
            "{} different mesh-state fingerprints",
            prints.len()
        ));
    }
    p.result()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contains_finds_needles() {
        assert!(contains(b"abc mm-accept-1 def", b"mm-accept-1"));
        assert!(!contains(b"abc mm-accept-", b"mm-accept-1"));
        assert!(contains(b"x", b""));
    }

    #[test]
    fn problems_summarise() {
        let mut p = Problems::default();
        for i in 0..6 {
            p.push(format!("p{i}"));
        }
        assert_eq!(
            p.result().unwrap_err(),
            "6 problem(s): p0; p1; p2; p3; and 2 more"
        );
        assert_eq!(Problems::default().result(), Ok(()));
    }

    #[test]
    fn the_scan_finds_compressed_plaintext() {
        let mark = b"mm-accept-0123456789abcdef-7".to_vec();
        // A quoted earlier marker makes the compressor encode most of this
        // one as a back-reference, so its bytes no longer appear in a row
        // (real zstd at level 3 also Huffman-codes the literals).
        let mut body = b"label\n> mm-accept-0123456789abcdef-6\n".to_vec();
        body.extend(&mark);
        body.extend(std::iter::repeat_n(b'.', 900));
        let mut stored = vec![0x5a; 37];
        stored.push(0x01);
        stored.extend(ruzstd::encoding::compress_to_vec(
            &body[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        ));
        stored.extend([0x80, 0, 0, 0]);
        assert!(
            !contains(&stored, &mark),
            "compression should hide the marker"
        );
        let frames = zstd_frames(&stored);
        assert!(frames.iter().any(|f| contains(f, &mark)));
        // Random bytes with the magic number in them decode to nothing.
        let mut junk = ZSTD_MAGIC.to_vec();
        junk.extend((0u8..200).map(|i| i.wrapping_mul(97).wrapping_add(13)));
        assert!(zstd_frames(&junk).iter().all(|f| !contains(f, &mark)));
    }

    fn clock_view(hlc: Option<u64>, offset: Option<i64>) -> NodeView {
        NodeView {
            hlc_ms: hlc,
            mesh_offset_ms: offset,
            ..NodeView::default()
        }
    }

    #[test]
    fn the_clock_check_needs_a_real_offset_and_undragged_clocks() {
        let now = 1_800_000_000_000_i64;
        let start = now - 10 * 60_000;
        let day = N3_CLOCK_OFFSET_MS;
        let views = |n1: NodeView, n3: NodeView| {
            BTreeMap::from([
                ("N1".to_string(), n1),
                ("N2".to_string(), clock_view(Some(now as u64), Some(0))),
                ("N3".to_string(), n3),
            ])
        };
        let good_n1 = clock_view(Some(now as u64 + 5_000), Some(0));
        let good_n3 = clock_view(Some(now as u64 - 20_000), Some(-day + 30_000));
        let check = |n1: NodeView, n3: NodeView| check_clocks(&views(n1, n3), start, now);
        assert_eq!(check(good_n1.clone(), good_n3.clone()), Ok(()));
        // A node that never syncs: no offset at all.
        let never = clock_view(Some(now as u64), None);
        assert!(check(good_n1.clone(), never).is_err());
        // N1 dragged a day forward by N3.
        let dragged = clock_view(Some((now + day) as u64), Some(day));
        assert!(check(dragged, good_n3.clone()).is_err());
        // N3 thinks it is right.
        let wrong = clock_view(Some(now as u64), Some(0));
        assert!(check(good_n1.clone(), wrong).is_err());
        // Design v1.4 row 48: N3 found its offset, but its mail clock had
        // already taken its own time, a day ahead, and kept it.
        let ahead = clock_view(Some((now + day) as u64), Some(-day + 30_000));
        let e = check(good_n1.clone(), ahead).unwrap_err();
        assert!(e.contains("N3's mail clock is +24.0 h ahead"), "{e}");
        // A mail clock that never took the time at all (1970) is no better.
        let stuck = clock_view(Some(5), Some(-day + 30_000));
        assert!(check(good_n1.clone(), stuck).is_err());
        let unused = clock_view(None, Some(-day + 30_000));
        assert!(check(good_n1, unused).is_err());
    }

    fn dated(kind: ReceiptKind, signed_ms: Option<u64>, stamp_ms: Option<u64>) -> Receipt {
        Receipt {
            kind,
            recipient: Some("c1@N3".into()),
            device: None,
            verified: true,
            linked: true,
            stamped: stamp_ms.is_some(),
            signed_ms,
            stamp_ms,
            status: None,
            code: None,
        }
    }

    /// Design v1.4 row 48: every time a node put on a receipt lies within
    /// the run; one dated a day ahead fails, and so does a node-signed
    /// receipt with no date to read.
    #[test]
    fn the_receipt_dates_must_lie_within_the_run() {
        let now = 1_800_000_000_000_u64;
        let start = now as i64 - 10 * 60_000;
        let day = N3_CLOCK_OFFSET_MS as u64;
        let views = |receipts: Vec<Receipt>| {
            BTreeMap::from([(
                "A1".to_string(),
                ClientView {
                    sent: vec![Sent {
                        receipts,
                        ..Sent::default()
                    }],
                    ..ClientView::default()
                },
            )])
        };
        let homes = BTreeMap::from([("c1@N3".to_string(), "N3".to_string())]);
        let check = |r: Vec<Receipt>| check_receipt_dates(&views(r), &homes, start, now as i64);
        let good = vec![
            dated(ReceiptKind::Submit, Some(now - 60_000), None),
            dated(ReceiptKind::SubmissionReceipt, Some(now - 59_000), None),
            dated(ReceiptKind::AcceptReceipt, Some(now - 30_000), None),
            dated(ReceiptKind::ReleaseReceipt, Some(now - 20_000), None),
            dated(ReceiptKind::ReadReceipt, None, Some(now - 10_000)),
        ];
        assert_eq!(check(good.clone()), Ok(()));
        // The node a day ahead signed the acceptance by its own clock.
        let mut ahead = good.clone();
        ahead[2].signed_ms = Some(now + day);
        let e = check(ahead).unwrap_err();
        assert!(
            e.contains("AcceptReceipt for c1@N3 is dated +24.0 h ahead"),
            "{e}"
        );
        // Its Stamp on a read receipt.
        let mut stamp = good.clone();
        stamp[4].stamp_ms = Some(now + day);
        assert!(check(stamp).is_err());
        // A ReleaseReceipt dated long before the run.
        let mut early = good.clone();
        early[3].signed_ms = Some(now - day);
        assert!(check(early).is_err());
        // A node-signed receipt whose date the device could not read.
        let mut blank = good.clone();
        blank[1].signed_ms = None;
        assert!(check(blank).is_err());
        // Nothing to check at all.
        assert!(check(Vec::new()).is_err());
        // Nothing N3 signed: the node a day ahead goes unchecked.
        let elsewhere: Vec<Receipt> = good
            .iter()
            .cloned()
            .map(|mut r| {
                r.recipient = r.recipient.map(|_| "a1@N1".into());
                r
            })
            .collect();
        let e = check(elsewhere).unwrap_err();
        assert!(e.contains("no receipt N3 signed"), "{e}");
    }

    /// The scenario's Bcc message: B2 sends to a2 on N1 with c2 on N3 in
    /// Bcc. N3 files, and C2 shows, c2's own variant under its own
    /// `msg_id` (design §11.2); the views name it by the message's id, as
    /// the adapter's shared aliases give it, and the check counts it once.
    #[test]
    fn a_bcc_variant_on_another_node_counts_for_its_message() {
        let main = MsgId(vec![1; 32]);
        let variant = vec![2; 32];
        let rcpt = |user: &str, home: &str, device: &str| ExpRcpt {
            user: user.into(),
            addr: format!("{user}@{}", home.to_lowercase()),
            home: home.into(),
            devices: vec![device.into()],
            junk: false,
        };
        let msg = ExpMsg {
            label: "bcc".into(),
            id: main.clone(),
            sender_device: "B2".into(),
            sender_addr: "b2@n2".into(),
            draft: Draft {
                to: vec!["a2@n1".into()],
                bcc: vec!["c2@n3".into()],
                ..Draft::default()
            },
            want_subject: String::new(),
            markers: vec![],
            rcpts: vec![rcpt("a2", "N1", "A2"), rcpt("c2", "N3", "C2")],
        };
        let views = |aliases: &crate::mail::MsgAliases| {
            let node = |filed| NodeView {
                filed: aliases.filings(filed),
                ..NodeView::default()
            };
            let client = |id: &[u8], to: &str| ClientView {
                inbox: vec![Received {
                    msg: aliases.message_of(id),
                    visible_recipients: vec![to.into()],
                    ..Received::default()
                }],
                ..ClientView::default()
            };
            let nodes = BTreeMap::from([
                (
                    "N1".to_string(),
                    node(vec![(mm_core::MessageId([1; 32]), "a2@n1".into())]),
                ),
                (
                    "N3".to_string(),
                    node(vec![(mm_core::MessageId([2; 32]), "c2@n3".into())]),
                ),
            ]);
            let clients = BTreeMap::from([
                ("A2".to_string(), client(&main.0, "a2@n1")),
                ("C2".to_string(), client(&variant, "a2@n1")),
            ]);
            (nodes, clients)
        };
        // Without the sender's record of its variants, c2's copy is lost.
        let (nodes, clients) = views(&crate::mail::MsgAliases::default());
        let err = check_delivered(std::slice::from_ref(&msg), &nodes, &clients, None).unwrap_err();
        assert!(err.contains("filed 0 times for c2"), "{err}");
        assert!(err.contains("shown 0 times on C2"), "{err}");
        // With it, both copies count once each.
        let aliases = crate::mail::MsgAliases::default();
        aliases.record("B2", 1, &main.0, [main.0.clone(), variant.clone()]);
        let (nodes, clients) = views(&aliases);
        assert_eq!(
            check_delivered(std::slice::from_ref(&msg), &nodes, &clients, None),
            Ok(())
        );
        assert!(first_copy(&clients, "C2", &main).is_some());
    }

    #[test]
    fn heal_bound_grows_with_bytes() {
        let small = heal_bound(&[]);
        assert_eq!(small, topology::LONGEST_RTT * 50);
    }
}
