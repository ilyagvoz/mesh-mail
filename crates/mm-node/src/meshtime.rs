//! Mesh time without the internet (design §13.2–§13.4).
//!
//! Every node answers TimeSample (op 1) with a signed TimeResponse: its
//! mesh time `midp` and its own uncertainty `radi`. A node samples each
//! neighbour when the session comes up and every 10 minutes (jittered);
//! each sample becomes an interval of offsets against the node's own
//! system clock, widened by half the round trip. Over the newest sample
//! per neighbour, the fault-tolerant form of Marzullo's algorithm
//! ([`agreement`]) finds the span at least two-thirds of the sources
//! agree on, and [`decide`] turns that into a clock state
//! (synced, loose or unsynced) and, only where the design allows, an
//! offset to move to. The node's time is then `pt` = system clock +
//! offset (§13.1): [`MeshTime`] is a [`Clock`] that gives exactly that, so
//! the node and its mail service date everything by it.
//!
//! A node is *settled* (design v1.4 row 48) once a decision finds it
//! synced or loose, or moves it, the decisions that spend its one step at
//! start; or once [`crate::NodeParams::time_settle_wait`] has passed since
//! start with no such decision. A stay under rule (b) does not settle it:
//! the one neighbour that agrees may share its fault. Until then
//! [`Clock::settled`] is false, and nothing of the node's is dated by this
//! time: the node's own clock may be far off, and an HLC that took that
//! time could never move back (§13.1). The offset adopted is kept in a
//! file ([`MeshTime::keep_in`]), and a restart starts from it.
//!
//! A node whose clock runs off is caught three ways: it finds its own
//! offset (and steps to it once at start, slewing after), its neighbours
//! list it among the sources that disagree with the time they agreed on
//! ([`TimeReport::disagreeing`]), and two of its signed answers that cannot
//! both be true, given its own stated radii, are kept as evidence of a
//! lying clock ([`TimeReport::lying`], §13.4).
//!
//! Choices the design leaves open, decided here (design §13.2, v1.4 row 39):
//! "agree within 1 h" (loose) means the agreeing sources' centres lie
//! within an hour of each other; a synced or loose node states as `radi`
//! the reach from its offset to the farther end of the agreed interval, at
//! most an hour; a node keeps its offset when the agreed interval already
//! holds it; under rule (b) its own clock and one source may keep it where
//! it is, never move it; a sample counts for an hour, its interval widened
//! by 100 ppm of its age; time anchors (role 8) are not built yet.
//!
//! So that one dishonest source among four (3f + 1, f = 1) can neither
//! split the agreement, narrow it to its own, nor get honest nodes called
//! liars (row 39, second part): the agreed interval is the span every
//! point of which a quorum covers, not the one region most share; a node
//! is synced only when two of the sources meeting that span each state a
//! margin within 5 s, so neither one precise answer nor two wide ones
//! that barely overlap make it synced; an answer stating more than an
//! hour is refused; the loose test leaves out the
//! farthest-off centres; and the lying-clock check allows an honest
//! node's slew and skips answers stating an hour (it steps once from
//! there).

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::io::{self, Write as _};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use mm_admission::sig::{PublicKey, Signer as _};
use mm_admission::trust::ClockState;
use mm_net::NodeId;
use mm_net::cbor::Value;

use crate::node::Clock;

/// The key a node signs its time answers with: its identity key.
pub use mm_admission::sig::SigningKey;

/// `radi` of a node that is unsynced (§13.2), and the most a loose node
/// states.
pub const UNSYNCED_RADIUS_MS: u32 = 3_600_000;
/// Synced: the agreed interval's half-width is at most this (§13.2), and
/// so is that of at least two of the sources meeting it (row 39).
pub const SYNCED_HALF_WIDTH_MS: u64 = 5_000;
/// Loose: the agreeing sources' centres lie within this of each other.
pub const LOOSE_SPREAD_MS: u64 = 3_600_000;
/// Slewing moves the offset at most this far per minute (§13.2).
pub const SLEW_MS_PER_MINUTE: u64 = 500;
/// A sample counts this long; then the neighbour is no source until it
/// is sampled again.
pub const SAMPLE_MAX_AGE: Duration = Duration::from_secs(60 * 60);
/// With no new sample, the sources are looked at again on a read of the
/// time's state this long after the last look, so a node cut off from its
/// neighbours falls to unsynced once their samples age out.
pub const REDECIDE_AFTER: Duration = Duration::from_secs(60);
/// A sample's interval widens by its age over this (100 ppm), for the
/// drift of both clocks since.
pub const DRIFT_DIVISOR: u64 = 10_000;
/// Lying-clock evidence kept, newest last.
pub const MAX_LYING: usize = 32;
/// The farthest an answer may lie from the local clock and still be a
/// sample: a thousand years, far beyond any clock fault, and far inside
/// the arithmetic's range.
pub const MAX_OFFSET_MS: i64 = 1_000 * 366 * 86_400_000;
/// Bytes of a TimeSample nonce.
pub const NONCE_LEN: usize = 16;
/// While a decision keeps confirming the same offset, the offset file's
/// system-clock reading is written again at most this often (design v1.4
/// row 48), so a start can still tell the clock was set back since,
/// whenever the offset last changed.
pub const KEEP_REFRESH_MS: u64 = 10 * 60 * 1000;

const DOMAIN: &[u8] = b"MM1-TIME\x00";

/// The bytes a TimeResponse signs: `"MM1-TIME" ‖ 0x00 ‖ mesh_id ‖ nonce ‖
/// u64_be(midp) ‖ u32_be(radi)` (§13.2).
pub fn signed_bytes(mesh_id: &[u8; 32], nonce: &[u8; NONCE_LEN], midp: u64, radi: u32) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + 32 + NONCE_LEN + 12);
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(mesh_id);
    m.extend_from_slice(nonce);
    m.extend_from_slice(&midp.to_be_bytes());
    m.extend_from_slice(&radi.to_be_bytes());
    m
}

/// `TimeResponse = {0: midp ms, 1: radi ms, 2: nonce, 3: sig}` (§13.2). A
/// node with no signing key answers without key 3; a node that checks
/// signatures does not use such an answer.
#[derive(Clone, PartialEq, Eq)]
pub struct TimeResponse {
    pub midp: u64,
    pub radi: u32,
    pub nonce: [u8; NONCE_LEN],
    pub sig: Option<[u8; 64]>,
}

impl fmt::Debug for TimeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TimeResponse")
            .field("midp", &self.midp)
            .field("radi", &self.radi)
            .field("signed", &self.sig.is_some())
            .finish_non_exhaustive()
    }
}

impl TimeResponse {
    pub fn to_value(&self) -> Value {
        let mut v = vec![
            (0, Value::Uint(self.midp)),
            (1, Value::Uint(u64::from(self.radi))),
            (2, Value::bytes(self.nonce.to_vec())),
        ];
        if let Some(sig) = &self.sig {
            v.push((3, Value::bytes(sig.to_vec())));
        }
        Value::map(v)
    }

    /// Parses an answer; `None` if it is malformed.
    pub fn from_value(v: &Value) -> Option<Self> {
        let midp = v.get(0)?.as_u64()?;
        let radi = u32::try_from(v.get(1)?.as_u64()?).ok()?;
        let nonce = v.get(2)?.as_bytes()?.try_into().ok()?;
        let sig = match v.get(3) {
            None => None,
            Some(s) => Some(s.as_bytes()?.try_into().ok()?),
        };
        Some(Self {
            midp,
            radi,
            nonce,
            sig,
        })
    }

    /// Whether `sig` verifies under `key` for this mesh.
    pub fn verifies(&self, mesh_id: &[u8; 32], key: &[u8; 32]) -> bool {
        let (Some(sig), Ok(pk)) = (&self.sig, PublicKey::from_bytes(key)) else {
            return false;
        };
        pk.verify(
            &signed_bytes(mesh_id, &self.nonce, self.midp, self.radi),
            sig,
        )
        .is_ok()
    }
}

/// An interval of offsets (mesh time minus the local system clock), in
/// milliseconds, both ends included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interval {
    pub lo: i64,
    pub hi: i64,
}

impl Interval {
    pub fn around(centre: i64, radius: u64) -> Self {
        let r = i64::try_from(radius).unwrap_or(i64::MAX / 4);
        Self {
            lo: centre.saturating_sub(r),
            hi: centre.saturating_add(r),
        }
    }

    /// The centre, rounded toward minus infinity.
    pub fn centre(&self) -> i64 {
        self.lo + (self.hi - self.lo).div_euclid(2)
    }

    /// Half the width, rounded up.
    pub fn half_width(&self) -> u64 {
        (self.hi - self.lo).unsigned_abs().div_ceil(2)
    }

    pub fn contains(&self, x: i64) -> bool {
        self.lo <= x && x <= self.hi
    }

    pub fn covers(&self, other: &Self) -> bool {
        self.lo <= other.lo && other.hi <= self.hi
    }

    pub fn meets(&self, other: &Self) -> bool {
        self.lo <= other.hi && other.lo <= self.hi
    }

    fn widen(&self, by: u64) -> Self {
        let by = i64::try_from(by).unwrap_or(i64::MAX / 4);
        Self {
            lo: self.lo.saturating_sub(by),
            hi: self.hi.saturating_add(by),
        }
    }
}

/// One sample's interval of offsets (§13.2): `[midp − radi − rtt/2,
/// midp + radi + rtt/2]` against the local clock at the round trip's
/// midpoint, `sent_ms` being the local clock when the request went out.
///
/// `None` when the answer lies outside every time the node can represent
/// (more than [`MAX_OFFSET_MS`] from the local clock): such a sample is
/// refused, never read as agreeing with the local clock.
pub fn sample_interval(midp: u64, radi: u32, sent_ms: u64, rtt: Duration) -> Option<Interval> {
    let rtt_ms = u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX / 4);
    let local_mid = sent_ms.saturating_add(rtt_ms / 2);
    let centre = i128::from(midp) - i128::from(local_mid);
    if centre.unsigned_abs() > MAX_OFFSET_MS as u128 {
        return None;
    }
    let centre = i64::try_from(centre).ok()?;
    Some(Interval::around(
        centre,
        u64::from(radi) + rtt_ms.div_ceil(2),
    ))
}

/// What the sources agree on (see [`agreement`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Agreement {
    /// How many sources must cover a point for it to count.
    pub count: usize,
    /// The smallest interval holding every point that many sources cover.
    pub best: Interval,
    /// Indices of the sources that meet `best`.
    pub members: Vec<usize>,
}

/// The fault-tolerant form of Marzullo's algorithm (Welch and Lynch; NTP's
/// intersection, RFC 5905 §11.2.1): the smallest interval holding every
/// point at least `k` sources cover. `None` when no point has `k`.
///
/// Unlike the one region most sources share, a source cannot split this
/// span into a tie, nor narrow it to its own: with fewer than `k` sources
/// wrong it lies within the span of the right ones, and with no more than
/// `sources.len() − k` wrong it holds every point the right ones share.
pub fn agreement(sources: &[Interval], k: usize) -> Option<Agreement> {
    if k == 0 || sources.len() < k {
        return None;
    }
    // Ends sorted by value, starts before ends at one value (closed
    // intervals: touching ones agree).
    let mut edges: Vec<(i64, i8)> = sources
        .iter()
        .flat_map(|s| [(s.lo, -1), (s.hi, 1)])
        .collect();
    edges.sort_unstable();
    let (mut lo, mut hi) = (None, None);
    let mut count = 0usize;
    for &(x, kind) in &edges {
        if kind < 0 {
            count += 1;
            if count >= k && lo.is_none() {
                lo = Some(x);
            }
        } else {
            if count >= k {
                hi = Some(x);
            }
            count -= 1;
        }
    }
    let best = Interval { lo: lo?, hi: hi? };
    let members = sources
        .iter()
        .enumerate()
        .filter(|(_, s)| s.meets(&best))
        .map(|(i, _)| i)
        .collect();
    Some(Agreement {
        count: k,
        best,
        members,
    })
}

/// How many of `n` sources must agree under §13.2 (a): at least
/// two-thirds of them (two or more, as (a) needs `n ≥ 2`). Up to `n` minus
/// that many may be wrong.
pub fn quorum(n: usize) -> usize {
    (2 * n).div_ceil(3)
}

/// How many sources must each state a margin within
/// [`SYNCED_HALF_WIDTH_MS`] for a node to be synced: two, so one answer
/// cannot make it synced, and two wide ones that overlap by a few
/// seconds cannot either (row 39).
pub const SYNCED_PRECISE_SOURCES: usize = 2;

/// The narrowest spread of `k` of `centres`: how far apart the closest
/// `k` lie, the farthest-off left out.
fn spread_of(mut centres: Vec<i64>, k: usize) -> u64 {
    centres.sort_unstable();
    centres
        .windows(k.max(1))
        .map(|w| (w[w.len() - 1] - w[0]).unsigned_abs())
        .min()
        .unwrap_or(0)
}

/// A node's clock state (§13.2, §13.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TimeState {
    Synced {
        half_width_ms: u64,
    },
    Loose {
        half_width_ms: u64,
    },
    #[default]
    Unsynced,
}

impl TimeState {
    /// The state certificate checks are made with (§13.3).
    pub fn clock_state(self) -> ClockState {
        match self {
            Self::Synced { .. } => ClockState::Synced,
            Self::Loose { half_width_ms } => ClockState::Loose { half_width_ms },
            Self::Unsynced => ClockState::Unsynced,
        }
    }

    /// The `radi` this node states in its answers (§13.2).
    pub fn radius_ms(self) -> u32 {
        match self {
            Self::Synced { half_width_ms } | Self::Loose { half_width_ms } => {
                u32::try_from(half_width_ms.max(1))
                    .unwrap_or(UNSYNCED_RADIUS_MS)
                    .min(UNSYNCED_RADIUS_MS)
            }
            Self::Unsynced => UNSYNCED_RADIUS_MS,
        }
    }
}

/// What [`decide`] finds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub state: TimeState,
    /// The interval the node may move its offset into; `None` when it
    /// must stay where it is.
    pub adopt: Option<Interval>,
    /// Sources (by index) that do not meet the interval adopted.
    pub disagreeing: Vec<usize>,
}

/// The rules of §13.2 over the sources' intervals, `own` being the node's
/// own clock as one more source: `[offset − r, offset + r]`.
///
/// (a) With `n ≥ 2` sources and `k` =
/// [`quorum`]`(n)`, the agreed interval is the span every point of which
/// at least `k` sources cover ([`agreement`]): synced when its half-width
/// is ≤ 5 s and at least [`SYNCED_PRECISE_SOURCES`] of the sources
/// meeting it each have a half-width ≤ 5 s; loose when the `k` closest centres of the sources meeting it
/// lie within an hour; either way the node may move into it. (b)
/// Otherwise it may move only into what a strict majority agrees on with
/// its own clock counted as one more source, and stays unsynced: when
/// that span holds its own clock, it stays; else it moves only into a
/// span that majority's count of sources agree on without it.
pub fn decide(sources: &[Interval], own: Interval) -> Decision {
    let n = sources.len();
    if n >= 2
        && let Some(a) = agreement(sources, quorum(n))
    {
        let hw = a.best.half_width();
        let centres: Vec<i64> = a.members.iter().map(|&i| sources[i].centre()).collect();
        let precise = a
            .members
            .iter()
            .filter(|&&i| sources[i].half_width() <= SYNCED_HALF_WIDTH_MS)
            .count();
        let state = if hw <= SYNCED_HALF_WIDTH_MS && precise >= SYNCED_PRECISE_SOURCES {
            Some(TimeState::Synced { half_width_ms: hw })
        } else if spread_of(centres, a.count) <= LOOSE_SPREAD_MS {
            Some(TimeState::Loose { half_width_ms: hw })
        } else {
            None
        };
        if let Some(state) = state {
            return Decision {
                state,
                adopt: Some(a.best),
                disagreeing: disagreeing(sources, &a.best),
            };
        }
    }
    // A strict majority of the n + 1 with its own clock.
    let majority = (n + 2).div_ceil(2);
    let mut all = sources.to_vec();
    all.push(own);
    let adopt = match agreement(&all, majority) {
        // Its own clock is in what the majority agrees on: stay.
        Some(b) if n >= 1 && b.best.contains(own.centre()) => Some(b.best),
        // Moving needs that many sources without its own clock, never
        // fewer than two: §13.2 never moves a node toward an offset only
        // one source supports (row 39).
        Some(_) if n >= 1 => agreement(sources, majority).map(|s| s.best),
        _ => None,
    };
    Decision {
        state: TimeState::Unsynced,
        adopt,
        disagreeing: adopt.map_or_else(Vec::new, |b| disagreeing(sources, &b)),
    }
}

fn disagreeing(sources: &[Interval], agreed: &Interval) -> Vec<usize> {
    sources
        .iter()
        .enumerate()
        .filter(|(_, s)| !s.meets(agreed))
        .map(|(i, _)| i)
        .collect()
}

/// Two signed answers from one node that cannot both be true, given its
/// own stated radii and the time between them (§13.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LyingClock {
    pub node: NodeId,
    pub first: TimeResponse,
    pub second: TimeResponse,
    /// Milliseconds that passed here between the two.
    pub elapsed_ms: u64,
}

/// Why a sample was not used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SampleError {
    /// The answer does not echo the nonce asked with.
    Nonce,
    /// No key known for the node, or the signature does not verify.
    Signature,
    /// The time lies outside any the node can represent, or the radius
    /// claims more than an hour.
    Range,
}

impl fmt::Display for SampleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Nonce => "time answer for another nonce",
            Self::Signature => "time answer not signed by the node",
            Self::Range => "time answer out of range",
        })
    }
}

impl std::error::Error for SampleError {}

/// One neighbour's newest sample, as the node sees it now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceView {
    pub node: NodeId,
    /// Its interval of offsets, widened for its age.
    pub interval: Interval,
    pub age: Duration,
}

/// The node's view of mesh time, for operators and tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TimeReport {
    pub state: TimeState,
    /// The offset the agreement gave, as adopted, before any
    /// slewing; `None` until the node has adopted one.
    pub offset_ms: Option<i64>,
    /// The offset applied now (moving toward `offset_ms` by slewing).
    pub applied_ms: i64,
    pub sources: Vec<SourceView>,
    /// Neighbours whose clocks disagree with the time agreed on: a node
    /// whose clock runs off shows here on its neighbours.
    pub disagreeing: BTreeSet<NodeId>,
    pub lying: Vec<LyingClock>,
    pub samples: u64,
    pub refused_samples: u64,
}

/// Finds a neighbour's identity keys, to check its answers.
pub type KeyLookup = Arc<dyn Fn(&NodeId) -> Vec<[u8; 32]> + Send + Sync>;

struct Source {
    interval: Interval,
    at: Instant,
    response: TimeResponse,
    rtt_ms: u64,
}

#[derive(Default)]
struct State {
    sources: HashMap<NodeId, Source>,
    time: TimeState,
    offset: Option<i64>,
    applied: i64,
    applied_at: Option<Instant>,
    /// The one step at start has been used (§13.2: after it, slew).
    stepped: bool,
    /// The interval last agreed on, while synced or loose.
    agreed: Option<Interval>,
    disagreeing: BTreeSet<NodeId>,
    lying: VecDeque<LyingClock>,
    samples: u64,
    refused: u64,
    /// When the sources were last looked at; `None` before the first.
    decided_at: Option<Instant>,
    /// A decision found the node synced or loose, or moved it (row 48).
    settled: bool,
    /// An offset adopted or confirmed by a decision, for the offset file:
    /// written if it changed or the file's reading is due again
    /// ([`KEEP_REFRESH_MS`]).
    unsaved: Option<i64>,
}

impl State {
    /// The offset in force at `now`, slewed toward the adopted one.
    fn applied_at(&mut self, now: Instant) -> i64 {
        let Some(target) = self.offset else {
            return self.applied;
        };
        let Some(from) = self.applied_at else {
            // The slew starts now.
            self.applied_at = Some(now);
            return self.applied;
        };
        let since = now.saturating_duration_since(from);
        let step = u64::try_from(since.as_millis() * u128::from(SLEW_MS_PER_MINUTE) / 60_000)
            .unwrap_or(u64::MAX / 4);
        let gap = target.saturating_sub(self.applied);
        if gap.unsigned_abs() <= step {
            self.applied = target;
            self.applied_at = Some(now);
        } else if step > 0 {
            self.applied += i64::try_from(step).unwrap_or(i64::MAX / 4) * gap.signum();
            // Only the time the whole milliseconds moved took is used up,
            // so frequent reads lose nothing to rounding.
            let used = Duration::from_millis(step * 60_000 / SLEW_MS_PER_MINUTE);
            self.applied_at = Some(from + used);
        }
        self.applied
    }

    /// The `radi` to state with `applied` in force: wide enough to hold
    /// the whole interval agreed on, so a node still slewing toward it,
    /// or kept near its edge, never states an interval that leaves the
    /// agreed time out.
    fn radius_ms(&self, applied: i64) -> u32 {
        match self.reach(applied) {
            None => UNSYNCED_RADIUS_MS,
            Some(reach) => u32::try_from(reach)
                .unwrap_or(UNSYNCED_RADIUS_MS)
                .max(self.time.radius_ms())
                .min(UNSYNCED_RADIUS_MS),
        }
    }

    /// How far the time in force may be from the time agreed on: from the
    /// applied offset to the farther end of the agreed interval. `None`
    /// while unsynced.
    fn reach(&self, applied: i64) -> Option<u64> {
        match (self.time, self.agreed) {
            (TimeState::Unsynced, _) | (_, None) => None,
            (_, Some(a)) => Some(
                applied
                    .saturating_sub(a.lo)
                    .unsigned_abs()
                    .max(a.hi.saturating_sub(applied).unsigned_abs()),
            ),
        }
    }

    /// The state the time in force has (§13.3): while a slew has not yet
    /// caught up with the agreed time, the correction still to come
    /// widens it, so certificates are not judged as if it were done.
    fn effective(&self, applied: i64) -> TimeState {
        match (self.time, self.reach(applied)) {
            (TimeState::Synced { .. }, Some(r)) if r <= SYNCED_HALF_WIDTH_MS => {
                TimeState::Synced { half_width_ms: r }
            }
            (TimeState::Unsynced, _) | (_, None) => TimeState::Unsynced,
            (_, Some(r)) => TimeState::Loose { half_width_ms: r },
        }
    }

    fn live_sources(&self, now: Instant) -> Vec<(NodeId, Interval, Duration)> {
        let mut v: Vec<_> = self
            .sources
            .iter()
            .filter_map(|(id, s)| {
                let age = now.saturating_duration_since(s.at);
                (age <= SAMPLE_MAX_AGE).then(|| {
                    let drift =
                        u64::try_from(age.as_millis()).unwrap_or(u64::MAX / 4) / DRIFT_DIVISOR;
                    (*id, s.interval.widen(drift), age)
                })
            })
            .collect();
        v.sort_by_key(|(id, _, _)| *id);
        v
    }

    /// Looks at the sources again when the last look is older than
    /// [`REDECIDE_AFTER`]: samples age out and widen as time passes.
    fn fresh(&mut self, now: Instant, node: &str) {
        if self
            .decided_at
            .is_some_and(|d| now.saturating_duration_since(d) >= REDECIDE_AFTER)
        {
            self.decide(now, node);
        }
    }

    /// Applies §13.2's rules to the sources held at `now`.
    fn decide(&mut self, now: Instant, node: &str) {
        self.decided_at = Some(now);
        let applied = self.applied_at(now);
        let live = self.live_sources(now);
        let intervals: Vec<Interval> = live.iter().map(|(_, i, _)| *i).collect();
        let own = Interval::around(applied, u64::from(self.radius_ms(applied)));
        let d = decide(&intervals, own);
        let was = self.time;
        self.time = d.state;
        let disagreeing: BTreeSet<NodeId> = d.disagreeing.iter().map(|&i| live[i].0).collect();
        for id in disagreeing.difference(&self.disagreeing) {
            let iv = live.iter().find(|(n, _, _)| n == id).map(|(_, i, _)| *i);
            tracing::warn!(
                %node,
                peer = %id,
                offset_ms = iv.map_or(0, |i| i.centre().saturating_sub(applied)),
                "a neighbour's clock disagrees with mesh time"
            );
        }
        self.disagreeing = disagreeing;
        if was != self.time {
            tracing::info!(%node, state = ?self.time, "mesh time state");
        }
        self.agreed = match d.state {
            TimeState::Unsynced => None,
            _ => d.adopt,
        };
        let Some(agreed) = d.adopt else {
            return;
        };
        // Already inside what the sources agree on: stay, so honest nodes
        // do not chase each other's round-trip noise.
        let target = if agreed.contains(applied) {
            applied
        } else {
            agreed.centre()
        };
        // Kept even when unchanged: the file's system-clock reading must
        // stay recent for the set-back check at the next start.
        self.unsaved = Some(target);
        self.offset = Some(target);
        if !self.stepped && was == TimeState::Unsynced && target != applied {
            tracing::info!(%node, from = applied, to = target, "stepping to mesh time");
            self.applied = target;
        }
        // A slew toward the new target counts from now.
        self.applied_at = Some(now);
        // Only the first adoption after start may step: one that moves the
        // node or finds it synced or loose. Staying put under (b) spends
        // nothing, so a node that first meets one nearby neighbour can
        // still step when the mesh is found far off.
        if target != applied || d.state != TimeState::Unsynced {
            self.stepped = true;
            // Row 48: settled with it. Not by a stay under (b): one source
            // agreeing with a wrong clock (a liar, or a node with the same
            // fault) would settle it there, and the step a later decision
            // takes back could not bring its HLC with it.
            if !self.settled {
                tracing::info!(%node, state = ?self.time, "mesh time settled");
                self.settled = true;
            }
        }
    }
}

/// A node's mesh time: a [`Clock`] that reads the system clock plus the
/// mesh offset, and keeps the samples that set it.
///
/// Give it to the node in [`crate::NodeConfig::mesh_time`]: the node then
/// answers TimeSample with signed answers, samples every neighbour, and
/// dates everything by it. Give the same one to whatever else of the node
/// needs the time (its mail service, its authenticator's clock).
pub struct MeshTime {
    base: Arc<dyn Clock>,
    name: OnceLock<String>,
    signer: OnceLock<(SigningKey, [u8; 32])>,
    keys: OnceLock<([u8; 32], KeyLookup)>,
    state: Mutex<State>,
    /// When this time began: the start of the node (row 48).
    started: Instant,
    /// `time_settle_wait`, in milliseconds.
    settle_wait_ms: AtomicU64,
    /// The wait ran out before a decision; logged once.
    waited_out: AtomicBool,
    /// Settled, by a decision or the wait: it stays so, and is read
    /// without the lock.
    done: AtomicBool,
    /// Where the adopted offset is kept ([`Self::keep_in`]).
    offset_file: OnceLock<PathBuf>,
    /// Held while the offset file is written, so writes do not interleave;
    /// with what the file holds: the offset and the system clock's reading
    /// it was written with (or found with, by [`Self::keep_in`]).
    saving: Mutex<Option<(i64, u64)>>,
}

/// The state, locked. An offset adopted while it is held is written to
/// the offset file once the lock is let go, so no read of the clock waits
/// on the disk.
struct Locked<'a> {
    st: Option<MutexGuard<'a, State>>,
    owner: &'a MeshTime,
}

impl Deref for Locked<'_> {
    type Target = State;
    fn deref(&self) -> &State {
        self.st.as_ref().expect("held until dropped")
    }
}

impl DerefMut for Locked<'_> {
    fn deref_mut(&mut self) -> &mut State {
        self.st.as_mut().expect("held until dropped")
    }
}

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        let unsaved = self.st.as_mut().and_then(|s| s.unsaved.take());
        drop(self.st.take());
        if unsaved.is_some() {
            self.owner.save_offset(false);
        }
    }
}

impl fmt::Debug for MeshTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeshTime")
            .field("report", &self.report())
            .finish_non_exhaustive()
    }
}

impl MeshTime {
    /// Mesh time over the system clock `base`, offset 0 and unsynced,
    /// not settled; it settles by itself after
    /// [`crate::NodeParams::time_settle_wait`]'s default unless
    /// [`Self::set_settle_wait`] says otherwise.
    pub fn new(base: Arc<dyn Clock>) -> Self {
        let wait = crate::NodeParams::default().time_settle_wait;
        Self {
            base,
            name: OnceLock::new(),
            signer: OnceLock::new(),
            keys: OnceLock::new(),
            state: Mutex::new(State::default()),
            started: Instant::now(),
            settle_wait_ms: AtomicU64::new(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX)),
            waited_out: AtomicBool::new(false),
            done: AtomicBool::new(false),
            offset_file: OnceLock::new(),
            saving: Mutex::new(None),
        }
    }

    /// How long after its start this time settles with no decision
    /// ([`crate::NodeParams::time_settle_wait`]).
    pub fn set_settle_wait(&self, wait: Duration) {
        self.settle_wait_ms.store(
            u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
            Ordering::SeqCst,
        );
    }

    /// Keeps the offset this time adopts in `path`, and starts from the one
    /// kept there, if any (design v1.4 row 48): still unsynced and not
    /// settled, its one step at start unspent, but dating by the mesh time
    /// it last had rather than by a system clock it knew to be off. Call
    /// once, before anything is dated by this time. A file that cannot be
    /// read is left aside: it is a starting point, not a floor (the HLC's
    /// own file is that, §13.1). So is an offset kept when the system clock
    /// read later than it does now: the clock was set back since, most
    /// likely put right, and the offset that made up for it would now put
    /// the node off by as much. That reading is the system clock's when
    /// the node last ran with the offset (written again while decisions
    /// confirm it, and at a clean stop, [`Self::keep_now`]), not when the
    /// offset was first adopted.
    pub fn keep_in(&self, path: &Path) {
        if self.offset_file.set(path.to_path_buf()).is_err() {
            return;
        }
        let kept = match std::fs::read(path) {
            Ok(b) => <[u8; 16]>::try_from(b.as_slice()).ok().and_then(|b| {
                let (o, at) = b.split_at(8);
                let offset = i64::from_be_bytes(o.try_into().ok()?);
                let at = u64::from_be_bytes(at.try_into().ok()?);
                (offset.unsigned_abs() <= MAX_OFFSET_MS.unsigned_abs()).then_some((offset, at))
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Err(e) => {
                tracing::warn!(node = %self.name(), "kept mesh offset unreadable: {e}");
                return;
            }
        };
        let Some((offset, at)) = kept else {
            tracing::warn!(node = %self.name(), "kept mesh offset damaged; starting from 0");
            return;
        };
        if self.base.now_ms() < at {
            tracing::warn!(
                node = %self.name(),
                "the system clock was set back since the mesh offset was kept; starting from 0"
            );
            return;
        }
        let taken = {
            let mut st = self.lock();
            let first = st.decided_at.is_none();
            if first {
                st.applied = offset;
            }
            first
        };
        if taken {
            // What the file holds, for the writes to come; taken after the
            // state's lock is let go (the order is `saving`, then `state`).
            self.saving
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_or_insert((offset, at));
        }
    }

    /// Writes the offset in force to the offset file with the system
    /// clock's reading now, so the next start can tell whether the clock
    /// was set back while the node was stopped (row 48). Call at a clean
    /// stop; [`crate::NodeHandle::shutdown`] does. Writes nothing when no
    /// offset was adopted or kept.
    pub fn keep_now(&self) {
        self.save_offset(true);
    }

    /// Writes the offset adopted now to the offset file so that a crash
    /// leaves the old value or the new one: unless `always`, only if it
    /// changed or the file's reading is [`KEEP_REFRESH_MS`] old. Called
    /// with the state's lock released; writes take turns, and each writes
    /// the latest offset, so an older one never lands last.
    fn save_offset(&self, always: bool) {
        let Some(path) = self.offset_file.get() else {
            return;
        };
        let mut saved = self.saving.lock().unwrap_or_else(|e| e.into_inner());
        let adopted = self.state.lock().unwrap_or_else(|e| e.into_inner()).offset;
        // Before any decision, the offset kept from the last run, if one
        // was taken up.
        let Some(offset) = adopted.or(saved.map(|(o, _)| o)) else {
            return;
        };
        // With the system clock's reading, so a start can tell the clock
        // was set back since.
        let at = self.base.now_ms();
        if !always && saved.is_some_and(|(o, a)| o == offset && at.abs_diff(a) < KEEP_REFRESH_MS) {
            return;
        }
        let write = || -> io::Result<()> {
            let tmp = path.with_extension("tmp");
            {
                let mut f = std::fs::File::create(&tmp)?;
                f.write_all(&offset.to_be_bytes())?;
                f.write_all(&at.to_be_bytes())?;
                f.sync_all()?;
            }
            std::fs::rename(&tmp, path)?;
            // The rename itself, past a power loss, where the platform
            // lets a directory be synced (not every one does, Windows
            // among them); the rename is still atomic without it.
            if let Some(dir) = path.parent()
                && let Ok(d) = std::fs::File::open(dir)
            {
                let _ = d.sync_all();
            }
            Ok(())
        };
        match write() {
            Ok(()) => *saved = Some((offset, at)),
            Err(e) => tracing::warn!(node = %self.name(), "cannot keep the mesh offset: {e}"),
        }
    }

    /// Whether this time may date what the node signs, sends or files
    /// (design v1.4 row 48): a decision has let it keep or move its offset,
    /// or the settle wait has passed since start.
    pub fn settled(&self) -> bool {
        self.settled_at(Instant::now())
    }

    fn settled_at(&self, now: Instant) -> bool {
        if self.done.load(Ordering::SeqCst) {
            return true;
        }
        let mut st = self.lock();
        st.fresh(now, self.name());
        if st.settled {
            self.done.store(true, Ordering::SeqCst);
            return true;
        }
        drop(st);
        let wait = Duration::from_millis(self.settle_wait_ms.load(Ordering::SeqCst));
        let out = now.saturating_duration_since(self.started) >= wait;
        if out {
            self.done.store(true, Ordering::SeqCst);
            if !self.waited_out.swap(true, Ordering::SeqCst) && !wait.is_zero() {
                tracing::warn!(
                    node = %self.name(),
                    "mesh time not settled after {wait:?}: dating by this node's own clock"
                );
            }
        }
        out
    }

    /// Signs answers with the node's identity key for `mesh_id`. Set once;
    /// a second call is ignored.
    pub fn set_signer(&self, key: SigningKey, mesh_id: [u8; 32]) {
        let _ = self.signer.set((key, mesh_id));
    }

    /// Checks answers, signed for mesh `mesh_id`, against the keys `keys`
    /// finds for each neighbour: with it set, an answer that no key
    /// verifies is not used. Set once.
    pub fn set_keys(&self, mesh_id: [u8; 32], keys: KeyLookup) {
        let _ = self.keys.set((mesh_id, keys));
    }

    /// The name logs show. Set once.
    pub fn set_name(&self, name: &str) {
        let _ = self.name.set(name.to_owned());
    }

    fn name(&self) -> &str {
        self.name.get().map_or("", String::as_str)
    }

    fn lock(&self) -> Locked<'_> {
        Locked {
            st: Some(self.state.lock().unwrap_or_else(|e| e.into_inner())),
            owner: self,
        }
    }

    /// The system clock, without the offset: samples are measured on it.
    pub fn system_ms(&self) -> u64 {
        self.base.now_ms()
    }

    /// This time as the clock an `AlliedAuthenticator` and a
    /// [`crate::NodeTrust`] judge certificates by: mesh time and its
    /// state (§13.3). Give both the same one, so a session is never
    /// closed for what the handshake did not enforce.
    pub fn admission_clock(self: &Arc<Self>) -> mm_admission::net::Clock {
        let time = self.clone();
        Arc::new(move || time.now_and_state())
    }

    /// The time in force and its state, read together.
    pub fn now_and_state(&self) -> (u64, ClockState) {
        self.now_and_state_at(Instant::now())
    }

    fn now_and_state_at(&self, now: Instant) -> (u64, ClockState) {
        let mut st = self.lock();
        st.fresh(now, self.name());
        let applied = st.applied_at(now);
        (
            self.base.now_ms().saturating_add_signed(applied),
            st.effective(applied).clock_state(),
        )
    }

    /// The state certificate checks use now (§13.3).
    /// While a slew is catching up, the correction still to come widens
    /// it (loose until it is within 5 s).
    pub fn clock_state(&self) -> ClockState {
        self.now_and_state().1
    }

    pub fn time_state(&self) -> TimeState {
        let mut st = self.lock();
        st.fresh(Instant::now(), self.name());
        st.time
    }

    /// The answer to a TimeSample with `nonce`.
    pub fn respond(&self, nonce: [u8; NONCE_LEN]) -> TimeResponse {
        // Time and radius under one lock: a step between them would sign
        // an old time with a new radius.
        let (midp, radi) = {
            let now = Instant::now();
            let mut st = self.lock();
            st.fresh(now, self.name());
            let applied = st.applied_at(now);
            (
                self.base.now_ms().saturating_add_signed(applied),
                st.radius_ms(applied),
            )
        };
        let sig = self
            .signer
            .get()
            .map(|(key, mesh)| key.sign_bytes(&signed_bytes(mesh, &nonce, midp, radi)));
        TimeResponse {
            midp,
            radi,
            nonce,
            sig,
        }
    }

    /// Takes a sample of `node`: `response` came back for `nonce`, asked
    /// when the system clock read `sent_ms`, after `rtt`.
    pub fn add_sample(
        &self,
        node: NodeId,
        nonce: &[u8; NONCE_LEN],
        response: TimeResponse,
        sent_ms: u64,
        rtt: Duration,
    ) -> Result<TimeState, SampleError> {
        self.add_sample_at(node, nonce, response, sent_ms, rtt, Instant::now())
    }

    fn add_sample_at(
        &self,
        node: NodeId,
        nonce: &[u8; NONCE_LEN],
        response: TimeResponse,
        sent_ms: u64,
        rtt: Duration,
        now: Instant,
    ) -> Result<TimeState, SampleError> {
        let checked = self.check(&node, nonce, &response);
        let mut st = self.lock();
        if let Err(e) = checked {
            st.refused += 1;
            return Err(e);
        }
        // No honest node states more than an hour (§13.2: unsynced is
        // 3,600,000); a wider claim could only cover everything.
        let interval = (response.radi <= UNSYNCED_RADIUS_MS)
            .then(|| sample_interval(response.midp, response.radi, sent_ms, rtt))
            .flatten();
        let Some(interval) = interval else {
            st.refused += 1;
            return Err(SampleError::Range);
        };
        st.samples += 1;
        let rtt_ms = u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX / 4);
        let source = Source {
            interval,
            at: now,
            response,
            rtt_ms,
        };
        if let Some(prev) = st.sources.get(&node)
            && let Some(lie) = contradiction(node, prev, &source)
        {
            tracing::warn!(
                node = %self.name(),
                peer = %node,
                first = lie.first.midp,
                second = lie.second.midp,
                "a neighbour's clock lied: two signed times that cannot both be true"
            );
            if st.lying.len() == MAX_LYING {
                st.lying.pop_front();
            }
            st.lying.push_back(lie);
        }
        st.sources.insert(node, source);
        st.decide(now, self.name());
        Ok(st.time)
    }

    /// The nonce and, with keys set, the signature. Outside the state
    /// lock: finding keys may read the trust store, whose clock is this.
    fn check(
        &self,
        node: &NodeId,
        nonce: &[u8; NONCE_LEN],
        r: &TimeResponse,
    ) -> Result<(), SampleError> {
        if &r.nonce != nonce {
            return Err(SampleError::Nonce);
        }
        let Some((mesh, keys)) = self.keys.get() else {
            return Ok(());
        };
        if keys(node).iter().any(|k| r.verifies(mesh, k)) {
            Ok(())
        } else {
            Err(SampleError::Signature)
        }
    }

    /// Looks at the sources again, as time passes and samples age out.
    pub fn refresh(&self) {
        let mut st = self.lock();
        st.decide(Instant::now(), self.name());
    }

    /// The adopted offset, before slewing; `None` until one is adopted.
    pub fn offset_ms(&self) -> Option<i64> {
        self.lock().offset
    }

    pub fn report(&self) -> TimeReport {
        let now = Instant::now();
        let mut st = self.lock();
        st.fresh(now, self.name());
        let applied_ms = st.applied_at(now);
        TimeReport {
            state: st.time,
            offset_ms: st.offset,
            applied_ms,
            sources: st
                .live_sources(now)
                .into_iter()
                .map(|(node, interval, age)| SourceView {
                    node,
                    interval,
                    age,
                })
                .collect(),
            disagreeing: st.disagreeing.clone(),
            lying: st.lying.iter().cloned().collect(),
            samples: st.samples,
            refused_samples: st.refused,
        }
    }

    fn now_at(&self, now: Instant) -> u64 {
        let offset = self.lock().applied_at(now);
        self.base.now_ms().saturating_add_signed(offset)
    }
}

impl Clock for MeshTime {
    /// `pt` (§13.1): the system clock plus the mesh offset in force.
    fn now_ms(&self) -> u64 {
        self.now_at(Instant::now())
    }

    fn settled(&self) -> bool {
        MeshTime::settled(self)
    }
}

/// An answer from a node with no [`MeshTime`]: its clock, unsigned and
/// unsynced.
pub fn plain_response(clock: &dyn Clock, nonce: [u8; NONCE_LEN]) -> TimeResponse {
    TimeResponse {
        midp: clock.now_ms(),
        radi: UNSYNCED_RADIUS_MS,
        nonce,
        sig: None,
    }
}

/// Two answers whose intervals, carried across the time between them,
/// do not meet (§13.4). The time between is measured here, allowing the
/// round trips and the slew below (which far exceeds 100 ppm of drift).
/// `at` is when an answer came back; the neighbour read its clock at some
/// point of the round trip before, so each answer may be up to its whole
/// round trip older than `at`.
///
/// An honest node moves its time by slewing, up to 0.5 s a minute, so
/// that much of the time between them is allowed too; and an answer
/// stating an hour or more (unsynced, or loose at the cap) is compared
/// with nothing, since a node steps once, by any amount, out of that
/// state.
fn contradiction(node: NodeId, first: &Source, second: &Source) -> Option<LyingClock> {
    if first.response.radi >= UNSYNCED_RADIUS_MS || second.response.radi >= UNSYNCED_RADIUS_MS {
        return None;
    }
    let elapsed = second.at.saturating_duration_since(first.at);
    let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX / 4);
    let moved = i128::from(second.response.midp) - i128::from(first.response.midp);
    let gap = (moved - i128::from(elapsed_ms)).unsigned_abs();
    let allowed = u128::from(first.response.radi)
        + u128::from(second.response.radi)
        + u128::from(first.rtt_ms)
        + u128::from(second.rtt_ms)
        + u128::from(
            elapsed_ms
                .saturating_mul(SLEW_MS_PER_MINUTE)
                .div_ceil(60_000),
        )
        + 1;
    (gap > allowed).then(|| LyingClock {
        node,
        first: first.response.clone(),
        second: second.response.clone(),
        elapsed_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const HOUR: i64 = 3_600_000;
    const DAY: i64 = 24 * HOUR;
    const T0: u64 = 1_800_000_000_000;

    #[derive(Debug)]
    struct FixedClock(AtomicU64);

    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    fn unsynced_at(centre: i64) -> Interval {
        Interval::around(centre, UNSYNCED_RADIUS_MS.into())
    }

    fn node(n: u8) -> NodeId {
        NodeId::for_test_name(&format!("n{n}"))
    }

    #[test]
    fn the_agreement_is_the_span_a_quorum_covers() {
        let a = agreement(
            &[
                Interval { lo: 8, hi: 12 },
                Interval { lo: 11, hi: 13 },
                Interval { lo: 10, hi: 12 },
            ],
            3,
        )
        .unwrap();
        assert_eq!(a.best, Interval { lo: 11, hi: 12 });
        assert_eq!(a.members, vec![0, 1, 2]);
        // Marzullo's own example: 8–12, 11–13, 14–15 → 11–12 by two; the
        // third meets nothing.
        let a = agreement(
            &[
                Interval { lo: 8, hi: 12 },
                Interval { lo: 11, hi: 13 },
                Interval { lo: 14, hi: 15 },
            ],
            2,
        )
        .unwrap();
        assert_eq!(
            (a.best, a.members),
            (Interval { lo: 11, hi: 12 }, vec![0, 1])
        );
        // Two regions of two: no tie, one span holding both.
        let a = agreement(
            &[
                Interval { lo: 0, hi: 10 },
                Interval { lo: 2, hi: 3 },
                Interval { lo: 7, hi: 8 },
            ],
            2,
        )
        .unwrap();
        assert_eq!(a.best, Interval { lo: 2, hi: 8 });
        // Touching intervals agree.
        let a = agreement(&[Interval { lo: 0, hi: 5 }, Interval { lo: 5, hi: 9 }], 2).unwrap();
        assert_eq!(a.best, Interval { lo: 5, hi: 5 });
        // Two apart: nothing.
        assert!(agreement(&[Interval { lo: 0, hi: 1 }, Interval { lo: 5, hi: 9 }], 2).is_none());
        assert!(agreement(&[], 1).is_none());
        assert_eq!((quorum(2), quorum(3), quorum(4), quorum(6)), (2, 2, 3, 4));
    }

    /// Design §13.2's example: three unsynced nodes, N3 a day ahead.
    #[test]
    fn the_designs_three_node_example() {
        let own = unsynced_at(0);
        // N3 sees N1 and N2 agree at about −1 day: two of two, loose.
        let d = decide(&[unsynced_at(-DAY + 40), unsynced_at(-DAY - 25)], own);
        assert!(matches!(d.state, TimeState::Loose { .. }), "{d:?}");
        let to = d.adopt.unwrap();
        assert!((to.centre() + DAY).abs() < 1_000, "{to:?}");
        // N1 sees N2 at about 0 and N3 a day ahead: no two agree under (a),
        // but its own clock and N2 are two of three under (b). It keeps 0.
        let d = decide(&[unsynced_at(30), unsynced_at(DAY)], own);
        assert_eq!(d.state, TimeState::Unsynced);
        assert!(d.adopt.unwrap().contains(0));
        assert_eq!(d.disagreeing, vec![1], "N3 should show as disagreeing");
        // Two nodes, one a day off: neither moves.
        let d = decide(&[unsynced_at(DAY)], own);
        assert_eq!((d.state, d.adopt), (TimeState::Unsynced, None));
        let d = decide(&[unsynced_at(-DAY)], own);
        assert_eq!(d.adopt, None);
    }

    #[test]
    fn synced_needs_two_thirds_and_a_narrow_interval() {
        let own = unsynced_at(0);
        let narrow = |c: i64| Interval::around(c, 2_000);
        let d = decide(&[narrow(100), narrow(-200), narrow(50)], own);
        assert!(matches!(d.state, TimeState::Synced { .. }), "{d:?}");
        // Two of three is two-thirds.
        let d = decide(&[narrow(100), narrow(-200), narrow(DAY)], own);
        assert!(matches!(d.state, TimeState::Synced { .. }), "{d:?}");
        assert_eq!(d.disagreeing, vec![2]);
        // Two of four is not: (b) then, own clock and the two make three
        // of five.
        let d = decide(&[narrow(100), narrow(-200), narrow(DAY), narrow(-DAY)], own);
        assert_eq!(d.state, TimeState::Unsynced);
        assert!(d.adopt.is_some());
        // One source alone never syncs, nor moves a clock that disagrees.
        let d = decide(&[narrow(HOUR * 3)], Interval::around(0, 2_000));
        assert_eq!((d.state, d.adopt), (TimeState::Unsynced, None));
        // Sources two hours apart, widened by slow round trips: they
        // overlap, but do not agree within an hour, so not loose; (b)
        // still lets the node keep its clock.
        let wide = |c: i64| Interval::around(c, 3 * HOUR as u64);
        let d = decide(&[wide(0), wide(2 * HOUR)], own);
        assert_eq!(d.state, TimeState::Unsynced);
        assert!(d.adopt.unwrap().contains(0));
    }

    #[test]
    fn a_sample_interval_counts_half_the_round_trip() {
        let iv = sample_interval(T0 + 1_000, 10, T0, Duration::from_millis(400)).unwrap();
        // Local midpoint T0 + 200: the node is 800 ms ahead, ± 10 + 200.
        assert_eq!(iv, Interval { lo: 590, hi: 1_010 });
        let iv = sample_interval(T0, 0, T0 + DAY as u64, Duration::from_millis(1)).unwrap();
        // Out of any range: refused, never read as offset 0.
        assert_eq!(sample_interval(u64::MAX, 0, T0, Duration::ZERO), None);
        let far = T0 + 2 * MAX_OFFSET_MS as u64;
        assert_eq!(sample_interval(far, 0, T0, Duration::ZERO), None);
        assert_eq!(iv.centre(), -DAY);
    }

    fn signed(mt: &MeshTime, nonce: [u8; NONCE_LEN]) -> TimeResponse {
        mt.respond(nonce)
    }

    fn clock(at: u64) -> Arc<FixedClock> {
        Arc::new(FixedClock(AtomicU64::new(at)))
    }

    /// A node a day ahead finds its offset from two others, steps to it
    /// once, states loose time, and slews after.
    #[test]
    fn a_node_a_day_ahead_steps_once_then_slews() {
        let t = Instant::now();
        let n3 = MeshTime::new(clock(T0 + DAY as u64));
        let peers: Vec<MeshTime> = (0..2).map(|_| MeshTime::new(clock(T0))).collect();
        assert_eq!(n3.clock_state(), ClockState::Unsynced);
        let rtt = Duration::from_millis(80);
        for (i, p) in peers.iter().enumerate() {
            let nonce = [i as u8; NONCE_LEN];
            n3.add_sample_at(
                node(i as u8),
                &nonce,
                signed(p, nonce),
                T0 + DAY as u64,
                rtt,
                t,
            )
            .unwrap();
        }
        let r = n3.report();
        assert!(matches!(r.state, TimeState::Loose { .. }), "{r:?}");
        let off = r.offset_ms.unwrap();
        assert!((off + DAY).abs() <= 100, "offset {off}");
        assert_eq!(n3.now_at(t), (T0 as i64 + DAY + off) as u64, "stepped");
        assert!(n3.now_at(t).abs_diff(T0) <= 100);
        // A later move slews: 0.5 s per minute.
        {
            let mut st = n3.lock();
            st.offset = Some(off + 10_000);
        }
        let later = t + Duration::from_secs(60);
        assert_eq!(n3.lock().applied_at(later), off + 500);
        let much_later = t + Duration::from_secs(60 * 60);
        assert_eq!(n3.lock().applied_at(much_later), off + 10_000);
    }

    /// Design v1.4 row 48: a node a day ahead is not settled by one
    /// neighbour that disagrees with it, nor by time short of the wait;
    /// the second neighbour's agreement settles it, already stepped, so
    /// the first time it dates anything by is the mesh's.
    #[test]
    fn a_node_a_day_ahead_settles_only_on_a_decision() {
        let t = Instant::now();
        let n3 = MeshTime::new(clock(T0 + DAY as u64));
        let peers: Vec<MeshTime> = (0..2).map(|_| MeshTime::new(clock(T0))).collect();
        assert!(!n3.settled_at(t), "settled before any sample");
        let rtt = Duration::from_millis(80);
        let sample = |i: usize| {
            let nonce = [i as u8; NONCE_LEN];
            n3.add_sample_at(
                node(i as u8),
                &nonce,
                signed(&peers[i], nonce),
                T0 + DAY as u64,
                rtt,
                t,
            )
            .unwrap()
        };
        sample(0);
        assert!(!n3.settled_at(t), "one neighbour a day off settled it");
        assert!(n3.now_at(t).abs_diff(T0 + DAY as u64) <= 100, "moved");
        sample(1);
        assert!(n3.settled_at(t));
        assert!(n3.now_at(t).abs_diff(T0) <= 100, "settled before stepping");
        // One neighbour that agrees is no settling: rule (b) keeps the
        // node where it is, but that neighbour may share its fault. Here a
        // liar a day ahead answers first; the node stays put, unsettled,
        // with its step unspent, and the two honest answers step it back.
        let n3 = MeshTime::new(clock(T0 + DAY as u64));
        let liar = MeshTime::new(clock(T0 + DAY as u64));
        let ask = |i: u8, from: &MeshTime| {
            let nonce = [i; NONCE_LEN];
            n3.add_sample_at(
                node(i),
                &nonce,
                signed(from, nonce),
                T0 + DAY as u64,
                rtt,
                t,
            )
            .unwrap()
        };
        ask(5, &liar);
        assert!(!n3.settled_at(t), "one agreeing liar settled it");
        assert_eq!(n3.now_at(t), T0 + DAY as u64);
        ask(0, &peers[0]);
        assert!(!n3.settled_at(t), "a liar and an honest node, at odds");
        ask(1, &peers[1]);
        assert!(n3.settled_at(t));
        assert!(n3.now_at(t).abs_diff(T0) <= 100, "not stepped back");
        // So an honest node with one agreeing neighbour waits for a second,
        // or for the wait.
        let n1 = MeshTime::new(clock(T0));
        let nonce = [9; NONCE_LEN];
        n1.add_sample_at(node(2), &nonce, signed(&peers[0], nonce), T0, rtt, t)
            .unwrap();
        assert!(!n1.settled_at(t));
        let nonce = [10; NONCE_LEN];
        n1.add_sample_at(node(3), &nonce, signed(&peers[1], nonce), T0, rtt, t)
            .unwrap();
        assert!(n1.settled_at(t));
        assert_eq!(n1.now_at(t), T0);
    }

    /// With no decision, the wait settles it: on its own a node can only go
    /// by its own clock. A zero wait is settled from the start.
    #[test]
    fn the_wait_settles_a_node_nobody_answers() {
        let n = MeshTime::new(clock(T0));
        n.set_settle_wait(Duration::from_secs(120));
        let start = n.started;
        assert!(!n.settled_at(start + Duration::from_secs(119)));
        assert!(n.settled_at(start + Duration::from_secs(120)));
        let z = MeshTime::new(clock(T0));
        z.set_settle_wait(Duration::ZERO);
        assert!(z.settled_at(z.started));
        assert!(Clock::settled(&z));
    }

    /// The adopted offset is kept, and a restart starts from it: unsynced,
    /// not settled, its one step unspent. A damaged file is left aside.
    #[test]
    fn a_restart_starts_from_the_kept_offset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mesh.offset");
        let t = Instant::now();
        let n3 = MeshTime::new(clock(T0 + DAY as u64));
        n3.keep_in(&path);
        let peers: Vec<MeshTime> = (0..2).map(|_| MeshTime::new(clock(T0))).collect();
        for (i, p) in peers.iter().enumerate() {
            let nonce = [i as u8; NONCE_LEN];
            n3.add_sample_at(
                node(i as u8),
                &nonce,
                signed(p, nonce),
                T0 + DAY as u64,
                Duration::from_millis(80),
                t,
            )
            .unwrap();
        }
        let off = n3.offset_ms().unwrap();
        let file = std::fs::read(&path).unwrap();
        assert_eq!(file.len(), 16);
        let kept = i64::from_be_bytes(file[..8].try_into().unwrap());
        assert_eq!(kept, off);
        let at = u64::from_be_bytes(file[8..].try_into().unwrap());
        assert_eq!(at, T0 + DAY as u64, "kept with the system clock's reading");
        // The restart: the same clock, a day ahead.
        let again = MeshTime::new(clock(T0 + DAY as u64));
        again.keep_in(&path);
        assert!(
            again.now_at(t).abs_diff(T0) <= 100,
            "not started from the kept offset"
        );
        assert_eq!(again.offset_ms(), None, "a kept offset is no decision");
        assert_eq!(again.time_state(), TimeState::Unsynced);
        assert!(!again.settled_at(t));
        // One neighbour agrees with where it starts: rule (b) keeps it,
        // unsettled, its step unspent, so a mesh found far off could still
        // move it at once. The second neighbour's agreement settles it.
        for i in 0..2u8 {
            let nonce = [7 + i; NONCE_LEN];
            again
                .add_sample_at(
                    node(i),
                    &nonce,
                    signed(&peers[usize::from(i)], nonce),
                    T0 + DAY as u64,
                    Duration::from_millis(80),
                    t,
                )
                .unwrap();
            assert_eq!(again.settled_at(t), i == 1);
            assert_eq!(again.lock().stepped, i == 1);
        }
        assert!(again.now_at(t).abs_diff(T0) <= 100);
        // An offset kept when the system clock read later than it does now
        // is left aside: the clock was set back (put right) since.
        let mut file = std::fs::read(&path).unwrap();
        file[8..].copy_from_slice(&(T0 + DAY as u64 + 1).to_be_bytes());
        std::fs::write(&path, &file).unwrap();
        let set_back = MeshTime::new(clock(T0 + DAY as u64));
        set_back.keep_in(&path);
        assert_eq!(set_back.now_at(t), T0 + DAY as u64);
        // A damaged file is left aside.
        std::fs::write(&path, [1, 2, 3]).unwrap();
        let fresh = MeshTime::new(clock(T0 + DAY as u64));
        fresh.keep_in(&path);
        assert_eq!(fresh.now_at(t), T0 + DAY as u64);
    }

    fn kept_reading(path: &Path) -> (i64, u64) {
        let file = std::fs::read(path).unwrap();
        (
            i64::from_be_bytes(file[..8].try_into().unwrap()),
            u64::from_be_bytes(file[8..].try_into().unwrap()),
        )
    }

    /// Row 48's set-back check stays sharp while an offset holds for
    /// long: a node a day fast keeps -1 d for a week, its offset never
    /// changing; stopped, its clock is put right; at the restart the kept
    /// offset is left aside, not taken up to put the node a day slow.
    #[test]
    fn a_long_held_offset_still_shows_a_clock_set_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mesh.offset");
        let t = Instant::now();
        let day = DAY as u64;
        let base = clock(T0 + day);
        let n3 = MeshTime::new(base.clone());
        n3.keep_in(&path);
        let pc = clock(T0);
        let peers: Vec<MeshTime> = (0..2).map(|_| MeshTime::new(pc.clone())).collect();
        let sample = |round: u8, sys: u64| {
            for (i, p) in peers.iter().enumerate() {
                let nonce = [round * 2 + i as u8; NONCE_LEN];
                n3.add_sample_at(
                    node(i as u8),
                    &nonce,
                    signed(p, nonce),
                    sys,
                    Duration::from_millis(80),
                    t,
                )
                .unwrap();
            }
        };
        sample(0, T0 + day);
        assert!(n3.settled_at(t));
        let off = n3.offset_ms().unwrap();
        assert_eq!(kept_reading(&path), (off, T0 + day));
        // Confirmed a few minutes later: not written again so soon.
        let soon = 5 * 60 * 1000;
        base.0.store(T0 + day + soon, Ordering::SeqCst);
        pc.0.store(T0 + soon, Ordering::SeqCst);
        sample(1, T0 + day + soon);
        assert_eq!(n3.offset_ms(), Some(off));
        assert_eq!(kept_reading(&path), (off, T0 + day));
        // A week on, still confirmed: the reading is written again.
        let week = 7 * day;
        base.0.store(T0 + day + week, Ordering::SeqCst);
        pc.0.store(T0 + week, Ordering::SeqCst);
        sample(2, T0 + day + week);
        assert_eq!(n3.offset_ms(), Some(off), "the offset moved");
        assert_eq!(kept_reading(&path), (off, T0 + day + week));
        // Stopped; the clock is put right; restarted an hour later.
        let fixed = MeshTime::new(clock(T0 + week + 3_600_000));
        fixed.keep_in(&path);
        let reads =
            i64::try_from(fixed.now_at(t)).unwrap() - i64::try_from(T0 + week + 3_600_000).unwrap();
        assert!(
            reads.abs() <= 1_000,
            "restart reads {reads} ms off true time"
        );
        // Not put right: the same restart takes the kept offset up.
        let still = MeshTime::new(clock(T0 + day + week + 3_600_000));
        still.keep_in(&path);
        assert!(still.now_at(t).abs_diff(T0 + week + 3_600_000) <= 1_000);
    }

    /// A clean stop writes the offset in force with the stop's reading,
    /// though no decision confirmed it for long (a node cut off from its
    /// neighbours), and before any decision, the one kept from the last
    /// run; a node with nothing adopted or kept writes nothing.
    #[test]
    fn a_clean_stop_keeps_the_reading_of_its_stop() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mesh.offset");
        let t = Instant::now();
        let day = DAY as u64;
        let base = clock(T0 + day);
        let n3 = MeshTime::new(base.clone());
        n3.keep_in(&path);
        let peers: Vec<MeshTime> = (0..2).map(|_| MeshTime::new(clock(T0))).collect();
        for (i, p) in peers.iter().enumerate() {
            let nonce = [i as u8; NONCE_LEN];
            n3.add_sample_at(
                node(i as u8),
                &nonce,
                signed(p, nonce),
                T0 + day,
                Duration::from_millis(80),
                t,
            )
            .unwrap();
        }
        let off = n3.offset_ms().unwrap();
        // Two days with no decision, then a clean stop.
        base.0.store(T0 + 3 * day, Ordering::SeqCst);
        let before = std::fs::read(&path).unwrap();
        n3.keep_now();
        assert_eq!(kept_reading(&path), (off, T0 + 3 * day));
        // Put right while stopped, restarted an hour later: left aside.
        let true_now = T0 + 2 * day + 3_600_000;
        let fixed = MeshTime::new(clock(true_now));
        fixed.keep_in(&path);
        assert_eq!(fixed.now_at(t), true_now);
        // Without the stop's reading, the same restart would have taken
        // the kept offset up and read a day slow.
        let stale = dir.path().join("stale.offset");
        std::fs::write(&stale, &before).unwrap();
        let fooled = MeshTime::new(clock(true_now));
        fooled.keep_in(&stale);
        assert!(fooled.now_at(t).abs_diff(true_now - day) <= 1_000);
        // Restarted unchanged and stopped before any decision: the kept
        // offset is written back with the new reading.
        let again = MeshTime::new(clock(T0 + 3 * day + 60_000));
        again.keep_in(&path);
        again.keep_now();
        assert_eq!(kept_reading(&path), (off, T0 + 3 * day + 60_000));
        // Nothing adopted or kept: nothing written.
        let none = dir.path().join("none.offset");
        let fresh = MeshTime::new(clock(T0));
        fresh.keep_in(&none);
        fresh.keep_now();
        assert!(!none.exists());
    }

    /// The good nodes are not dragged: N1 sees N2 near and N3 a day
    /// ahead; it keeps its clock and lists N3 as disagreeing.
    #[test]
    fn a_good_node_keeps_its_clock_and_flags_the_one_ahead() {
        let t = Instant::now();
        let n1 = MeshTime::new(clock(T0));
        // Half an hour ahead, unsynced: inside N1's own hour, so N1 keeps
        // its clock rather than moving to the middle of the overlap.
        let n2 = MeshTime::new(clock(T0 + 1_800_000));
        let n3 = MeshTime::new(clock(T0 + DAY as u64));
        let rtt = Duration::from_millis(30);
        let nonce = [7; NONCE_LEN];
        n1.add_sample_at(node(3), &nonce, n3.respond(nonce), T0, rtt, t)
            .unwrap();
        // One far-off source: nothing adopted, nothing moved.
        assert_eq!(n1.offset_ms(), None);
        assert_eq!(n1.now_at(t), T0);
        n1.add_sample_at(node(2), &nonce, n2.respond(nonce), T0, rtt, t)
            .unwrap();
        let r = n1.report();
        assert_eq!(r.state, TimeState::Unsynced);
        assert_eq!(r.offset_ms, Some(0), "{r:?}");
        assert_eq!(n1.now_at(t), T0);
        assert_eq!(r.disagreeing, BTreeSet::from([node(3)]));
    }

    #[test]
    fn answers_are_signed_and_checked() {
        let mut rng = mm_admission::rng::SeededRng::new(7);
        let key = SigningKey::generate(&mut rng);
        let pk = key.public_key().to_bytes();
        let other = SigningKey::generate(&mut rng).public_key().to_bytes();
        let mesh = [9; 32];
        let peer = MeshTime::new(clock(T0));
        peer.set_signer(key, mesh);
        let nonce = [3; NONCE_LEN];
        let r = peer.respond(nonce);
        assert!(r.verifies(&mesh, &pk));
        assert!(!r.verifies(&[8; 32], &pk), "another mesh");
        assert!(!r.verifies(&mesh, &other));
        assert_eq!(TimeResponse::from_value(&r.to_value()), Some(r.clone()));
        // A node that checks answers needs no signer of its own.
        let me = MeshTime::new(clock(T0));
        me.set_keys(mesh, Arc::new(move |_| vec![pk]));
        let rtt = Duration::from_millis(5);
        assert_eq!(
            me.add_sample(node(1), &[4; NONCE_LEN], r.clone(), T0, rtt),
            Err(SampleError::Nonce)
        );
        let mut forged = r.clone();
        forged.midp += 1;
        assert_eq!(
            me.add_sample(node(1), &nonce, forged, T0, rtt),
            Err(SampleError::Signature)
        );
        let mut unsigned = r.clone();
        unsigned.sig = None;
        assert_eq!(
            me.add_sample(node(1), &nonce, unsigned, T0, rtt),
            Err(SampleError::Signature)
        );
        assert!(me.add_sample(node(1), &nonce, r, T0, rtt).is_ok());
        let rep = me.report();
        assert_eq!((rep.samples, rep.refused_samples), (1, 3));
    }

    fn answer(midp: u64, radi: u32, nonce: [u8; NONCE_LEN]) -> TimeResponse {
        TimeResponse {
            midp,
            radi,
            nonce,
            sig: None,
        }
    }

    #[test]
    fn two_answers_that_cannot_both_be_true_are_kept() {
        let t = Instant::now();
        let me = MeshTime::new(clock(T0));
        let rtt = Duration::from_millis(50);
        let nonce = [1; NONCE_LEN];
        let later = t + Duration::from_secs(60);
        // A day ahead stating ±1 s, then a minute later the true time.
        me.add_sample_at(
            node(5),
            &nonce,
            answer(T0 + DAY as u64, 1_000, nonce),
            T0,
            rtt,
            t,
        )
        .unwrap();
        me.add_sample_at(
            node(5),
            &nonce,
            answer(T0 + 60_000, 1_000, nonce),
            T0 + 60_000,
            rtt,
            later,
        )
        .unwrap();
        let r = me.report();
        assert_eq!(r.lying.len(), 1);
        assert_eq!(r.lying[0].node, node(5));
        // Consistent answers a minute apart are no evidence.
        me.add_sample_at(
            node(6),
            &nonce,
            answer(T0 + 1_000, 1_000, nonce),
            T0,
            rtt,
            t,
        )
        .unwrap();
        me.add_sample_at(
            node(6),
            &nonce,
            answer(T0 + 61_000, 1_000, nonce),
            T0 + 60_000,
            rtt,
            later,
        )
        .unwrap();
        // Nor are a day apart from a node stating an hour: unsynced, it
        // steps once by whatever it finds.
        me.add_sample_at(
            node(7),
            &nonce,
            answer(T0 + DAY as u64, UNSYNCED_RADIUS_MS, nonce),
            T0,
            rtt,
            t,
        )
        .unwrap();
        me.add_sample_at(
            node(7),
            &nonce,
            answer(T0 + 60_000, 1_000, nonce),
            T0 + 60_000,
            rtt,
            later,
        )
        .unwrap();
        assert_eq!(me.report().lying.len(), 1);
    }

    #[test]
    fn an_isolated_node_falls_unsynced_when_its_samples_expire() {
        let t = Instant::now();
        let me = MeshTime::new(clock(T0));
        let ahead = MeshTime::new(clock(T0 - 2 * DAY as u64));
        let rtt = Duration::from_millis(10);
        let nonce = [3; NONCE_LEN];
        for i in 0..2 {
            me.add_sample_at(node(i), &nonce, ahead.respond(nonce), T0, rtt, t)
                .unwrap();
        }
        let half = me.now_and_state_at(t + SAMPLE_MAX_AGE / 2).1;
        assert_ne!(half, ClockState::Unsynced);
        let late = t + SAMPLE_MAX_AGE + REDECIDE_AFTER + Duration::from_secs(1);
        assert_eq!(me.now_and_state_at(late).1, ClockState::Unsynced);
        assert_eq!(me.lock().time, TimeState::Unsynced);
    }

    /// An honest neighbour whose first answer took 2 s to come back and
    /// whose second came at once: their times, 10 s apart, arrive 8 s
    /// apart. That is no lie.
    #[test]
    fn a_slow_return_is_no_lie() {
        let t = Instant::now();
        let source = |midp: u64, at: Instant, rtt_ms: u64| Source {
            interval: Interval::around(0, 1),
            at,
            response: TimeResponse {
                midp,
                radi: 1,
                nonce: [0; NONCE_LEN],
                sig: None,
            },
            rtt_ms,
        };
        let first = source(T0, t + Duration::from_secs(2), 2_000);
        let second = source(T0 + 10_000, t + Duration::from_secs(10), 1);
        assert!(contradiction(node(7), &first, &second).is_none());
        // Ten seconds' more disagreement than the round trips allow is.
        let lie = source(T0 + 20_000, t + Duration::from_secs(10), 1);
        assert!(contradiction(node(7), &first, &lie).is_some());
    }

    // One dishonest source among four (3f + 1, f = 1): the review's four
    // probes, each of which this code must withstand.

    /// A fourth source overlapping two honest intervals just past the
    /// narrow one's end used to make two regions of three, a tie, and the
    /// node unsynced. The span all but one cover has no tie.
    #[test]
    fn one_rogue_of_four_cannot_force_a_tie() {
        let a = Interval { lo: -100, hi: 100 };
        let b = Interval { lo: -90, hi: 110 };
        let c = Interval { lo: -5, hi: 5 };
        let own = Interval::around(0, 3);
        assert!(matches!(
            decide(&[a, b, c], own).state,
            TimeState::Synced { .. }
        ));
        let r = Interval { lo: 50, hi: 60 };
        let d = decide(&[a, b, c, r], own);
        assert!(matches!(d.state, TimeState::Synced { .. }), "{d:?}");
        // It stays inside the honest intervals' span.
        assert!(a.covers(&d.adopt.unwrap()));
    }

    /// A rogue claiming a huge radius used to cover everything and, its
    /// centre far off, spoil the loose test.
    #[test]
    fn one_rogue_with_a_huge_radius_cannot_block_loose() {
        let t = Instant::now();
        let me = MeshTime::new(clock(T0));
        let nonce = [1; NONCE_LEN];
        let rtt = Duration::from_millis(40);
        for i in 0..3u8 {
            me.add_sample_at(
                node(i),
                &nonce,
                answer(T0 + u64::from(i), UNSYNCED_RADIUS_MS, nonce),
                T0,
                rtt,
                t,
            )
            .unwrap();
        }
        assert!(matches!(me.report().state, TimeState::Loose { .. }));
        let huge = answer(T0 + 10 * DAY as u64, u32::MAX, nonce);
        assert_eq!(
            me.add_sample_at(node(9), &nonce, huge, T0, rtt, t),
            Err(SampleError::Range)
        );
        // At the hour it may state, 1 h 59 min off, it still meets the
        // honest span; the farthest-off centre is left out of the loose
        // test.
        let edge = answer(T0 + 119 * 60_000, UNSYNCED_RADIUS_MS, nonce);
        me.add_sample_at(node(9), &nonce, edge, T0, rtt, t).unwrap();
        assert!(matches!(me.report().state, TimeState::Loose { .. }));
    }

    /// A rogue answering first with radius 0 at the edge of the honest
    /// span used to make the node synced on its precision alone, step it
    /// about an hour, and get it called a liar by a neighbour. While it
    /// and the first honest answer are the only two sources it may still
    /// move the node, but only within the honest sources' stated
    /// intervals and never to synced: the limit row 39 states for fewer
    /// than four sources.
    #[test]
    fn one_rogue_moves_a_node_only_within_honest_intervals_and_gets_none_called_a_liar() {
        let t = Instant::now();
        let xc = clock(T0);
        let x = MeshTime::new(xc.clone());
        let nb = MeshTime::new(clock(T0));
        let nonce = [2; NONCE_LEN];
        let rtt = Duration::from_millis(40);
        let before = x.respond(nonce);
        nb.add_sample_at(node(50), &nonce, before, T0, rtt, t)
            .unwrap();
        let edge = T0 + 20_000 + 3_600_000;
        x.add_sample_at(node(9), &nonce, answer(edge, 0, nonce), T0, rtt, t)
            .unwrap();
        let mut st = TimeState::Unsynced;
        for i in 0..3u8 {
            assert!(!matches!(st, TimeState::Synced { .. }), "{st:?}");
            let midp = T0 + 20_000 + u64::from(i) * 100;
            st = x
                .add_sample_at(
                    node(i),
                    &nonce,
                    answer(midp, UNSYNCED_RADIUS_MS, nonce),
                    T0,
                    rtt,
                    t,
                )
                .unwrap();
        }
        let r = x.report();
        assert!(!matches!(st, TimeState::Synced { .. }), "{st:?}");
        // Each honest answer's interval: its offset ± (1 h + half the
        // round trip).
        for i in 0..3i64 {
            let off = 20_000 + i * 100;
            assert!(
                (r.applied_ms - off).abs() <= HOUR + 20,
                "moved {} ms, outside honest {off} ± 1 h",
                r.applied_ms
            );
        }
        xc.0.store(T0 + 60_000, Ordering::Relaxed);
        let after = x.respond(nonce);
        let later = t + Duration::from_secs(60);
        nb.add_sample_at(node(50), &nonce, after, T0 + 60_000, rtt, later)
            .unwrap();
        assert!(nb.report().lying.is_empty());
    }

    /// Two sources stating ±1 h whose intervals overlap by 8 s (one honest
    /// at the true time, one a liar 2 h − 8 s off) used to make the node
    /// synced to within 4 s and step it an hour. Neither states a margin
    /// within 5 s, so it is not synced, and its own clock keeps it put.
    #[test]
    fn two_wide_answers_that_barely_overlap_do_not_make_a_node_synced() {
        let t = Instant::now();
        let x = MeshTime::new(clock(T0));
        let nonce = [5; NONCE_LEN];
        let rtt = Duration::ZERO;
        x.add_sample_at(
            node(0),
            &nonce,
            answer(T0, UNSYNCED_RADIUS_MS, nonce),
            T0,
            rtt,
            t,
        )
        .unwrap();
        let rogue = T0 + 2 * HOUR as u64 - 8_000;
        let st = x
            .add_sample_at(
                node(9),
                &nonce,
                answer(rogue, UNSYNCED_RADIUS_MS, nonce),
                T0,
                rtt,
                t,
            )
            .unwrap();
        assert_eq!(st, TimeState::Unsynced);
        assert_eq!(x.report().applied_ms, 0);
        assert_eq!(x.respond(nonce).radi, UNSYNCED_RADIUS_MS);
    }

    /// The same with no liar: three nodes, one whose clock is 2 h − 8 s
    /// ahead stating ±1 h as an unsynced node does. The node that sees it
    /// and one honest neighbour used to decide synced at +1 h, and the
    /// error spread to the next node from there.
    #[test]
    fn one_clock_two_hours_off_in_three_does_not_make_the_mesh_synced() {
        let own = Interval::around(0, UNSYNCED_RADIUS_MS.into());
        let n1 = Interval::around(0, UNSYNCED_RADIUS_MS.into());
        let n2 = Interval::around(2 * HOUR - 8_000, UNSYNCED_RADIUS_MS.into());
        let d = decide(&[n1, n2], own);
        assert_eq!(d.state, TimeState::Unsynced, "{d:?}");
        assert!(d.adopt.is_none_or(|a| a.contains(0)), "{d:?}");
    }

    /// One honest source stating ±4.3 s and one liar stating about ±28 min
    /// centred 44 min off: their intervals do not meet. The honest one
    /// used to be widened to the liar's width, so they met and the node
    /// moved 22 min, outside the honest interval. A node with two sources
    /// moves only within an honest source's stated interval.
    #[test]
    fn one_rogue_of_two_cannot_move_a_node_outside_a_precise_honest_interval() {
        let honest = Interval::around(0, 4_300);
        let rogue = Interval::around(2_620_000, 1_660_000);
        let own = Interval::around(0, UNSYNCED_RADIUS_MS.into());
        for sources in [[honest, rogue], [rogue, honest]] {
            let d = decide(&sources, own);
            assert!(!matches!(d.state, TimeState::Synced { .. }), "{d:?}");
            let target = d
                .adopt
                .map_or(0, |a| if a.contains(0) { 0 } else { a.centre() });
            assert!(honest.contains(target), "{d:?} moves to {target}");
        }
    }

    /// Synced needs both a narrow agreed span and two precise sources
    /// meeting it: two precise answers far from the span do not make a
    /// narrow overlap of wide ones synced, and two precise answers an hour
    /// apart, joined by a wide one, give a wide span that is not.
    #[test]
    fn synced_needs_a_narrow_span_and_two_precise_sources_meeting_it() {
        let wide = |c: i64| Interval::around(c, UNSYNCED_RADIUS_MS.into());
        let far = Interval::around(10 * HOUR, 1_000);
        let sources = [
            wide(0),
            wide(0),
            wide(HOUR),
            wide(2 * HOUR - 8_000),
            far,
            far,
        ];
        let d = decide(&sources, wide(0));
        assert!(!matches!(d.state, TimeState::Synced { .. }), "{d:?}");
        let apart = [
            Interval::around(0, 1_000),
            Interval::around(HOUR, 1_000),
            wide(HOUR / 2),
        ];
        let d = decide(&apart, wide(0));
        assert!(matches!(d.state, TimeState::Loose { .. }), "{d:?}");
    }

    /// An honest synced node whose agreed interval moves slews several
    /// seconds; its neighbour must not take that for a lie. (A rogue as a
    /// fourth source used to move the agreed interval edge to edge.)
    #[test]
    fn an_honest_slewing_node_is_not_called_a_liar() {
        let t = Instant::now();
        let x = MeshTime::new(clock(T0));
        x.lock().stepped = true;
        let nb = MeshTime::new(clock(T0));
        let nonce = [3; NONCE_LEN];
        let rtt = Duration::ZERO;
        let honest = |at: Instant| {
            for i in 0..3u8 {
                x.add_sample_at(node(i), &nonce, answer(T0, 3_000, nonce), T0, rtt, at)
                    .unwrap();
            }
        };
        let say = |at: Instant, elapsed: u64| {
            let mut st = x.lock();
            let applied = st.applied_at(at);
            answer(
                u64::try_from(T0 as i64 + elapsed as i64 + applied).unwrap(),
                st.radius_ms(applied),
                nonce,
            )
        };
        honest(t);
        x.add_sample_at(node(9), &nonce, answer(T0 - 2_500, 500, nonce), T0, rtt, t)
            .unwrap();
        let t1 = t + Duration::from_secs(6 * 60);
        nb.add_sample_at(node(50), &nonce, say(t1, 360_000), T0 + 360_000, rtt, t1)
            .unwrap();
        honest(t1);
        x.add_sample_at(node(9), &nonce, answer(T0 + 2_500, 500, nonce), T0, rtt, t1)
            .unwrap();
        let t2 = t1 + Duration::from_secs(11 * 60);
        nb.add_sample_at(
            node(50),
            &nonce,
            say(t2, 1_020_000),
            T0 + 1_020_000,
            rtt,
            t2,
        )
        .unwrap();
        assert!(nb.report().lying.is_empty());
        // The slew itself: 5 s over 10 minutes, stating ±500 ms, is no lie.
        let source = |midp: u64, at: Instant| Source {
            interval: Interval::around(0, 500),
            at,
            response: answer(midp, 500, nonce),
            rtt_ms: 0,
        };
        let first = source(T0, t);
        let slewed = source(T0 + 600_000 + 5_000, t + Duration::from_secs(600));
        assert!(contradiction(node(7), &first, &slewed).is_none());
        let jumped = source(T0 + 600_000 + 7_000, t + Duration::from_secs(600));
        assert!(contradiction(node(7), &first, &jumped).is_some());
    }

    /// The one step is taken once: a node that stepped and later finds the
    /// mesh elsewhere slews there.
    #[test]
    fn a_node_steps_only_once() {
        let t = Instant::now();
        let me = MeshTime::new(clock(T0));
        let nonce = [4; NONCE_LEN];
        let rtt = Duration::from_millis(10);
        for i in 0..2u8 {
            me.add_sample_at(
                node(i),
                &nonce,
                answer(T0 - DAY as u64, UNSYNCED_RADIUS_MS, nonce),
                T0,
                rtt,
                t,
            )
            .unwrap();
        }
        let stepped = me.report().applied_ms;
        assert!((stepped + DAY).abs() < 100, "{stepped}");
        // An hour later the first two have aged out; two others put the
        // mesh three hours further on.
        let later = t + SAMPLE_MAX_AGE + Duration::from_secs(1);
        for i in 2..4u8 {
            me.add_sample_at(
                node(i),
                &nonce,
                answer(T0 - DAY as u64 + 3 * HOUR as u64, UNSYNCED_RADIUS_MS, nonce),
                T0,
                rtt,
                later,
            )
            .unwrap();
        }
        let r = me.report();
        assert!(r.offset_ms.unwrap() > stepped + 2 * HOUR);
        assert_eq!(me.lock().applied_at(later), stepped, "slews, never steps");
    }

    /// Staying put under (b) spends no step: a node that first meets one
    /// neighbour near its own clock can still step when two others find
    /// the mesh a day off.
    #[test]
    fn staying_put_spends_no_step() {
        let t = Instant::now();
        let me = MeshTime::new(clock(T0));
        let nonce = [5; NONCE_LEN];
        let rtt = Duration::from_millis(10);
        me.add_sample_at(
            node(0),
            &nonce,
            answer(T0, UNSYNCED_RADIUS_MS, nonce),
            T0,
            rtt,
            t,
        )
        .unwrap();
        assert_eq!(me.report().applied_ms, 0);
        for i in 1..4u8 {
            me.add_sample_at(
                node(i),
                &nonce,
                answer(T0 - DAY as u64, UNSYNCED_RADIUS_MS, nonce),
                T0,
                rtt,
                t,
            )
            .unwrap();
        }
        let applied = me.report().applied_ms;
        assert!((applied + DAY).abs() < 100, "{applied}");
    }

    /// A sample's interval widens by 100 ppm of its age.
    #[test]
    fn samples_widen_with_age() {
        let t = Instant::now();
        let me = MeshTime::new(clock(T0));
        let nonce = [6; NONCE_LEN];
        me.add_sample_at(
            node(0),
            &nonce,
            answer(T0, 1_000, nonce),
            T0,
            Duration::ZERO,
            t,
        )
        .unwrap();
        let st = me.lock();
        let at = |d: Duration| st.live_sources(t + d)[0].1.half_width();
        assert_eq!(at(Duration::from_secs(1_800)) - at(Duration::ZERO), 180);
    }

    #[test]
    fn old_samples_stop_counting() {
        let t = Instant::now();
        let me = MeshTime::new(clock(T0));
        let ahead = MeshTime::new(clock(T0 - 2 * DAY as u64));
        let rtt = Duration::from_millis(10);
        let nonce = [2; NONCE_LEN];
        for i in 0..2 {
            me.add_sample_at(node(i), &nonce, ahead.respond(nonce), T0, rtt, t)
                .unwrap();
        }
        assert!(me.report().offset_ms.is_some());
        let mut st = me.lock();
        st.decide(t + SAMPLE_MAX_AGE + Duration::from_secs(1), "");
        assert_eq!(st.time, TimeState::Unsynced);
        assert!(st.live_sources(t + SAMPLE_MAX_AGE * 2).is_empty());
    }

    /// Design §13.2: never toward an offset one source supports. Rule (b)
    /// with the node's own clock and one overlapping source keeps the node
    /// where it is when that is inside, and moves nothing otherwise.
    #[test]
    fn one_source_and_the_own_clock_never_move_the_node() {
        let own = unsynced_at(0);
        // Overlap [50 min, 60 min]: 0 is outside it.
        let d = decide(&[unsynced_at(110 * 60_000)], own);
        assert_eq!(d.adopt, None, "{d:?}");
        // No source at all: nothing to adopt.
        assert_eq!(decide(&[], own).adopt, None);
        // Two sources agreeing with the own clock may move it.
        let d = decide(&[unsynced_at(110 * 60_000), unsynced_at(100 * 60_000)], own);
        assert!(d.adopt.is_some());
    }

    #[test]
    fn an_out_of_range_answer_is_refused() {
        let me = MeshTime::new(clock(T0));
        let nonce = [5; NONCE_LEN];
        let r = TimeResponse {
            midp: u64::MAX,
            radi: 0,
            nonce,
            sig: None,
        };
        assert_eq!(
            me.add_sample(node(1), &nonce, r, T0, Duration::ZERO),
            Err(SampleError::Range)
        );
        assert_eq!(me.report().sources, vec![]);
    }

    /// While slewing toward the agreed time, the radius a node states
    /// still holds the whole agreed interval, so its answers never leave
    /// the agreed time out (nor read as a lying clock to its neighbours).
    #[test]
    fn the_stated_radius_holds_the_agreed_interval_while_slewing() {
        let t = Instant::now();
        let me = MeshTime::new(clock(T0));
        {
            let mut st = me.lock();
            st.stepped = true;
        }
        let rtt = Duration::from_millis(0);
        let nonce = [6; NONCE_LEN];
        // Three synced sources 10 s ahead, ±1 s.
        for i in 0..3 {
            let src = MeshTime::new(clock(T0 + 10_000));
            {
                let mut st = src.lock();
                st.time = TimeState::Synced {
                    half_width_ms: 1_000,
                };
                st.agreed = Some(Interval {
                    lo: -1_000,
                    hi: 1_000,
                });
            }
            me.add_sample_at(node(i), &nonce, src.respond(nonce), T0, rtt, t)
                .unwrap();
        }
        let r = me.report();
        assert!(matches!(r.state, TimeState::Synced { .. }), "{r:?}");
        assert_eq!(r.offset_ms, Some(10_000));
        // Its answers state that radius.
        assert!(me.respond(nonce).radi >= 10_000, "{:?}", me.respond(nonce));
        // Certificates are judged as loose until the slew catches up.
        assert!(
            matches!(me.clock_state(), ClockState::Loose { half_width_ms } if half_width_ms >= 10_000),
            "{:?}",
            me.clock_state()
        );
        let mut st = me.lock();
        let applied = st.applied_at(t);
        assert_eq!(applied, 0, "slews, not steps, after the first adoption");
        let radi = i64::from(st.radius_ms(applied));
        assert!(
            applied - radi <= 9_000 && 11_000 <= applied + radi,
            "radi {radi}"
        );
        // Read every 200 ms for a minute: the slew still moves 500 ms.
        let mut at = t;
        for _ in 0..300 {
            at += Duration::from_millis(200);
            st.applied_at(at);
        }
        assert_eq!(st.applied, 500);
    }

    #[test]
    fn radius_follows_the_state() {
        assert_eq!(TimeState::Unsynced.radius_ms(), UNSYNCED_RADIUS_MS);
        assert_eq!(TimeState::Synced { half_width_ms: 0 }.radius_ms(), 1);
        assert_eq!(
            TimeState::Loose {
                half_width_ms: 9 * HOUR as u64
            }
            .radius_ms(),
            UNSYNCED_RADIUS_MS
        );
        assert_eq!(
            TimeState::Loose { half_width_ms: 70 }.clock_state(),
            ClockState::Loose { half_width_ms: 70 }
        );
    }
}
