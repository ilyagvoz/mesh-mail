//! The shared state of a simulated network: every link's profile, fault
//! model and counters, partitions, offline nodes and flapping schedules.
//!
//! The relays in [`crate::relay`] consult it for each packet; tests change it
//! at run time through [`FaultNet`]'s methods.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::log::{FaultEvent, FaultKind, FaultLog, LinkId, LinkStats};
use crate::profile::{LinkProfile, TcpOnDown};
use crate::rng::{Rng, Seed};
use crate::shaper::{DropReason, Shaper, Verdict};

/// A packet the link accepted, and when to hand it on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Admitted {
    /// Its position in the link's stream.
    pub ordinal: u64,
    pub at: Instant,
    /// When to hand on a duplicate, if the link made one.
    pub duplicate_at: Option<Instant>,
}

/// How many events the fault log keeps before dropping the oldest.
const LOG_CAPACITY: usize = 100_000;

/// A link that goes down and up on its own.
#[derive(Clone, Debug, PartialEq)]
pub enum Schedule {
    /// Alternate: up for `up`, down for `down`, each period varied uniformly
    /// by up to `jitter` either way. The timings come from the seed.
    Flap {
        up: Duration,
        down: Duration,
        jitter: Duration,
    },
    /// Set the link up (`true`) or down at each offset from when the
    /// schedule starts. After the last step it stays as that step left it.
    Script(Vec<(Duration, bool)>),
}

impl Schedule {
    pub fn flap(up: Duration, down: Duration) -> Self {
        Self::Flap {
            up,
            down,
            jitter: Duration::ZERO,
        }
    }
}

#[derive(Debug)]
struct Link {
    profile: LinkProfile,
    shaper: Shaper,
    stats: LinkStats,
    /// Packets seen so far: the next packet's ordinal.
    ordinal: u64,
    /// Set by a running schedule; true when none runs.
    scheduled_up: bool,
    /// The effective state last logged.
    was_up: bool,
    /// Bumped each time the link goes down with `TcpOnDown::Reset`.
    reset_epoch: u64,
}

#[derive(Debug)]
struct State {
    default_profile: LinkProfile,
    links: BTreeMap<LinkId, Link>,
    partition: Option<Vec<BTreeSet<String>>>,
    offline: BTreeSet<String>,
    schedules: BTreeMap<LinkId, JoinHandle<()>>,
    log: FaultLog,
}

#[derive(Debug)]
struct Inner {
    seed: Seed,
    start: Instant,
    state: Mutex<State>,
    /// Bumped on every change of link state, for relays waiting on one.
    changed: watch::Sender<u64>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        let state = self.state.get_mut().unwrap_or_else(|e| e.into_inner());
        for (_, task) in std::mem::take(&mut state.schedules) {
            task.abort();
        }
    }
}

/// The simulated network: cheap to clone, every clone the same network.
///
/// Links are directional and named by the nodes at either end. A link that
/// was never configured uses the default profile.
#[derive(Clone, Debug)]
pub struct FaultNet {
    inner: Arc<Inner>,
}

impl FaultNet {
    pub fn new(seed: Seed) -> Self {
        Self::with_default_profile(seed, LinkProfile::perfect())
    }

    pub fn with_default_profile(seed: Seed, default_profile: LinkProfile) -> Self {
        let (changed, _) = watch::channel(0);
        Self {
            inner: Arc::new(Inner {
                seed,
                start: Instant::now(),
                state: Mutex::new(State {
                    default_profile,
                    links: BTreeMap::new(),
                    partition: None,
                    offline: BTreeSet::new(),
                    schedules: BTreeMap::new(),
                    log: FaultLog::new(LOG_CAPACITY),
                }),
                changed,
            }),
        }
    }

    pub fn seed(&self) -> Seed {
        self.inner.seed
    }

    /// Time since the network was created; fault log times count from here.
    pub fn elapsed(&self) -> Duration {
        self.inner.start.elapsed()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.inner.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn event(&self, state: &mut State, link: Option<LinkId>, kind: FaultKind) {
        state.log.record(FaultEvent {
            at: self.elapsed(),
            link,
            kind,
        });
    }

    fn link_mut<'a>(&self, state: &'a mut State, id: &LinkId) -> &'a mut Link {
        let default = state.default_profile;
        let seed = self.inner.seed;
        state.links.entry(id.clone()).or_insert_with(|| Link {
            profile: default,
            shaper: Shaper::new(seed.derive(&["link", &id.from, &id.to])),
            stats: LinkStats::default(),
            ordinal: 0,
            scheduled_up: true,
            was_up: default.up,
            reset_epoch: 0,
        })
    }

    fn effective_up(state: &State, id: &LinkId, link: &Link) -> bool {
        link.profile.up
            && link.scheduled_up
            && !state.offline.contains(&id.from)
            && !state.offline.contains(&id.to)
            && !Self::partitioned(state, id)
    }

    fn partitioned(state: &State, id: &LinkId) -> bool {
        let Some(groups) = &state.partition else {
            return false;
        };
        let group_of = |n: &str| groups.iter().position(|g| g.contains(n));
        match (group_of(&id.from), group_of(&id.to)) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        }
    }

    /// Log every link whose effective state changed, reset TCP where asked,
    /// and wake waiting relays.
    fn settle(&self, state: &mut State, cause: &str) {
        let mut changes = Vec::new();
        for (id, link) in &state.links {
            let up = Self::effective_up(state, id, link);
            if up != link.was_up {
                changes.push((id.clone(), up));
            }
        }
        for (id, up) in changes {
            let link = state.links.get_mut(&id).expect("link listed above");
            link.was_up = up;
            let reset = !up && link.profile.tcp_on_down == TcpOnDown::Reset;
            if reset {
                link.reset_epoch += 1;
            }
            let cause = cause.to_string();
            let kind = if up {
                FaultKind::LinkUp { cause }
            } else {
                FaultKind::LinkDown { cause }
            };
            self.event(state, Some(id.clone()), kind);
            if reset {
                self.event(state, Some(id), FaultKind::TcpReset);
            }
        }
        self.inner.changed.send_modify(|g| *g += 1);
    }

    /// The profile links get until configured otherwise. Links already used
    /// keep theirs.
    pub fn set_default_profile(&self, profile: LinkProfile) {
        self.lock().default_profile = profile;
    }

    /// The profile of the `from -> to` direction.
    pub fn profile(&self, from: &str, to: &str) -> LinkProfile {
        let mut state = self.lock();
        self.link_mut(&mut state, &LinkId::new(from, to)).profile
    }

    /// Set the profile of the `from -> to` direction.
    pub fn set_profile(&self, from: &str, to: &str, profile: LinkProfile) {
        self.update_profile(from, to, |p| *p = profile);
    }

    /// Set the same profile on both directions between `a` and `b`.
    pub fn set_profile_both(&self, a: &str, b: &str, profile: LinkProfile) {
        self.set_profile(a, b, profile);
        self.set_profile(b, a, profile);
    }

    /// Change the `from -> to` profile in place.
    pub fn update_profile(&self, from: &str, to: &str, f: impl FnOnce(&mut LinkProfile)) {
        let id = LinkId::new(from, to);
        let mut state = self.lock();
        let link = self.link_mut(&mut state, &id);
        f(&mut link.profile);
        let profile = format!("{:?}", link.profile);
        self.event(&mut state, Some(id), FaultKind::ProfileChanged { profile });
        self.settle(&mut state, "profile");
    }

    /// Bring the `from -> to` direction up or down by hand.
    pub fn set_link_up(&self, from: &str, to: &str, up: bool) {
        self.update_profile(from, to, |p| p.up = up);
    }

    /// Cut both directions between `a` and `b`.
    pub fn cut(&self, a: &str, b: &str) {
        self.set_link_up(a, b, false);
        self.set_link_up(b, a, false);
    }

    /// Undo [`cut`](Self::cut).
    pub fn restore(&self, a: &str, b: &str) {
        self.set_link_up(a, b, true);
        self.set_link_up(b, a, true);
    }

    /// Split the network: links between nodes in different groups go down.
    /// A node in no group keeps all its links. Replaces any earlier
    /// partition.
    pub fn partition(&self, groups: &[&[&str]]) {
        let groups: Vec<BTreeSet<String>> = groups
            .iter()
            .map(|g| g.iter().map(|n| n.to_string()).collect())
            .collect();
        let mut state = self.lock();
        let listed = groups.iter().map(|g| g.iter().cloned().collect()).collect();
        // Links between all named nodes must exist to be logged.
        let names: Vec<String> = groups.iter().flatten().cloned().collect();
        for a in &names {
            for b in &names {
                if a != b {
                    self.link_mut(&mut state, &LinkId::new(a.clone(), b.clone()));
                }
            }
        }
        state.partition = Some(groups);
        self.event(&mut state, None, FaultKind::Partitioned { groups: listed });
        self.settle(&mut state, "partition");
    }

    /// End the partition.
    pub fn heal(&self) {
        let mut state = self.lock();
        state.partition = None;
        self.event(&mut state, None, FaultKind::Healed);
        self.settle(&mut state, "heal");
    }

    /// Take a node off the network (every link to and from it goes down)
    /// or put it back. The node keeps running: this is its cable pulled.
    pub fn set_offline(&self, node: &str, offline: bool) {
        let mut state = self.lock();
        let changed = if offline {
            state.offline.insert(node.to_string())
        } else {
            state.offline.remove(node)
        };
        if changed {
            let kind = if offline {
                FaultKind::NodeOffline { node: node.into() }
            } else {
                FaultKind::NodeOnline { node: node.into() }
            };
            self.event(&mut state, None, kind);
            let cause = format!("{node} {}", if offline { "offline" } else { "online" });
            self.settle(&mut state, &cause);
        }
    }

    pub fn is_offline(&self, node: &str) -> bool {
        self.lock().offline.contains(node)
    }

    /// Whether traffic can cross `from -> to` right now.
    pub fn is_up(&self, from: &str, to: &str) -> bool {
        self.is_link_up(&LinkId::new(from, to))
    }

    pub(crate) fn is_link_up(&self, id: &LinkId) -> bool {
        let mut state = self.lock();
        self.link_mut(&mut state, id);
        let link = &state.links[id];
        Self::effective_up(&state, id, link)
    }

    /// Run `schedule` on both directions between `a` and `b`, replacing any
    /// schedule already there. Needs a Tokio runtime.
    pub fn schedule(&self, a: &str, b: &str, schedule: Schedule) {
        self.stop_schedule(a, b);
        let ids = [LinkId::new(a, b), LinkId::new(b, a)];
        // Weak, so a running schedule doesn't keep the network alive.
        let weak = Arc::downgrade(&self.inner);
        let mut rng = Rng::new(self.inner.seed.derive(&["schedule", a, b]));
        let task_ids = ids.clone();
        let task = tokio::spawn(async move {
            let set = |up: bool, cause: &str| match weak.upgrade() {
                Some(inner) => {
                    FaultNet { inner }.set_scheduled(&task_ids, up, cause);
                    true
                }
                None => false,
            };
            match schedule {
                Schedule::Flap { up, down, jitter } => loop {
                    tokio::time::sleep(vary(up, jitter, &mut rng)).await;
                    if !set(false, "flap") {
                        return;
                    }
                    tokio::time::sleep(vary(down, jitter, &mut rng)).await;
                    if !set(true, "flap") {
                        return;
                    }
                },
                Schedule::Script(steps) => {
                    let start = tokio::time::Instant::now();
                    for (offset, up) in steps {
                        tokio::time::sleep_until(start + offset).await;
                        if !set(up, "script") {
                            return;
                        }
                    }
                }
            }
        });
        let mut state = self.lock();
        state.schedules.insert(ids[0].clone(), task);
    }

    /// Stop the schedule between `a` and `b` and leave the link up.
    pub fn stop_schedule(&self, a: &str, b: &str) {
        let ids = [LinkId::new(a, b), LinkId::new(b, a)];
        let task = {
            let mut state = self.lock();
            ids.iter().find_map(|id| state.schedules.remove(id))
        };
        if let Some(task) = task {
            task.abort();
        }
        self.set_scheduled(&ids, true, "schedule stopped");
    }

    fn set_scheduled(&self, ids: &[LinkId], up: bool, cause: &str) {
        let mut state = self.lock();
        for id in ids {
            self.link_mut(&mut state, id).scheduled_up = up;
        }
        self.settle(&mut state, cause);
    }

    /// Counters for the `from -> to` direction.
    pub fn stats(&self, from: &str, to: &str) -> LinkStats {
        let mut state = self.lock();
        self.link_mut(&mut state, &LinkId::new(from, to)).stats
    }

    /// Counters for every link used so far.
    pub fn all_stats(&self) -> Vec<(LinkId, LinkStats)> {
        let state = self.lock();
        state
            .links
            .iter()
            .filter(|(_, l)| l.stats.packets_in > 0)
            .map(|(id, l)| (id.clone(), l.stats))
            .collect()
    }

    /// A copy of the fault log.
    pub fn log(&self) -> FaultLog {
        self.lock().log.clone()
    }

    /// Add a line of the test's own to the fault log.
    pub fn note(&self, text: impl Into<String>) {
        let mut state = self.lock();
        let text = text.into();
        self.event(&mut state, None, FaultKind::Note { text });
    }

    pub(crate) fn node_event(&self, kind: FaultKind) {
        let mut state = self.lock();
        self.event(&mut state, None, kind);
    }

    /// A receiver that changes whenever any link's state may have changed.
    pub(crate) fn subscribe(&self) -> watch::Receiver<u64> {
        self.inner.changed.subscribe()
    }

    /// Whether a stream can move bytes over `id`: up, and with capacity.
    fn is_passable(&self, id: &LinkId) -> bool {
        let mut state = self.lock();
        self.link_mut(&mut state, id);
        let link = &state.links[id];
        Self::effective_up(&state, id, link) && link.profile.bandwidth_bytes_per_sec != Some(0)
    }

    /// Wait until a stream can move bytes over `id`.
    pub(crate) async fn wait_passable(&self, id: &LinkId) {
        let mut rx = self.subscribe();
        while !self.is_passable(id) {
            if rx.changed().await.is_err() {
                // The network is gone; nothing will ever come up.
                std::future::pending::<()>().await;
            }
        }
    }

    pub(crate) fn reset_epoch(&self, id: &LinkId) -> u64 {
        let mut state = self.lock();
        self.link_mut(&mut state, id).reset_epoch
    }

    /// How long the capped wire of `id` stays busy.
    pub(crate) fn backlog_time(&self, id: &LinkId) -> Duration {
        let mut state = self.lock();
        self.link_mut(&mut state, id)
            .shaper
            .backlog_time(Instant::now())
    }

    /// The bandwidth cap of `id`, if any.
    pub(crate) fn bandwidth(&self, id: &LinkId) -> Option<u64> {
        let mut state = self.lock();
        self.link_mut(&mut state, id)
            .profile
            .bandwidth_bytes_per_sec
    }

    /// A packet of `len` bytes enters `id`: decide its fate, count it and
    /// log any fault. `listener` says whether anything waits at the far end.
    pub(crate) fn admit(
        &self,
        id: &LinkId,
        len: usize,
        ordered: bool,
        listener: bool,
    ) -> Result<Admitted, DropReason> {
        let now = Instant::now();
        let mut state = self.lock();
        let link = self.link_mut(&mut state, id);
        let ordinal = link.ordinal;
        link.ordinal += 1;
        link.stats.packets_in += 1;
        link.stats.bytes_in += len as u64;
        let link = &state.links[id];
        // A stream chunk is never dropped: if the link went down since the
        // relay checked, the writer holds the chunk until it is back.
        let verdict = if !listener {
            Verdict::Drop(DropReason::NoListener)
        } else if !ordered && !Self::effective_up(&state, id, link) {
            Verdict::Drop(DropReason::LinkDown)
        } else {
            let link = state.links.get_mut(id).expect("created above");
            let profile = link.profile;
            link.shaper.on_packet(&profile, now, len, ordered)
        };
        let link = state.links.get_mut(id).expect("created above");
        match verdict {
            Verdict::Drop(reason) => {
                link.stats.count_drop(reason);
                self.event(
                    &mut state,
                    Some(id.clone()),
                    FaultKind::Dropped {
                        reason,
                        ordinal,
                        len,
                    },
                );
                Err(reason)
            }
            Verdict::Deliver(d) => {
                let mut events = Vec::new();
                if d.reordered {
                    link.stats.reordered += 1;
                    events.push(FaultKind::Reordered { ordinal });
                }
                if d.duplicate_at.is_some() {
                    link.stats.duplicated += 1;
                    events.push(FaultKind::Duplicated { ordinal });
                }
                if d.retransmits > 0 {
                    link.stats.retransmitted += 1;
                    events.push(FaultKind::Retransmitted {
                        ordinal,
                        times: d.retransmits,
                    });
                }
                for kind in events {
                    self.event(&mut state, Some(id.clone()), kind);
                }
                Ok(Admitted {
                    ordinal,
                    at: d.at,
                    duplicate_at: d.duplicate_at,
                })
            }
        }
    }

    /// A datagram admitted earlier is due. It goes out unless the link went
    /// down while it was in flight (or `ordered`: a stream is never lost).
    pub(crate) fn release(&self, id: &LinkId, ordinal: u64, len: usize, ordered: bool) -> bool {
        let mut state = self.lock();
        self.link_mut(&mut state, id);
        let link = &state.links[id];
        if !ordered && !Self::effective_up(&state, id, link) {
            let link = state.links.get_mut(id).expect("created above");
            link.stats.dropped_down += 1;
            self.event(
                &mut state,
                Some(id.clone()),
                FaultKind::Dropped {
                    reason: DropReason::LinkDown,
                    ordinal,
                    len,
                },
            );
            return false;
        }
        let link = state.links.get_mut(id).expect("created above");
        link.stats.packets_out += 1;
        link.stats.bytes_out += len as u64;
        true
    }

    /// Per-link counters and the last `events` fault log lines, for a
    /// failure message.
    pub fn report(&self, events: usize) -> String {
        let mut out = format!(
            "fault seed {} (replay with {}={})\n",
            self.seed(),
            crate::rng::SEED_ENV,
            self.seed()
        );
        out += "link            in   out  loss burst queue  down nolsn  dup  reord rexmit\n";
        for (id, s) in self.all_stats() {
            out += &format!(
                "{:<12} {:>5} {:>5} {:>5} {:>5} {:>5} {:>5} {:>5} {:>4} {:>6} {:>6}\n",
                id.to_string(),
                s.packets_in,
                s.packets_out,
                s.dropped_loss,
                s.dropped_burst,
                s.dropped_queue,
                s.dropped_down,
                s.dropped_no_listener,
                s.duplicated,
                s.reordered,
                s.retransmitted
            );
        }
        out += &self.lock().log.tail(events);
        out
    }
}

/// `base` varied uniformly by up to `jitter` either way.
fn vary(base: Duration, jitter: Duration, rng: &mut Rng) -> Duration {
    let j = jitter.as_secs_f64();
    Duration::from_secs_f64((base.as_secs_f64() + (rng.next_f64() * 2.0 - 1.0) * j).max(0.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partition_cuts_only_across_groups() {
        let net = FaultNet::new(Seed(1));
        net.partition(&[&["a", "b"], &["c"]]);
        assert!(net.is_up("a", "b"));
        assert!(!net.is_up("a", "c"));
        assert!(!net.is_up("c", "b"));
        assert!(net.is_up("a", "x"), "unlisted nodes keep their links");
        net.heal();
        assert!(net.is_up("a", "c"));
        let log = net.log().to_string();
        assert!(log.contains("a->c DOWN (partition)"), "{log}");
        assert!(log.contains("a->c UP (heal)"), "{log}");
    }

    #[test]
    fn offline_and_manual_cuts_compose() {
        let net = FaultNet::new(Seed(1));
        net.cut("a", "b");
        net.set_offline("b", true);
        net.restore("a", "b");
        assert!(!net.is_up("a", "b"), "still offline");
        net.set_offline("b", false);
        assert!(net.is_up("a", "b"));
        assert!(net.is_up("b", "a"));
    }

    #[test]
    fn drops_are_counted_and_logged_with_ordinals() {
        let net = FaultNet::new(Seed(1));
        let id = LinkId::new("a", "b");
        assert!(net.admit(&id, 10, false, true).is_ok());
        net.cut("a", "b");
        assert_eq!(net.admit(&id, 10, false, true), Err(DropReason::LinkDown));
        net.restore("a", "b");
        assert_eq!(
            net.admit(&id, 10, false, false),
            Err(DropReason::NoListener)
        );
        let s = net.stats("a", "b");
        assert_eq!(
            (s.packets_in, s.dropped_down, s.dropped_no_listener),
            (3, 1, 1)
        );
        assert_eq!(
            net.log().dropped_ordinals(&id, DropReason::LinkDown),
            vec![1]
        );
    }

    #[test]
    fn reset_mode_bumps_the_epoch_on_down() {
        let net = FaultNet::new(Seed(1));
        let id = LinkId::new("a", "b");
        net.update_profile("a", "b", |p| p.tcp_on_down = TcpOnDown::Reset);
        assert_eq!(net.reset_epoch(&id), 0);
        net.partition(&[&["a"], &["b"]]);
        assert_eq!(net.reset_epoch(&id), 1);
        assert_eq!(net.reset_epoch(&id.reverse()), 0, "stall is the default");
    }

    #[tokio::test]
    async fn scripted_schedule_runs_in_order() {
        let net = FaultNet::new(Seed(1));
        net.schedule(
            "a",
            "b",
            Schedule::Script(vec![
                (Duration::from_millis(10), false),
                (Duration::from_millis(60), true),
            ]),
        );
        assert!(net.is_up("a", "b"));
        tokio::time::sleep(Duration::from_millis(35)).await;
        assert!(!net.is_up("a", "b") && !net.is_up("b", "a"));
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(net.is_up("a", "b"));
    }
}
