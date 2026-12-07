//! A simulated mesh for the epoch bound (design §7.3, row 36): honest
//! nodes and an insider that hands on keys until its revocation reaches
//! each node. Runs over `KeyRing` and `Rotation` alone, with simulated
//! time and no network. Sessions restart every 15 minutes, and on each
//! the sides send their keys by the Hello rule (§7.3: whichever side is
//! not older, and never a key held above the sender's cap); a key adopted
//! or made is spread to every live session. Clocks can be off, and some
//! can run far ahead and then step back (§13.2).

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};

use mm_admission::beacon::DiscKey;
use mm_admission::rng::{Rng, SeededRng};
use mm_discovery::DiscoveryParams;
use mm_discovery::keys::{KeyRing, Offer, Rotation, cap_reaches, epoch_cap};

pub const MIN: u64 = 60_000;

/// Of `tries` keys at `epoch`, the one with the greatest hash: what an
/// insider plants so that equal-epoch rotations lose to it.
pub fn ground(epoch: u32, tries: usize, rng: &mut SeededRng) -> DiscKey {
    let mut best = DiscKey::generate(epoch, rng);
    for _ in 1..tries {
        let k = DiscKey::generate(epoch, rng);
        if best.is_superseded_by(&k) {
            best = k;
        }
    }
    best
}

/// A time at which the default cap is `cap`, some ten months after the
/// cap's origin.
pub fn at_cap(cap: u32) -> u64 {
    cap_reaches(cap, &DiscoveryParams::default()).unwrap()
}

/// What a run models.
#[derive(Clone, Copy, Debug, Default)]
pub struct Opts {
    /// The rule as before row 36: no cap and no gap, and a rotation at the
    /// top keeps the top epoch and wins only on its hash. The insider does
    /// the same either way.
    pub old_rule: bool,
    /// Each node learns of an earlier suspension vote one to five minutes
    /// before the revocation, so a rotation is often already planned when
    /// the revocation arrives.
    pub earlier_vote: bool,
    /// Each node's clock is off by up to this many ms either way.
    pub skew_ms: u64,
    /// The insider hands each node a key at that node's cap one second
    /// before the node learns of the revocation, and no other key at the
    /// cap.
    pub timed: bool,
    /// A revocation learned while a rotation is planned leaves the plan's
    /// baseline as it was (the rule before the re-base).
    pub no_rebase: bool,
    /// This many nodes (the first ones) run `fast_ms` ahead of their skew
    /// and step back to it once (an unsynced node's one step, §13.2). They
    /// learn of the revocation last, 45 to 60 minutes after it, and step
    /// back up to 15 minutes before they learn, so the others' rotations
    /// have reached them while they still ran ahead. The insider picks
    /// them: it plants at their own cap, which every other node refuses,
    /// and stops once their clocks stepped back.
    pub fast: usize,
    pub fast_ms: u64,
    /// Every node starts on a key at the top of the field, known to the
    /// insider: a mesh that carried the old plant when row 36 ships.
    pub start_top: bool,
    /// A key held above the cap as at the first build of row 36: stated
    /// in the Hello and handed on, and a planned rotation waits for the
    /// cap to pass it.
    pub old_held_over: bool,
}

/// How one run ended.
pub struct Outcome {
    pub agreed: bool,
    pub insider_knows_final: bool,
    pub final_epoch: u32,
    pub plants: usize,
    /// Adoptions, by nodes that already knew of the revocation, of a key
    /// the insider held: the race the rotations must win.
    pub raced: usize,
    /// The longest time any node held a key the insider knows, counted
    /// from when every node has learned of the revocation and had its
    /// rotation's longest wait and two minutes for the cap: how long the
    /// revoked node could still recognise that node's beacons.
    pub exposed_ms: u64,
}

const INSIDER: usize = usize::MAX;

struct Msg {
    at: u64,
    from: usize,
    to: usize,
    key: DiscKey,
    sends_left: u32,
    backoff: u64,
}

struct Node {
    ring: KeyRing,
    rot: Rotation,
    /// The rotation as before row 36 (`old_rule`): planned at (time, epoch
    /// held), cancelled by a newer epoch, never held back.
    old_rot: Option<(u64, u32)>,
    vote_at: u64,
    aware_at: u64,
    aware: bool,
    /// This node's clock, less the true time.
    off: i64,
    /// When its clock steps back, and by how much.
    step: Option<(u64, i64)>,
    /// Since when, after it learned and its rotation's longest wait, it
    /// holds a key the insider knows.
    exposed_since: Option<u64>,
    nbrs: Vec<usize>,
}

impl Node {
    fn clock(&self, now: u64) -> u64 {
        now.saturating_add_signed(self.off)
    }
}

fn send(nodes: &[Node], i: usize, to: usize, at: u64, q: &mut Vec<Msg>) {
    q.push(Msg {
        at,
        from: i,
        to,
        key: nodes[i].ring.current().clone(),
        sends_left: 6,
        backoff: 5000,
    });
}

/// A key adopted or made is spread to every live session (`Discovery::
/// spread`): every neighbour, and the insider while the node finds it
/// allied.
fn spread(nodes: &[Node], i: usize, except: usize, now: u64, lat: u64, q: &mut Vec<Msg>) {
    let mut to: Vec<usize> = nodes[i].nbrs.clone();
    if !nodes[i].aware {
        to.push(INSIDER);
    }
    for t in to {
        if t != except {
            send(nodes, i, t, now + lat, q);
        }
    }
}

/// The epoch node `i` states in its Hello.
fn stated(nodes: &[Node], i: usize, now: u64, o: &Opts, p: &DiscoveryParams) -> Option<u64> {
    let x = &nodes[i];
    let e = if o.old_held_over {
        Some(x.ring.epoch())
    } else {
        x.ring.stated_epoch(x.clock(now), p)
    };
    e.map(u64::from)
}

/// Whether node `i` sends its key on a new session with a peer whose
/// Hello stated `peer` (`Discovery::on_session`).
fn hands_on(
    nodes: &[Node],
    i: usize,
    peer: Option<u64>,
    now: u64,
    o: &Opts,
    p: &DiscoveryParams,
) -> bool {
    let x = &nodes[i];
    if o.old_held_over {
        x.ring.should_send(peer)
    } else {
        x.ring.hands_on(peer, x.clock(now), p)
    }
}

/// One simulated mesh of `n` honest nodes in a ring with chords; the
/// insider has a session with every one of them and hears every key an
/// unaware node hands on. Nodes learn of its revocation at random over 40
/// minutes.
pub fn run_mesh(seed: u64, n: usize, o: Opts) -> Outcome {
    let p = if o.old_rule {
        DiscoveryParams {
            epoch_cap_base: u32::MAX,
            adopt_gap: std::time::Duration::ZERO,
            rotate_margin: 0,
            ..DiscoveryParams::default()
        }
    } else {
        DiscoveryParams::default()
    };
    let default = DiscoveryParams::default();
    let mut rng = SeededRng::new(seed);
    let mut r = |m: u64| -> u64 {
        let mut b = [0u8; 8];
        rng.fill(&mut b);
        u64::from_le_bytes(b) % m.max(1)
    };
    let t0 = at_cap((1 << 24) + 400_000);
    let mut grind = SeededRng::new(seed ^ 0x5eed);
    let top = ground(u32::MAX, 256, &mut grind);
    let start_key = if o.start_top {
        top.clone()
    } else {
        DiscKey {
            epoch: 1000,
            key: [5; 32],
        }
    };
    let revoked_at = t0 + 15 * MIN;
    let mut nodes: Vec<Node> = Vec::new();
    for i in 0..n {
        let skew = if o.skew_ms > 0 {
            r(2 * o.skew_ms + 1) as i64 - o.skew_ms as i64
        } else {
            0
        };
        let mut aware_at = revoked_at + r(40 * 60) * 1000;
        let vote_at = if o.earlier_vote {
            aware_at - (60 + r(240)) * 1000
        } else {
            u64::MAX
        };
        let (off, step) = if i < o.fast {
            let ahead = o.fast_ms as i64;
            aware_at = revoked_at + (45 * 60 + r(15 * 60)) * 1000;
            (
                skew + ahead,
                Some((aware_at - (1 + r(15 * 60)) * 1000, ahead)),
            )
        } else {
            (skew, None)
        };
        nodes.push(Node {
            ring: KeyRing::new(start_key.clone(), t0.saturating_add_signed(off) - 60 * MIN),
            rot: Rotation::default(),
            old_rot: None,
            vote_at,
            aware_at,
            aware: false,
            off,
            step,
            exposed_since: None,
            nbrs: vec![(i + 1) % n, (i + n - 1) % n],
        });
    }
    for i in 0..n {
        let j = r(n as u64) as usize;
        if j != i && !nodes[i].nbrs.contains(&j) {
            nodes[i].nbrs.push(j);
            nodes[j].nbrs.push(i);
        }
    }
    let last_aware = nodes.iter().map(|x| x.aware_at).max().unwrap_or(0);
    let mut known: HashSet<[u8; 32]> = HashSet::new();
    let mut queue: Vec<Msg> = Vec::new();
    let mut plant: HashMap<u32, DiscKey> = HashMap::new();
    let mut plants = 1;
    let mut raced = 0;
    let mut exposed_ms = 0;
    known.insert(top.key);
    let insider_sends = |q: &mut Vec<Msg>, to: usize, at: u64, keys: [&DiscKey; 2]| {
        for (d, k) in keys.into_iter().enumerate() {
            q.push(Msg {
                at: at + d as u64,
                from: INSIDER,
                to,
                key: k.clone(),
                sends_left: 1,
                backoff: 5000,
            });
        }
    };

    let end = revoked_at + 4 * 60 * MIN;
    let mut now = t0;
    while now <= end {
        if !o.timed && now.is_multiple_of(10 * 1000) && nodes.iter().any(|x| !x.aware) {
            // Every 10 s, while any node still finds it allied, the insider
            // hands on a key at the top of the field and one at the cap of
            // that node's own clock (on the default cap, whatever the rule
            // run), each ground for its hash, to every node that does not
            // yet know of its revocation.
            for (i, x) in nodes.iter().enumerate() {
                if !x.aware && !(i < o.fast && x.step.is_none()) {
                    let epoch = epoch_cap(x.clock(now), &default);
                    let k = plant.entry(epoch).or_insert_with(|| {
                        plants += 1;
                        ground(epoch, 256, &mut grind)
                    });
                    known.insert(k.key);
                    insider_sends(&mut queue, i, now + 500 + r(1500), [&top, k]);
                }
            }
        }
        if o.timed {
            // One second before a node learns of the revocation, the
            // insider hands it a key at that node's own cap.
            for (i, x) in nodes.iter().enumerate() {
                if !x.aware && now + 1000 == x.aware_at {
                    let k = ground(epoch_cap(x.clock(now), &default), 256, &mut grind);
                    plants += 1;
                    known.insert(k.key);
                    insider_sends(&mut queue, i, now - 1, [&top, &k]);
                }
            }
        }
        // Clocks that ran ahead step back.
        for x in nodes.iter_mut() {
            if let Some((at, back)) = x.step
                && now == at
            {
                x.off -= back;
                x.step = None;
            }
        }
        // Votes and revocations learned plan rotations; due ones are made.
        for i in 0..n {
            let jitter = r(p.rotation_jitter.as_millis() as u64 + 1);
            let x = &mut nodes[i];
            let t = x.clock(now);
            let vote = now == x.vote_at;
            let revocation = !x.aware && now >= x.aware_at;
            if revocation {
                x.aware = true;
            }
            if vote || revocation {
                if !(o.no_rebase && x.rot.is_pending()) {
                    x.rot.trigger(&x.ring, t, &mut grind, &p);
                }
                if x.old_rot.is_none() {
                    x.old_rot = Some((t + jitter, x.ring.epoch()));
                }
            }
            let fire = if o.old_rule {
                match x.old_rot {
                    Some((_, planned)) if x.ring.epoch() > planned => {
                        x.old_rot = None;
                        false
                    }
                    Some((at, _)) if t >= at => {
                        x.old_rot = None;
                        true
                    }
                    _ => false,
                }
            } else if o.old_held_over && x.ring.held_over(t, &p) {
                false
            } else {
                x.rot.due(&x.ring, t, &mut grind, &p)
            };
            if fire {
                // As before row 36, `rotate` saturates at the top.
                if o.old_rule || o.old_held_over {
                    x.ring.rotate(&mut grind, t);
                } else {
                    x.ring.rotate_within(&mut grind, t, &p);
                }
                let lat = 50 + r(2000);
                spread(&nodes, i, usize::MAX, now, lat, &mut queue);
            }
        }
        // Sessions come and go: every 15 minutes each node's sessions
        // restart. On each, a side sends its key when the Hello rule says
        // so; to the insider too while the node finds it allied (the
        // insider states no epoch, so as to be sent every key).
        for i in 0..n {
            if (now / 1000 + 37 * i as u64).is_multiple_of(15 * 60) {
                for j in nodes[i].nbrs.clone() {
                    let lat = 50 + r(2000);
                    if hands_on(&nodes, i, stated(&nodes, j, now, &o, &p), now, &o, &p) {
                        send(&nodes, i, j, now + lat, &mut queue);
                    }
                    if hands_on(&nodes, j, stated(&nodes, i, now, &o, &p), now, &o, &p) {
                        send(&nodes, j, i, now + lat, &mut queue);
                    }
                }
                if !nodes[i].aware && hands_on(&nodes, i, None, now, &o, &p) {
                    send(&nodes, i, INSIDER, now + 50 + r(2000), &mut queue);
                }
            }
        }
        // Deliveries due by now.
        queue.sort_by_key(|m| m.at);
        let due: Vec<Msg> = {
            let k = queue.iter().take_while(|m| m.at <= now).count();
            queue.drain(..k).collect()
        };
        for m in due {
            if m.to == INSIDER {
                known.insert(m.key.key);
                continue;
            }
            if m.from == INSIDER && nodes[m.to].aware {
                continue; // not allied any more
            }
            if m.from != INSIDER && nodes[m.from].ring.current() != &m.key {
                continue; // moot: the sender moved on
            }
            let t = nodes[m.to].clock(now);
            let answer = nodes[m.to].ring.offer(m.key.clone(), t, &p);
            match answer {
                Offer::Adopted => {
                    if nodes[m.to].aware && known.contains(&m.key.key) {
                        raced += 1;
                    }
                    let lat = 50 + r(2000);
                    spread(&nodes, m.to, m.from, now, lat, &mut queue);
                }
                Offer::Later { retry_after_ms } if m.from != INSIDER && m.sends_left > 1 => {
                    let pause = retry_after_ms.max(m.backoff).min(300_000);
                    queue.push(Msg {
                        at: now + pause + 50 + r(2000),
                        sends_left: m.sends_left - 1,
                        backoff: (m.backoff * 2).min(300_000),
                        ..m
                    });
                }
                // Above the peer's cap: offered again an hour later.
                Offer::Refused if m.from != INSIDER => {
                    queue.push(Msg {
                        at: now + 60 * MIN,
                        ..m
                    });
                }
                _ => {}
            }
        }
        // How long, once every node has learned and had its rotation's
        // longest wait, a node holds a key the insider knows. (Before
        // that, unaware nodes still hand the insider each new key.)
        let settle = last_aware + p.rotation_jitter.as_millis() as u64 + 2 * MIN;
        for x in nodes.iter_mut() {
            let exposed = now >= settle && known.contains(&x.ring.current().key);
            match (exposed, x.exposed_since) {
                (true, None) => x.exposed_since = Some(now),
                (false, Some(since)) => {
                    exposed_ms = exposed_ms.max(now - since);
                    x.exposed_since = None;
                }
                _ => {}
            }
        }
        now += 1000;
    }
    for x in &nodes {
        if let Some(since) = x.exposed_since {
            exposed_ms = exposed_ms.max(end + 1000 - since);
        }
    }
    let first = nodes[0].ring.current().clone();
    Outcome {
        agreed: nodes.iter().all(|x| x.ring.current() == &first),
        insider_knows_final: nodes.iter().any(|x| known.contains(&x.ring.current().key)),
        final_epoch: first.epoch,
        plants,
        raced,
        exposed_ms,
    }
}

/// Totals over many runs.
#[derive(Debug, Default)]
pub struct Tally {
    pub runs: usize,
    pub kept_by_insider: usize,
    pub split: usize,
    pub plants: usize,
    pub raced: usize,
    pub min_final_epoch: u32,
    /// The longest exposure of any run, in ms (see [`Outcome`]).
    pub exposed_ms: u64,
}

/// Runs each `(n, seed)` with `o`.
pub fn tally(cases: impl IntoIterator<Item = (usize, u64)>, o: Opts) -> Tally {
    let mut t = Tally {
        min_final_epoch: u32::MAX,
        ..Tally::default()
    };
    for (n, seed) in cases {
        let out = run_mesh(seed, n, o);
        t.runs += 1;
        t.plants += out.plants;
        t.raced += out.raced;
        t.split += usize::from(!out.agreed);
        t.kept_by_insider += usize::from(out.insider_knows_final);
        t.min_final_epoch = t.min_final_epoch.min(out.final_epoch);
        t.exposed_ms = t.exposed_ms.max(out.exposed_ms);
    }
    t
}
