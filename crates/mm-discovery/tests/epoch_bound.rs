//! The epoch bound (design §7.3, row 36): whatever key an allied node
//! hands on before its revocation, the rotations that follow the
//! revocation displace it. Runs over `KeyRing` and `Rotation` alone, with
//! simulated time and no network, so it is quick.

use std::collections::HashSet;

use mm_admission::beacon::DiscKey;
use mm_admission::rng::{Rng, SeededRng};
use mm_discovery::DiscoveryParams;
use mm_discovery::keys::{KeyRing, Offer, Rotation, cap_reaches, epoch_cap};

const MIN: u64 = 60_000;

/// Of `tries` keys at `epoch`, the one with the greatest hash: what an
/// insider plants so that equal-epoch rotations lose to it.
fn ground(epoch: u32, tries: usize, rng: &mut SeededRng) -> DiscKey {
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
fn at_cap(cap: u32) -> u64 {
    cap_reaches(cap, &DiscoveryParams::default()).unwrap()
}

#[test]
fn a_key_handed_on_at_the_top_epoch_is_refused() {
    let p = DiscoveryParams::default();
    let now = at_cap((1 << 24) + 400_000);
    let cap = epoch_cap(now, &p);
    let mut rng = SeededRng::new(1);
    for epoch in [u32::MAX, u32::MAX - 1, 1 << 31, cap + p.cap_grace + 1] {
        let mut ring = KeyRing::new(
            DiscKey {
                epoch: 7,
                key: [1; 32],
            },
            now,
        );
        let planted = ground(epoch, 64, &mut rng);
        assert_eq!(
            ring.offer(planted, now, &p),
            Offer::Refused,
            "epoch {epoch}"
        );
        assert_eq!(ring.epoch(), 7);
    }
}

#[test]
fn a_ground_key_at_the_cap_is_displaced_by_every_rotation() {
    // The old probe's attack at the highest epoch the rule lets an insider
    // reach: the cap of the moment, with the best hash of 4096 keys. An
    // honest node and its neighbour both took it; then the insider is
    // revoked and the honest node rotates.
    let p = DiscoveryParams::default();
    let t0 = at_cap((1 << 24) + 400_000);
    let mut rng = SeededRng::new(77);
    let planted = ground(epoch_cap(t0, &p), 4096, &mut rng);
    let trials = 1000;
    let mut displaced = 0;
    let mut waited_max = 0;
    for seed in 1000..1000 + trials {
        let mut rng = SeededRng::new(seed);
        let mut rotating = KeyRing::new(
            DiscKey {
                epoch: 7,
                key: [1; 32],
            },
            t0 - MIN,
        );
        assert_eq!(rotating.offer(planted.clone(), t0, &p), Offer::Adopted);
        let mut neighbour = KeyRing::new(
            DiscKey {
                epoch: 7,
                key: [1; 32],
            },
            t0 - MIN,
        );
        assert_eq!(neighbour.offer(planted.clone(), t0, &p), Offer::Adopted);
        // It learns of the revocation 10 s later.
        let learnt = t0 + 10_000;
        let mut rot = Rotation::default();
        rot.trigger(&rotating, learnt, &mut rng, &p);
        let mut t = learnt;
        while !rot.due(&rotating, t, &mut rng, &p) {
            t += 1000;
            assert!(t < learnt + 30 * MIN, "the rotation never came");
        }
        waited_max = waited_max.max(t - learnt);
        let next = rotating.rotate(&mut rng, t);
        assert!(next.epoch > planted.epoch);
        if neighbour.offer(next.clone(), t, &p) == Offer::Adopted {
            displaced += 1;
        }
        // The planted key handed back changes nothing now.
        assert_eq!(rotating.offer(planted.clone(), t + 1, &p), Offer::Kept);
        assert_eq!(rotating.current(), &next);
    }
    eprintln!(
        "rotations that displaced a ground key at the cap: {displaced} of {trials}; \
         longest wait after learning: {} s",
        waited_max / 1000
    );
    assert_eq!(displaced, trials);
    // The 0-10 min jitter, plus at most two minutes for the cap.
    assert!(waited_max <= 12 * MIN);
}

/// One simulated mesh: `n` honest nodes and an insider that is allied
/// until its revocation reaches each node. Returns whether the mesh ended
/// on one key, and whether the insider ever held that key.
struct Outcome {
    agreed: bool,
    insider_knows_final: bool,
    final_epoch: u32,
    plants: usize,
    /// Adoptions, by nodes that already knew of the revocation, of a key
    /// the insider held: the race the rotations must win.
    raced: usize,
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
    aware_at: u64,
    aware: bool,
    nbrs: Vec<usize>,
}

/// `top_bound`: false runs the rule as before row 36 (no cap, no gap; a
/// rotation at the top cannot raise the epoch).
fn run_mesh(seed: u64, n: usize, top_bound: bool) -> Outcome {
    let p = if top_bound {
        DiscoveryParams::default()
    } else {
        DiscoveryParams {
            epoch_cap_base: u32::MAX,
            raise_gap: std::time::Duration::ZERO,
            rotate_margin: 0,
            ..DiscoveryParams::default()
        }
    };
    let mut rng = SeededRng::new(seed);
    let mut r = |m: u64| -> u64 {
        let mut b = [0u8; 8];
        rng.fill(&mut b);
        u64::from_le_bytes(b) % m.max(1)
    };
    let t0 = at_cap((1 << 24) + 400_000);
    let start_key = DiscKey {
        epoch: 1000,
        key: [5; 32],
    };
    // A ring of honest nodes with two chords each; the insider has a
    // session with every one of them.
    let mut nodes: Vec<Node> = (0..n)
        .map(|i| Node {
            ring: KeyRing::new(start_key.clone(), t0 - 60 * MIN),
            rot: Rotation::default(),
            aware_at: u64::MAX,
            aware: false,
            nbrs: vec![(i + 1) % n, (i + n - 1) % n],
        })
        .collect();
    for i in 0..n {
        let j = r(n as u64) as usize;
        if j != i && !nodes[i].nbrs.contains(&j) {
            nodes[i].nbrs.push(j);
            nodes[j].nbrs.push(i);
        }
    }
    let revoked_at = t0 + 15 * MIN;
    for node in nodes.iter_mut() {
        node.aware_at = revoked_at + r(40 * MIN);
    }
    let mut known: HashSet<[u8; 32]> = HashSet::new();
    let mut queue: Vec<Msg> = Vec::new();
    let mut plant: Option<DiscKey> = None;
    let mut plants = 0;
    let mut raced = 0;
    let mut grind = SeededRng::new(seed ^ 0x5eed);

    fn spread(nodes: &[Node], i: usize, except: usize, now: u64, lat: u64, q: &mut Vec<Msg>) {
        let key = nodes[i].ring.current().clone();
        let mut to: Vec<usize> = nodes[i].nbrs.clone();
        // An unaware node still finds the insider allied and hands it on.
        if !nodes[i].aware {
            to.push(INSIDER);
        }
        for t in to {
            if t != except {
                q.push(Msg {
                    at: now + lat,
                    from: i,
                    to: t,
                    key: key.clone(),
                    sends_left: 6,
                    backoff: 5000,
                });
            }
        }
    }

    let end = revoked_at + 4 * 60 * MIN;
    let mut now = t0;
    while now <= end {
        // The insider, while any node still finds it allied, hands on the
        // highest key the rule lets it: the cap of the moment (as before
        // row 36: one below the top of the field), ground for its hash.
        if now.is_multiple_of(10 * 1000) && nodes.iter().any(|x| !x.aware) {
            let epoch = if top_bound {
                epoch_cap(now, &p)
            } else {
                u32::MAX - 1
            };
            let epoch = if top_bound || now < revoked_at {
                epoch
            } else {
                u32::MAX
            };
            if plant.as_ref().is_none_or(|k| k.epoch != epoch) {
                plant = Some(ground(epoch, 256, &mut grind));
                plants += 1;
            }
            let k = plant.clone().unwrap();
            known.insert(k.key);
            for (i, x) in nodes.iter().enumerate() {
                if !x.aware {
                    queue.push(Msg {
                        at: now + 500 + r(1500),
                        from: INSIDER,
                        to: i,
                        key: k.clone(),
                        sends_left: 1,
                        backoff: 5000,
                    });
                }
            }
        }
        // Learning of the revocation plans a rotation; due ones are made.
        for i in 0..n {
            if !nodes[i].aware && now >= nodes[i].aware_at {
                nodes[i].aware = true;
                let x = &mut nodes[i];
                x.rot.trigger(&x.ring, now, &mut grind, &p);
            }
            let x = &mut nodes[i];
            if x.rot.due(&x.ring, now, &mut grind, &p) {
                if top_bound || x.ring.epoch() < u32::MAX {
                    x.ring.rotate(&mut grind, now);
                } else {
                    // As before row 36: at the top the epoch saturates and
                    // a rotation wins only on its hash.
                    let k = DiscKey::generate(u32::MAX, &mut grind);
                    let mut fresh = KeyRing::new(k, now);
                    std::mem::swap(&mut x.ring, &mut fresh);
                }
                let lat = 50 + r(2000);
                spread(&nodes, i, usize::MAX, now, lat, &mut queue);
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
            let answer = nodes[m.to].ring.offer(m.key.clone(), now, &p);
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
                _ => {}
            }
        }
        now += 1000;
    }
    let first = nodes[0].ring.current().clone();
    Outcome {
        agreed: nodes.iter().all(|x| x.ring.current() == &first),
        insider_knows_final: known.contains(&first.key),
        final_epoch: first.epoch,
        plants,
        raced,
    }
}

#[test]
fn a_mesh_ends_on_a_key_the_revoked_insider_never_held() {
    // 5, 12 and 30 honest nodes; the insider has a session with each, hands on a
    // ground key at the cap every 10 s while any node still finds it
    // allied, and hears every key an unaware node hands on. Nodes learn of
    // its revocation at random over 40 minutes.
    let mut runs = 0;
    let mut kept_by_insider = 0;
    let mut split = 0;
    let mut plants = 0;
    let mut raced = 0;
    for (n, seed) in [5, 12, 30]
        .into_iter()
        .flat_map(|n| (0..20).map(move |s| (n, s)))
    {
        runs += 1;
        let o = run_mesh(seed, n, true);
        plants += o.plants;
        raced += o.raced;
        if !o.agreed {
            split += 1;
        }
        if o.insider_knows_final {
            kept_by_insider += 1;
        }
        assert!(o.final_epoch > 1000);
    }
    eprintln!(
        "with the epoch bound: {runs} meshes, {plants} keys planted; \
         {raced} taken after the revocation was known, through unaware nodes; \
         ended on a key the insider held: {kept_by_insider}; not agreed: {split}"
    );
    assert!(raced > 0, "the model exercises the race");
    assert_eq!(kept_by_insider, 0);
    assert_eq!(split, 0);
}

#[test]
fn without_the_bound_the_same_mesh_can_end_on_the_insiders_key() {
    // The same runs with the rule as before row 36: the insider plants one
    // below the top and then the top itself. The model shows the fault, so
    // the test above is not passing for want of an attack.
    let runs = 40;
    let mut kept_by_insider = 0;
    for seed in 0..runs {
        if run_mesh(seed, 12, false).insider_knows_final {
            kept_by_insider += 1;
        }
    }
    eprintln!("without the bound: ended on a key the insider held: {kept_by_insider} of {runs}");
    assert!(kept_by_insider > 0);
}
