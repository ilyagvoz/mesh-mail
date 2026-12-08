//! A key held above the node's own epoch cap (design §7.3, row 36) counts
//! as no key: the node states no epoch in its Hello and hands the key on
//! to nobody, so its peers send theirs, and it plans a rotation that makes
//! a fresh key just under its cap. Before this, peers saw the held epoch
//! as newest and never sent, and the node would not rotate until its cap
//! passed the key: a node whose clock ran a day ahead kept a revoked
//! node's key for a day after its clock was put right. Quick: simulated
//! time, no network.

use crate::epoch_sim;

use epoch_sim::{MIN, Opts, at_cap, ground, tally};
use mm_admission::beacon::DiscKey;
use mm_admission::rng::SeededRng;
use mm_discovery::DiscoveryParams;
use mm_discovery::keys::{KeyRing, Offer, Rotation, epoch_cap};

const DAY: u64 = 24 * 60 * MIN;

/// A session between `a` and `b` comes up: each side sends its key when
/// the other's Hello allows (`Discovery::on_session`).
fn session(a: &mut KeyRing, ta: u64, b: &mut KeyRing, tb: u64, p: &DiscoveryParams) {
    let (sa, sb) = (a.stated_epoch(ta, p), b.stated_epoch(tb, p));
    if b.hands_on(sa.map(u64::from), tb, p) {
        let _ = a.offer(b.current().clone(), ta, p);
    }
    if a.hands_on(sb.map(u64::from), ta, p) {
        let _ = b.offer(a.current().clone(), tb, p);
    }
}

/// The check's case: node A's clock runs a day ahead (§13.2's unsynced
/// node). The insider, still allied, hands A a key at A's cap, which A's
/// peer B refuses. B learns of the revocation first and rotates; its key
/// reaches A while A still runs ahead, so A keeps its higher one. Then A
/// learns, and a minute later its clock is put right. Sessions come up
/// every minute and follow the Hello rule. A must leave the insider's key
/// within its rotation's longest wait, though nothing more is spread.
#[test]
fn a_node_whose_clock_ran_a_day_ahead_leaves_the_insiders_key_once_corrected() {
    let p = DiscoveryParams::default();
    let true_now = at_cap((1 << 24) + 400_000);
    let mut rng = SeededRng::new(9);
    let honest = DiscKey {
        epoch: 1000,
        key: [5; 32],
    };
    let a_clock = |t: u64| t + DAY;
    let mut a = KeyRing::new(honest.clone(), a_clock(true_now) - MIN);
    let mut b = KeyRing::new(honest.clone(), true_now - MIN);
    let planted = ground(epoch_cap(a_clock(true_now), &p), 256, &mut rng);
    assert_eq!(
        a.offer(planted.clone(), a_clock(true_now), &p),
        Offer::Adopted
    );
    assert_eq!(b.offer(planted.clone(), true_now, &p), Offer::Refused);
    // B learns, rotates, and spreads its key to A, which keeps its own.
    let mut rot_b = Rotation::default();
    rot_b.trigger(&b, true_now, &mut rng, &p);
    let mut t = true_now;
    while !rot_b.due(&b, t, &mut rng, &p) {
        t += 1000;
    }
    let bk = b.rotate_within(&mut rng, t, &p);
    assert_eq!(a.offer(bk.clone(), a_clock(t), &p), Offer::Kept);
    // A learns; its clock steps back a minute later.
    let learnt = t + MIN;
    let mut rot_a = Rotation::default();
    rot_a.trigger(&a, a_clock(learnt), &mut rng, &p);
    let mut left_at = None;
    t = learnt;
    while t < learnt + 60 * MIN {
        let ta = if t < learnt + MIN { a_clock(t) } else { t };
        if rot_a.due(&a, ta, &mut rng, &p) {
            a.rotate_within(&mut rng, ta, &p);
            let _ = b.offer(a.current().clone(), t, &p);
        }
        if t.is_multiple_of(MIN) {
            session(&mut a, ta, &mut b, t, &p);
        }
        if left_at.is_none() && a.current() != &planted {
            left_at = Some(t);
        }
        t += 1000;
    }
    let left = left_at.expect("A left the insider's key") - learnt;
    eprintln!("A left the insider's key {} s after learning", left / 1000);
    // At most the minute it still ran ahead and its rotation's wait.
    assert!(left <= MIN + p.rotation_jitter.as_millis() as u64);
    assert_ne!(a.current(), &planted);
    assert_ne!(b.current(), &planted);
    assert_eq!(a.current(), b.current(), "A and B agree");
    assert!(!a.held_over(t, &p));
}

/// The Hello rule alone, with no rotation planned: a node holding a key
/// above its cap states no epoch, so its peer sends, and it takes the
/// peer's key at the first session.
#[test]
fn a_held_over_key_is_replaced_at_the_first_session() {
    let p = DiscoveryParams::default();
    let now = at_cap((1 << 24) + 400_000);
    let mut rng = SeededRng::new(10);
    let planted = ground(epoch_cap(now + DAY, &p), 256, &mut rng);
    let mut a = KeyRing::new(planted.clone(), now);
    let mut b = KeyRing::new(
        DiscKey {
            epoch: 1001,
            key: [6; 32],
        },
        now,
    );
    assert_eq!(a.stated_epoch(now, &p), None);
    session(&mut a, now, &mut b, now, &p);
    assert_eq!(a.current(), b.current());
    assert_eq!(b.epoch(), 1001, "B did not take the held-over key");
}

/// A mesh where every node holds a key at the top of the field (one that
/// carried the old plant when row 36 ships): the revocation's rotations,
/// or the held-over keys' own, leave it within the rotation's wait.
#[test]
fn a_mesh_that_all_holds_a_key_above_the_cap_leaves_it() {
    let p = DiscoveryParams::default();
    let now = at_cap((1 << 24) + 400_000);
    let mut rng = SeededRng::new(3);
    let top = ground(u32::MAX, 256, &mut rng);
    let mut nodes: Vec<KeyRing> = (0..3).map(|_| KeyRing::new(top.clone(), now)).collect();
    let mut rots: Vec<Rotation> = (0..3).map(|_| Rotation::default()).collect();
    for (r, k) in rots.iter_mut().zip(&nodes) {
        r.trigger(k, now, &mut rng, &p);
    }
    let mut t = now;
    while t <= now + 15 * MIN {
        for i in 0..3 {
            if rots[i].due(&nodes[i], t, &mut rng, &p) {
                let k = nodes[i].rotate_within(&mut rng, t, &p);
                assert!(k.epoch <= epoch_cap(t, &p) - p.rotate_margin);
                for (j, n) in nodes.iter_mut().enumerate() {
                    if j != i {
                        let _ = n.offer(k.clone(), t, &p);
                    }
                }
            }
        }
        if t.is_multiple_of(MIN) {
            for i in 0..3 {
                for j in i + 1..3 {
                    let (x, y) = nodes.split_at_mut(j);
                    session(&mut x[i], t, &mut y[0], t, &p);
                }
            }
        }
        t += 1000;
    }
    assert!(nodes.iter().all(|n| n.current() != &top));
    assert!(nodes.iter().all(|n| n.current() == nodes[0].current()));
    assert!(nodes.iter().all(|n| !n.held_over(t, &p)));
}

/// The model with clocks that ran a day ahead and step back once, and an
/// insider planting at each node's own cap: no mesh ends on its key, and
/// no node keeps one long past its rotation. The same model with a
/// held-over key treated as at the first build of row 36 keeps the key.
#[test]
fn in_the_model_a_clock_that_stepped_back_keeps_no_insider_key() {
    let cases = || (0..4).map(|s| (6, s));
    let base = Opts {
        earlier_vote: true,
        skew_ms: 5 * MIN,
        fast: 2,
        fast_ms: DAY,
        ..Opts::default()
    };
    let now = tally(cases(), base);
    let before = tally(
        cases(),
        Opts {
            old_held_over: true,
            ..base
        },
    );
    eprintln!("a day ahead, then a step back: {now:?}");
    eprintln!("same, held-over key as at the first build: {before:?}");
    assert_eq!(now.kept_by_insider, 0);
    assert_eq!(now.split, 0);
    assert!(now.exposed_ms <= MIN, "{} ms", now.exposed_ms);
    assert!(before.kept_by_insider > 0);
    assert!(before.exposed_ms >= 2 * 60 * MIN);
}
