//! The epoch bound (design §7.3, row 36): whatever key an allied node
//! hands on before its revocation, the rotations that follow the
//! revocation displace it. Runs over `KeyRing` and `Rotation` alone, with
//! simulated time and no network, so it is quick. The long runs of the
//! same model are in `epoch_bound_mesh` (slow tests).

use crate::epoch_sim;

use epoch_sim::{MIN, Opts, at_cap, ground, tally};
use mm_admission::beacon::DiscKey;
use mm_admission::rng::SeededRng;
use mm_discovery::DiscoveryParams;
use mm_discovery::keys::{KeyRing, Offer, Rotation, epoch_cap};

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
    let top = ground(u32::MAX, 4096, &mut rng);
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
        // It tries the top of the field first: refused.
        assert_eq!(rotating.offer(top.clone(), t0, &p), Offer::Refused);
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

#[test]
fn a_small_mesh_ends_on_a_key_the_revoked_insider_never_held() {
    // A few short runs of the model in `epoch_sim`, with an earlier vote
    // and clocks up to five minutes off: an insider that hands on keys at
    // the cap every 10 s, and one that times a key at each node's cap to
    // land a second before the node learns of the revocation.
    let cases = || [5, 8].into_iter().flat_map(|n| (0..3).map(move |s| (n, s)));
    for timed in [false, true] {
        let o = Opts {
            earlier_vote: true,
            skew_ms: 5 * MIN,
            timed,
            ..Opts::default()
        };
        let t = tally(cases(), o);
        eprintln!("{o:?}: {t:?}");
        assert_eq!(t.kept_by_insider, 0);
        assert_eq!(t.split, 0);
        assert!(t.min_final_epoch > 1000);
    }
}
