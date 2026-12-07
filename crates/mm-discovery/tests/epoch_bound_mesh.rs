//! Long runs of the epoch-bound model (design §7.3, row 36; the model is
//! in `epoch_sim`). Slow: run with `--features slow-tests`.

mod epoch_sim;

use epoch_sim::{MIN, Opts, tally};

fn sizes() -> impl Iterator<Item = (usize, u64)> {
    [5, 12, 30]
        .into_iter()
        .flat_map(|n| (0..20).map(move |s| (n, s)))
}

#[test]
fn a_mesh_ends_on_a_key_the_revoked_insider_never_held() {
    // 5, 12 and 30 honest nodes, 20 runs each, with an earlier vote and
    // clocks up to five minutes off. The insider has a session with every
    // node and hears every key an unaware node hands on. Nodes learn of
    // its revocation at random over 40 minutes.
    for timed in [false, true] {
        let o = Opts {
            earlier_vote: true,
            skew_ms: 5 * MIN,
            timed,
            ..Opts::default()
        };
        let t = tally(sizes(), o);
        eprintln!(
            "with the epoch bound, {}: {} meshes, {} keys planted; {} taken after the \
             revocation was known, through unaware nodes; ended on a key the insider \
             held: {}; not agreed: {}",
            if timed {
                "a key timed to land a second before each node learns"
            } else {
                "keys at the cap every 10 s"
            },
            t.runs,
            t.plants,
            t.raced,
            t.kept_by_insider,
            t.split
        );
        if !timed {
            assert!(t.raced > 0, "the model exercises the race");
        }
        assert_eq!(t.kept_by_insider, 0);
        assert_eq!(t.split, 0);
        assert!(t.min_final_epoch > 1000);
    }
}

#[test]
fn clocks_up_to_an_hour_apart_still_end_on_a_fresh_key() {
    // Clocks up to 30 minutes off either way: keys above a peer's cap are
    // answered "later" or refused, and refused ones are offered again an
    // hour later.
    for timed in [false, true] {
        let o = Opts {
            earlier_vote: true,
            skew_ms: 30 * MIN,
            timed,
            ..Opts::default()
        };
        let t = tally(
            [5, 12]
                .into_iter()
                .flat_map(|n| (0..10).map(move |s| (n, s))),
            o,
        );
        eprintln!(
            "clocks up to an hour apart, timed {timed}: ended on a key the insider held: {} \
             of {}; not agreed: {}",
            t.kept_by_insider, t.runs, t.split
        );
        assert_eq!(t.kept_by_insider, 0);
        assert_eq!(t.split, 0);
    }
}

#[test]
fn without_the_bound_the_same_mesh_can_end_on_the_insiders_key() {
    // The rule as before row 36: the insider plants one below the top and
    // then the top itself. The model shows the fault, so the test above is
    // not passing for want of an attack.
    let o = Opts {
        old_rule: true,
        ..Opts::default()
    };
    let t = tally((0..40).map(|s| (12, s)), o);
    eprintln!(
        "without the bound: ended on a key the insider held: {} of {}; not agreed: {}",
        t.kept_by_insider, t.runs, t.split
    );
    assert!(t.kept_by_insider > 0);
}

#[test]
fn without_the_rebase_a_timed_key_can_outlast_the_rotations() {
    // The bound as first written: a revocation learned while a rotation is
    // already planned leaves the plan's baseline where it was, so taking
    // the insider's timed key cancels the plan.
    let o = Opts {
        earlier_vote: true,
        timed: true,
        no_rebase: true,
        ..Opts::default()
    };
    let t = tally((0..40).map(|s| (12, s)), o);
    eprintln!(
        "without the re-base: ended on a key the insider held: {} of {}; not agreed: {}",
        t.kept_by_insider, t.runs, t.split
    );
    assert!(t.kept_by_insider > 0);
}
