//! The acceptance run's discovery checks against the real system: nodes
//! over `mm-mail` with discovery, the real rogues, and no clients, so the
//! run founds the mesh, starts N1 to N3, lets N4 find the mesh by beacon
//! and join it, and has every rogue dial every node (design §19.3 steps 5
//! and 6). The mail checks report "not built" here; the full run is
//! `tests/acceptance.rs`.
//!
//! `cargo test -p mm-acceptance --features slow-tests --test join_and_rogues -- --nocapture`

use std::path::PathBuf;

use mm_acceptance::sut::{Part, System};
use mm_acceptance::{CheckId, Mode, Outcome, RunConfig, run, system};
use mm_testkit::Seed;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joiner_finds_the_mesh_and_rogues_are_refused() {
    let full = system::current();
    let sys = System {
        client: None,
        ..full
    };
    assert!(sys.has(Part::Beacons) && sys.has(Part::Rogue));
    let cfg = RunConfig {
        seed: Seed::from_env_or(29),
        mode: Mode::from_env(),
        data_root: PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("join-and-rogues"),
    };
    let _ = std::fs::remove_dir_all(&cfg.data_root);
    let board = run(&sys, &cfg).await;
    println!("{}", board.report());
    let checks = [
        CheckId::Genesis,
        CheckId::JoinerJoins,
        CheckId::RogueNoCert,
        CheckId::RogueUncertifiedOperator,
        CheckId::RogueStolenKit,
        CheckId::RogueStolenKitAndKey,
        CheckId::RogueRevokedViaJoiner,
    ];
    let failed: Vec<_> = checks
        .iter()
        .filter(|c| board.get(**c) != &Outcome::Pass)
        .map(|c| format!("{c}: {:?}", board.get(*c)))
        .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
