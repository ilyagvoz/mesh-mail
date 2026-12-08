//! The mission's acceptance run (design §19.3) against the system as built
//! so far. It prints one score line and writes the board to
//! `target/acceptance/score.json`. A check that is built and fails fails this
//! test; checks not built yet do not.
//!
//! Run it alone, with its report: `cargo test -p mm-acceptance --test
//! acceptance -- --nocapture`. `MM_TEST_SEED` picks the seed and
//! `MM_ACCEPT_MODE=full` the longer run. `RUST_LOG` (for example
//! `mm_node=debug,mm_acceptance=info`) logs what the nodes and the run did,
//! to stderr.

use std::io::Write as _;
use std::path::PathBuf;

use mm_acceptance::{Mode, RunConfig, run, system};
use mm_testkit::Seed;

/// `target/acceptance/score.json`, beside Cargo's `target/tmp`.
fn score_path() -> PathBuf {
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    tmp.parent()
        .unwrap_or(&tmp)
        .join("acceptance")
        .join("score.json")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acceptance_scoreboard() {
    // With RUST_LOG set, the nodes' and the run's events go to stderr.
    mm_acceptance::trace_log::init_from_env();
    let cfg = RunConfig {
        seed: Seed::from_env_or(19),
        mode: Mode::from_env(),
        data_root: PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("acceptance-run"),
    };
    let board = run(&system::current(), &cfg).await;
    let path = score_path();
    board
        .write_json(&path)
        .unwrap_or_else(|e| panic!("writing {}: {e}", path.display()));
    println!("{}", board.report());
    println!("score written to {}", path.display());
    // Straight to stderr, past the test harness's capture, so the score
    // line shows in every run's log without --nocapture.
    let _ = writeln!(std::io::stderr(), "{}", board.line());
    assert_eq!(
        board.failed(),
        0,
        "built checks failed:\n{}",
        board.report()
    );
}
