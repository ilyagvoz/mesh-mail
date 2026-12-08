//! Rogue (e) against the joiner alone, before it has met the mesh (design
//! v1.4 §19.3 step 6, row 14): the real node, started from N4's join kit
//! with no other node running, and the real rogue. N4 must refuse it with
//! 0x11 from what its kit carries, the operator's Revocation of R5 with the
//! certificates it rests on, and the rogue must learn nothing: no AuthAccept,
//! no byte and no stream frame, nothing stored in N4's trust store.
//!
//! In the full run (`tests/acceptance.rs`) rogue (e) dials N4 only after N4
//! has joined and synced, so there its refusal may rest on what the mesh
//! told it; this case takes the sync away.
//!
//! Rogue (a) dials it too, and must get 0x10, so a joiner that answers 0x11
//! to everyone before it has synced does not pass; with `--features
//! slow-tests`, rogues (b) to (d) as well.
//!
//! `cargo test -p mm-acceptance --test integration lone_joiner -- --nocapture`

use std::path::PathBuf;

use mm_acceptance::scenario::lone_joiner_rogues;
use mm_acceptance::sut::{Part, RogueVariant, System};
use mm_acceptance::{Mode, RunConfig, system};
use mm_testkit::Seed;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lone_joiner_refuses_rogues_from_its_kit_alone() {
    let full = system::current();
    let sys = System {
        client: None,
        ..full
    };
    assert!(sys.has(Part::Node) && sys.has(Part::Rogue));
    let cfg = RunConfig {
        seed: Seed::from_env_or(31),
        mode: Mode::from_env(),
        data_root: PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("lone-joiner"),
    };
    // CI runs rogue (a), which must get 0x10, so a joiner that answers
    // 0x11 to everyone does not pass, and rogue (e) (a few seconds each);
    // with the slow suites every rogue dials the lone joiner (about 15 s).
    let variants: &[RogueVariant] = if cfg!(feature = "slow-tests") {
        &RogueVariant::ALL
    } else {
        &[RogueVariant::NoCert, RogueVariant::RevokedViaJoiner]
    };
    let results = lone_joiner_rogues(&sys, &cfg, variants)
        .await
        .expect("N4 started alone");
    let failed: Vec<_> = results
        .iter()
        .filter_map(|(v, r)| r.as_ref().err().map(|e| format!("{v:?}: {e}")))
        .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
