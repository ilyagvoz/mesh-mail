//! This crate's fast integration tests, built and run as one binary.
//!
//! Each file below still reads as its own test suite, but linking one
//! binary instead of one per file saves CI build time, and the files'
//! real-time waits overlap instead of running one binary after another.
//! Each file reaches the shared helpers as `crate::common` and the like.
//! The crate sets `autotests = false`, so a new file in `tests/` must be
//! added here (or as its own `[[test]]` in Cargo.toml):
//! `every_test_file_is_built` fails until it is.

// Shared helpers, built once for every file below.
mod common;

#[path = "arch_attacks.rs"]
mod arch_attacks;
#[path = "attachment_cap.rs"]
mod attachment_cap;
#[path = "design_row_31.rs"]
mod design_row_31;
#[path = "design_row_32.rs"]
mod design_row_32;
#[path = "design_row_34.rs"]
mod design_row_34;
#[path = "design_rows_18_20.rs"]
mod design_rows_18_20;
#[path = "end_to_end.rs"]
mod end_to_end;
#[path = "findings.rs"]
mod findings;
#[path = "properties.rs"]
mod properties;
#[path = "review_followups.rs"]
mod review_followups;
#[path = "sent_copy_check.rs"]
mod sent_copy_check;
#[path = "suite2.rs"]
mod suite2;
#[path = "suite2_pipeline.rs"]
mod suite2_pipeline;
#[path = "vectors.rs"]
mod vectors;
#[path = "verdict_model.rs"]
mod verdict_model;

/// Fails if a file in `tests/` is neither one of the modules above nor its
/// own `[[test]]` target, so no test silently stops being built.
#[test]
fn every_test_file_is_built() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests");
    let this = include_str!("integration.rs");
    let manifest = include_str!("../Cargo.toml");
    let mut missing = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        let Some(stem) = name.strip_suffix(".rs") else {
            continue;
        };
        if stem == "integration" {
            continue;
        }
        let as_module = format!("#[path = \"{name}\"]");
        let as_target = format!("[[test]]\nname = \"{stem}\"");
        if !this.contains(&as_module) && !manifest.contains(&as_target) {
            missing.push(name);
        }
    }
    assert!(
        missing.is_empty(),
        "tests/ files that no test target builds: {missing:?}"
    );
}
