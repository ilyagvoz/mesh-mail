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

#[path = "admission.rs"]
mod admission;
#[path = "chain_links.rs"]
mod chain_links;
#[path = "net.rs"]
mod net;
#[path = "review_followups.rs"]
mod review_followups;
#[path = "review_pr8.rs"]
mod review_pr8;
#[path = "review_second_look.rs"]
mod review_second_look;
#[path = "rules.rs"]
mod rules;
#[path = "trust_row_33.rs"]
mod trust_row_33;
#[path = "trust_row_35.rs"]
mod trust_row_35;
#[path = "trust_row_35_memory.rs"]
mod trust_row_35_memory;
#[path = "trust_row_40.rs"]
mod trust_row_40;
#[path = "trust_rows.rs"]
mod trust_rows;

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
