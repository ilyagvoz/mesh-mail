# Rules for working in mesh-mail

## CI: Linux only, 4 minutes at most

The owner's standing rule, to protect GitHub Actions minutes:

- CI runs on Linux only. Never add macOS or Windows jobs, runners or matrix
  entries, for any reason. Those run on the owner's own computer.
- Every CI run finishes within 4 minutes. The job's `timeout-minutes: 4` in
  `.github/workflows/ci.yml` stays; never raise it, and add no jobs, OSes or
  schedules.
- Slow suites, the desktop app's tests and other-OS testing run locally, not
  in CI. A new test that takes more than a few seconds goes behind the
  crate's `slow-tests` feature (a `[[test]]` entry with
  `required-features = ["slow-tests"]` in its `Cargo.toml`). Never delete a
  test to save time.
- Each crate's fast integration tests build as one binary,
  `tests/integration.rs`, which names every file as a module (crates set
  `autotests = false`). A new fast test file goes in that list; its
  `every_test_file_is_built` test fails until it does.
- Never re-run a CI run from before this rule: a re-run reuses the old
  three-OS matrix. To get a run on the current workflow, push a new commit
  or rebase onto `main`.
- Don't push or open a pull request from a branch whose workflow still has
  macOS or Windows jobs: rebase it onto `main` first.

## Local commands

```sh
# What CI runs (Linux, about 30 s warm)
cargo fmt --all --check
cargo clippy --config .github/cargo-ci.toml --workspace --exclude mm-desktop --all-targets --locked -- -D warnings
cargo test --config .github/cargo-ci.toml --workspace --exclude mm-desktop --locked

# The full suite, slow tests and the desktop app included
cargo clippy --workspace --all-targets --locked --features slow-tests -- -D warnings
cargo test --workspace --locked --features slow-tests
```

The full-suite commands are the same on macOS and Windows (in PowerShell);
the owner runs them on their own computer for those systems.
