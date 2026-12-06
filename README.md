# mesh-mail

Offline-first, federated, end-to-end encrypted mail that runs as a mesh.

Many independent server **nodes** each host mailboxes for their own users and
pass mail to one another directly, with no central server. **Clients** keep a
full local mailbox, so reading, writing and searching work with no network at
all; mail queues locally and syncs whenever a link to the home node comes
back. Nodes tolerate slow, lossy and intermittent links the same way. Every
message is encrypted and signed end to end, and collects signed sent,
delivered and read receipts. A new node joins the mesh only with a valid
admission.

Everything is Rust: one shared core, a server binary, and native desktop apps
for Windows, macOS and Linux.

> Status: the client core (`mm-client`) and the desktop app (`mm-desktop`)
> work offline end to end against an in-process test server. The other
> crates are still placeholders; the real implementation lands crate by
> crate.

## Layout

| Crate | What it is |
| --- | --- |
| `crates/mm-core` | Message types (ids, addresses, envelopes) and storage traits |
| `crates/mm-crypto` | Keys, end-to-end encryption, signatures and receipts |
| `crates/mm-admission` | Allied-node admission: charter, root chain, node certificates, quorum endorsements, revocation, and the session check that refuses rogues |
| `crates/mm-net` | QUIC transport between nodes and clients, peer discovery and admission |
| `crates/mm-node` | The server node binary (`mm-node`) |
| `crates/mm-client` | Client core: encrypted local mailbox (SQLCipher + FTS5 search), outbox, cursor sync with the home node; the apps build on it |
| `crates/mm-desktop` | Native desktop app (`mesh-mail`), built with [iced](https://iced.rs): inbox, reader, compose, search, outbox, online/offline indicator |
| `crates/mm-testkit` | Multi-node test harness and a relay that injects latency, loss, bandwidth caps and outages |

`mm-core` sits at the bottom. `mm-node` and `mm-client` build on it (and on
`mm-crypto` and `mm-net` as those fill in), `mm-desktop` builds on
`mm-client`, and `mm-testkit` may use any of them to drive whole-mesh tests.

## Build and test

The toolchain is pinned in `rust-toolchain.toml` (Rust 1.97, edition 2024);
`rustup` picks it up automatically.

```sh
cargo build --workspace
cargo test --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings

cargo run -p mm-node -- node-a     # start a node (placeholder)
cargo run -p mm-desktop            # open the desktop app (demo server)
```

The desktop app runs in demo mode until the network and crypto layers land:
an in-process test server stands in for the mesh, with two correspondents
whose devices answer with delivery and read receipts, and an insecure test
crypto stands in for `mm-crypto`. The local mailbox database is real: it is
encrypted with SQLCipher, its key is kept in the OS keychain (or, where no
keychain service runs, in a private file, which the app says), and it lives
in the per-user data folder (`%APPDATA%\mesh-mail`, `~/Library/Application
Support/mesh-mail`, or `$XDG_DATA_HOME/mesh-mail`).

`cargo test -p mm-desktop` also renders the main screens headlessly to PNG
files in `target/screenshots/`.

### The client core's seams

`mm-client` reaches the outside world through two traits, so it is built and
tested before the rest of the mesh exists:

- `HomeNode` (in `crates/mm-client/src/node.rs`): the device-to-node
  operations of the design's §8.5 (Pull, ChunkPut, Submit, Release,
  SendReceipt, Lookup, Ack). `mm-net` implements it over QUIC;
  `mm_client::testing::FakeNode` implements it in memory, with switches for
  cut links, lost replies and expired cursors.
- `MailCrypto` (in `crates/mm-client/src/crypto.rs`): sealing, opening,
  signing and verifying (§11). `mm-crypto` implements it;
  `mm_client::testing::TestCrypto` is an insecure stand-in.

SQLCipher is compiled in. On Linux it links the system's OpenSSL, so
building needs `libssl-dev` (or your distribution's equivalent) and
`pkg-config`; this keeps the Linux CI build short. On Windows and macOS
OpenSSL is compiled from source (needs Perl), so no packages are needed.
No other system packages are needed to build: on Linux, winit loads
X11, Wayland and xkbcommon at run time. To *run* the desktop app on Linux you
need the usual desktop libraries, which any desktop install has
(`libxkbcommon-x11-0`, `libx11-6`, `libxcursor1`, `libxi6`, `libxrandr2` on
X11, or `libwayland-client0` and `libxkbcommon0` on Wayland).

The desktop app uses iced's software renderer (tiny-skia) for now, which keeps
builds fast; the `wgpu` feature can be switched on in the workspace
`Cargo.toml` when GPU rendering is worth the build time.

## CI

GitHub Actions runs format, lint and the fast tests on Linux only, within a
hard 4-minute limit, for every pull request and for `main`
(`.github/workflows/ci.yml`). Superseded runs are cancelled. Slow suites,
the desktop app and macOS and Windows testing run locally: see
[CLAUDE.md](CLAUDE.md) for the rule and the commands.

No licence file: this is a private repository. Add one before publishing.
