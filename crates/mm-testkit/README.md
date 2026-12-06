# mm-testkit

The harness every Mesh Mail multi-node test runs on: it starts nodes and
clients, routes every connection between them through a userspace relay that
injects network faults, and records exactly which faults it injected, so a
failing run can be replayed from one seed.

It needs no root, `tc`, `netem` or containers, and runs the same on Linux,
macOS and Windows, in CI included.

## What it can do to a link

Every direction between every pair of nodes is its own link with its own
[`LinkProfile`]:

| Fault | Field | On UDP (QUIC) | On TCP |
| --- | --- | --- | --- |
| Latency and jitter | `latency`, `jitter` | each datagram delayed; jitter reorders | delayed, order kept |
| Low bandwidth | `bandwidth_bytes_per_sec`, `queue_limit_bytes` | paced; tail drop when the queue is full | paced, with back-pressure |
| Random loss | `loss` | dropped | delayed by a retransmission timeout (head-of-line blocking) |
| Bursty loss | `burst_loss` (Gilbert–Elliott) | dropped in runs | as above |
| Reordering | `reorder`, `reorder_delay` | held back, overtaken | not applied (TCP hides it) |
| Duplication | `duplicate` | delivered twice | not applied |
| Link down | `up`, `cut`, schedules | dropped, in flight too | stalls, or closes with `TcpOnDown::Reset` |

On top of per-link profiles, the network ([`FaultNet`]) can:

- **partition** named nodes into groups and **heal** them at run time;
- take a node **offline** (cable pulled, process still running);
- **flap** a link on a seeded schedule, or run a scripted up/down timeline;
- change any profile mid-test.

The harness ([`Mesh`]) can also **stop**, **start** and **restart** nodes:
a restarted node listens on a new port behind the same relay address.

## Writing a test

```rust,no_run
use std::time::Duration;
use mm_testkit::{LinkProfile, Mesh, Proto, Seed, placeholder};

# async fn demo() -> Result<(), Box<dyn std::error::Error>> {
let mesh = Mesh::builder()
    .seed(Seed::from_env_or(42))
    .default_profile(LinkProfile::satellite())
    .build();

// Three servers, two clients each.
for s in ["s1", "s2", "s3"] {
    mesh.add_task(s, placeholder::echo_node)?;
}
let c = mesh.add_external("s1-c1")?;

// Clients see their own server over a mobile link.
mesh.net().set_profile_both("s1-c1", "s1", LinkProfile::mobile());

// Faults at run time.
mesh.net().partition(&[&["s1", "s1-c1"], &["s2", "s3"]]);
mesh.net().schedule("s2", "s3", mm_testkit::Schedule::flap(
    Duration::from_millis(500),
    Duration::from_millis(200),
));
mesh.stop("s3").await;
mesh.net().heal();
mesh.start("s3")?;

// Wait for an outcome; on timeout the error carries the seed, per-link
// counters and the last faults injected.
let addr = c.wait_peer("s1", Proto::Udp, Duration::from_secs(5)).await?;
mesh.wait_until(Duration::from_secs(30), "mail to arrive", || true).await?;
# let _ = addr; Ok(()) }
```

Print `mesh.report()` (or the `Timeout` error) to see what happened.
Replay a failing run with `MM_TEST_SEED=<seed> cargo test ...`: the same
packets on each link get the same random fate (loss, bursts, jitter,
reordering, duplication), whatever the timing.

## Plugging in the real node and clients

A node reaches a peer only through the relay address the harness gives it,
never the peer's real address. Two ways to run one:

**In process** (fast; best for most tests). Give `add_task` an async
function that takes a [`NodeCtx`]:

```rust,no_run
# use mm_testkit::NodeCtx;
async fn run_node(ctx: NodeCtx) {
    // Listen: the harness learns the port and builds relays to it.
    let socket = ctx.bind_udp_std().unwrap(); // hand this to quinn::Endpoint::new
    // Dial peers through their relays, as they appear.
    for (peer, relay_addr) in ctx.peers(mm_testkit::Proto::Udp) {
        let _ = (peer, relay_addr); // connect to relay_addr, not the peer's own port
    }
    // Background work must use ctx.spawn so `mesh.stop` ends it.
    ctx.spawn(async {});
    let _ = socket;
}
```

Seed the node's own randomness from `ctx.seed()`.

**As a process** (closest to production). `add_process(name, || command)`
runs the binary with:

- `MM_NODE_NAME` = the node's name, `MM_TEST_SEED` = its own seed;
- for each socket it listens on, it prints `MM-LISTEN <udp|tcp> <addr>` on
  stdout (bind to `127.0.0.1:0`);
- the harness writes `MM-PEER <name> <udp|tcp> <relay addr>` lines to its
  stdin for every peer it can reach, now and as peers appear; a peer's relay
  address never changes, even across restarts;
- it should exit when stdin closes; other output is kept for
  `mesh.output(name)` and the report.

`src/bin/mm-testkit-echo.rs` is a complete, ten-line example.

**Clients** are nodes too: add them with `add_task`, `add_process` or
`add_external` (the test body drives the client through the returned
context). A client that only dials needs no listener.

A node that learns peer addresses from the network itself (discovery,
gossip) must still be pointed at relay addresses, or its traffic bypasses
the faults: have it ask the harness (`ctx.peer(name, proto)`) or announce
relay addresses in test mode.

## Timing in CI

The relay only ever adds delay, so a measured latency is never below the
configured one, but shared CI machines (Windows especially, with its
~15 ms timer tick) can add tens of milliseconds. Assert lower bounds tightly
and upper bounds loosely, and prefer the counters in `mesh.net().stats(..)`
and the fault log over wall-clock measurements.
