# mm-acceptance

The mission's finish line, written before the pieces exist: the acceptance
run of the design's section 19.3, as a scoreboard. Each promise of the goal is
one named check that reports **pass**, **fail** or **not built yet**, so every
round can say how far the mesh has come in one line:

```text
acceptance: 0 of 22 pass, 0 fail, 22 not built (mode ci, seed 19)
```

The same result goes to `target/acceptance/score.json` for later tasks to
read.

## Running it

It runs inside the normal `cargo test --workspace`. To see the full board:

```text
cargo test -p mm-acceptance --test acceptance -- --nocapture
```

- `MM_TEST_SEED=<n>` replays a run (default 19).
- `MM_ACCEPT_MODE=full` runs closer to the design: outages at 1/10 of the
  design's minutes over 15 minutes, and the 1 MiB attachment. The default,
  `ci`, compresses outages to 1/60 over 2 minutes and sends a 256 KiB
  attachment.

A check that is not built never fails the test. A check that is built and
fails does, with the board in the panic message.

## The checks

| Key | Promise | Needs |
| --- | --- | --- |
| `genesis` | Mesh founded (steward key, Charter with quorum 2, operator certs, root-endorsed node certs); N1, N2, N3 see each other as allied | admin, node |
| `mail_delivered` | Every message filed exactly once per recipient mailbox and shown once per recipient device, after outages on every link and every node and client went offline; Bcc hidden | admin, node, client |
| `end_to_end_encrypted` | Every device decrypted the exact content with `key_commit` matching; no node's data folder holds any plaintext | admin, node, client |
| `sender_signatures` | Each copy names its true sender; signature and certificate chain verify | admin, node, client |
| `send_receipts` | Signed, linked Submit and SubmissionReceipt for every message | admin, node, client |
| `delivery_receipts` | AcceptReceipt per recipient; DeliveryReceipt and ReleaseReceipt per recipient device (user a1 has two devices) | admin, node, client |
| `read_receipts` | A stamped ReadReceipt per recipient once a device displays the message | admin, node, client |
| `evidence_verifies` | The evidence verifier, re-seal and grant checks included, passes for every message and recipient, with no rejection, and reports every displayed message's read time as attested (capsule keys included) | + evidence |
| `converged` | Origin copies deleted; every node's mesh-state fingerprint equal | admin, node, client |
| `crash_safe` | N2 crashes between commit and receipt; nothing lost or duplicated | + crash_point |
| `clock_skew` | N3, a day ahead, reports loose or unsynced time; its users' mail still flows | + clock_skew |
| `disk_full` | N1's disk fills; it answers busy and loses nothing | + disk_full |
| `junk_wrap_refused` | A junk wrap draws a stamped status-3 receipt with code 2; the verifier won't say it could be opened, and the rejection stands and points to the sender | + evidence, junk_wrap |
| `junk_k2_refused` | A sender that wraps K1 and `kw` correctly but escrows a junk K2 draws a stamped code-5 rejection; not openable, stands, points to the sender | + evidence, junk_k2 |
| `wrong_release_blamed_on_node` | A home node that releases a wrong K2 draws a stamped code-4 rejection; not openable, stands, points to the home node | + evidence, wrong_release |
| `false_rejection_refuted` | A device's false code-5 rejection of a good message shows as refuted: openable, blaming no one else | + evidence, false_rejection |
| `joiner_joins` | N4, with stale kit addresses, finds N2 by LAN beacon while the N1–N3 link is down, and becomes allied in N1, N2 and N3's views in time | admin, node, beacons |
| `joiner_mail` | A user on N4 and a user on N1 exchange mail with every receipt | + client |
| `rogue_a_no_cert` | Rogue with no NodeCert: every session closed with 0x10, zero application bytes, no beacon read, nothing stored, refusals logged | admin, node, beacons, rogue |
| `rogue_b_uncertified_operator` | The same, for a NodeCert from an uncertified operator with random endorsements | as above |
| `rogue_c_stolen_kit` | The same, holding N4's join kit with its own key | as above |
| `rogue_d_stolen_kit_and_disc_key` | Refused the same way, holding N4's kit and the discovery key (it must be able to read beacons, and is refused anyway) | as above |

The keys are stable: never rename one. A check whose prerequisite failed
(`genesis` for nearly all; `joiner_joins` for `joiner_mail`) fails as
"blocked" without running.

## The run

Topology and links follow 19.3: N1–N2 on P1 (9.6 kbit/s, 600 ms RTT, 2%
loss), N2–N3 on P3 (256 kbit/s, 3 s RTT, 5% bursty loss), N1–N3 on P2
(64 kbit/s, 1.2 s RTT, 1% loss); every client on P2 to its home node; N4 and
the rogues share a fast LAN segment with N2.

1. Genesis: `Admin::found` makes every kit at once; N1–N3 start.
2. Mail: every user sends to every other user, plus a multi-node message
   with Cc, one with Bcc, one with the attachment, one to everyone, and (with
   `junk_wrap`) one with a junk wrap. Sends spread over two thirds of the
   window while every link follows a random outage script (up 2–10, down
   1–30 design minutes, scaled), every node and client is pulled offline
   once, N1's disk fills, and N2 crashes at its crash point.
3. Heal, then wait (bounded by T = bytes / slowest bandwidth + 50 × RTT)
   until every copy shows, display each once per recipient, and wait for
   every receipt; then score.
4. The cheating cases, one at a time on the healed mesh, each one message:
   a2 to c2 with a junk K2 escrowed; c1 to a2 after N1 is armed to release
   a wrong K2; a2 to c1, after which C1 sends a false code-5 rejection. Each
   waits for the stamped rejection in the sender's client, then asks the
   verifier.
5. Joiner, then the four rogues in turn.

## Plugging a piece in

The run drives Mesh Mail only through the seams in `src/sut.rs`:

| Part | Seam | Built by |
| --- | --- | --- |
| `admin` | `Admin::found(&Plan) -> Founding`: steward ceremony, Charter, operator certs, node certs, the joiner's endorsed kit, accounts and devices, rogue credentials, as opaque bytes | mm-crypto, node admin CLI |
| `node` | `NodeImpl::run(ctx, NodeSpec)` and `inspect -> NodeView` (allied view, fingerprint, origin copies, filings, time state, refusals, busy count, first contact) | mm-node, mm-net, mm-sync |
| `client` | `ClientImpl::run`, `send(Draft)`, `display`, `inspect -> ClientView` (inbox and sent mail with receipts, each with its status-3 reason code in `Receipt::code`), `export_evidence` | mm-client |
| `evidence` | `EvidenceVerifier::verify(bundle) -> Verdict`: valid, delivered, could open (re-seal, grant and content checks), displayed, read time attested, rejected, refuted, and whom a standing rejection points to (`Party`: sender, home node, dispute) | mm-client |
| `rogue` | `RogueImpl::run(ctx, RogueSpec)` and `report` (sessions with close codes and application bytes, beacons seen and verified) | built on mm-net |
| `beacons` | feature: nodes beacon and listen on `NodeSpec::lan`, and join in joiner mode | mm-discovery |
| `clock_skew` | feature: nodes honour `NodeSpec::clock_offset_ms` and report `NodeView::time` | node |
| `disk_full` | feature: `NodeImpl::set_disk_full` and `NodeView::busy_answers` | node |
| `crash_point` | feature: honour `NodeSpec::crash_at` and report `NodeView::crash_point_reached` | node |
| `junk_wrap` | feature: honour `Draft::junk_wrap_for` (a cheating sender's junk wrap) | client |
| `junk_k2` | feature: honour `Draft::junk_k2_for` (a cheating sender's junk escrowed K2) | client |
| `wrong_release` | feature: `NodeImpl::arm_wrong_release(spec, mailbox)`: the node's next K2 release for that mailbox is wrong | node |
| `false_rejection` | feature: `ClientImpl::send_false_rejection(spec, msg)`: the device sends a stamped code-5 rejection for a message it opened | client |

To plug one in: write an adapter in this crate that implements the trait by
calling the real crate, add the crate to `[dependencies]`, and register it in
`system::current()`. Add a feature to `System::features` only once it is
honoured. Nothing else changes: the checks that needed it start running.

Rules for adapters, so the faults are real:

- A node or client reaches peers only through `ctx.peer(name, proto)`
  (relay addresses), never a real address, and spawns background work with
  `ctx.spawn` so a stop ends it. A node that learns addresses from the
  network (PeerRecords, gossip) must announce relay addresses in test mode.
- Beacons go only through `LanPort`: `attach` at start, `broadcast` with a
  closure that builds the 48-byte beacon for the address each receiver will
  see (the tag binds that address and port), and dial the address a beacon
  came from.
- `inspect` must not change anything, and should work while a node is
  stopped (read the data folder) or fail cleanly.
- A crash is `stop` then `start` with the same data folder. A pulled cable
  is `set_offline`: the harness's `stop` lets in-process sockets send a last
  packet, so the run uses it only for the crash.
- Receipts carry the test's device names (`Receipt::device`) and the
  recipient's address, so the run can match them.

## How the run itself is tested

`tests/stand_in.rs` runs the whole scenario, in a short `smoke` mode,
against an in-memory stand-in that implements every seam and moves mail only
while the harness's links are up. An honest stand-in scores 22 of 22; a
stand-in that files twice, withholds read receipts, leaks plaintext to disk,
forges a signature, lets a rogue in, sends wrong reason codes, has its
verifier blame the wrong party or believe a lying device, or leaves read
times unattested fails exactly the checks it should;
one that never allies fails genesis and blocks the rest; and missing parts
leave only their checks unbuilt.
