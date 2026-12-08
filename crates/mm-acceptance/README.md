# mm-acceptance

The mission's finish line, written before the pieces exist: the acceptance
run of the design's section 19.3, as a scoreboard. Each promise of the goal is
one named check that reports **pass**, **fail** or **not built yet**, so every
round can say how far the mesh has come in one line:

```text
acceptance: 0 of 34 pass, 0 fail, 34 not built (mode ci, seed 19)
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
| `end_to_end_encrypted` | Every device decrypted the exact content with `key_commit` matching (a subject with 40 combining marks shows in its stream-safe NFC form, design v1.4 row 10); no node's data folder holds any plaintext, as it is or inside a zstd frame | admin, node, client |
| `sender_signatures` | Each copy names its true sender; signature and certificate chain verify; none is shown as unverified | admin, node, client |
| `send_receipts` | Signed, linked Submit and SubmissionReceipt for every message | admin, node, client |
| `delivery_receipts` | AcceptReceipt per recipient; DeliveryReceipt and ReleaseReceipt per recipient device (user a1 has two devices) | admin, node, client |
| `read_receipts` | A stamped ReadReceipt per recipient once a device displays the message | admin, node, client |
| `evidence_verifies` | The evidence verifier, re-seal and grant checks included, passes for every message and recipient, with no rejection, and reports every displayed message's read time as attested (capsule keys included). [v1.3] The sender's device rebuilt every Envelope from its SubmissionReceipt; each bundle carries them all, the list hashes and the committed wrap hashes; the origin and commitment checks pass | + evidence |
| `evidence_survives_device_renewal` | [v1.4 row 11] After the mail phase is scored, B1 sends A2 a certified-read message, which A2 signs for (K2 released) but does not open: before the renewal it must not be in A2's inbox and B1 must hold no ReadReceipt for it from A2, so a system that ignores certified read cannot skip the late K3 release. A2 renews its device certificate, done once its home node accepts the new one (op 28, v1.4 row 30): the certificate it reports must change. B1 sends it one more message; A2 then makes the certified open, so that message's K3 grant is released after the renewal. The evidence of the mail A2 held before, of the certified message and of the later one all verifies, as above, and the verifier names the certificate each grant used: the old one for the earlier mail and for both of the certified message's grants, the new one for the later message (the check fails if A2 held no mail) | + evidence, device_renewal |
| `converged` | Origin copies deleted; every node's mesh-state fingerprint equal | admin, node, client |
| `crash_safe` | N2 crashes between commit and receipt; nothing lost or duplicated | + crash_point |
| `clock_skew` | N3, a day ahead, reports loose or unsynced time and estimates its mesh-time offset at about −1 day; N1's and N2's HLCs are not dragged forward; N3's users' mail still flows | + clock_skew |
| `disk_full` | N1's disk fills; it answers busy and loses nothing | + disk_full |
| `junk_wrap_refused` | A junk wrap, covered by the wrap commitment so it is filed, draws a stamped status-3 receipt with code 2; the verifier won't say it could be opened, its origin and commitment checks pass, and the rejection stands and points to the sender | + evidence, junk_wrap |
| `junk_k2_refused` | A sender that wraps K1 and `kw` correctly but escrows a junk K2, covered by the commitment, has it filed and draws a stamped code-5 rejection; not openable, both checks pass, stands, points to the sender | + evidence, junk_k2 |
| `wrong_release_blamed_on_node` | A home node that releases a wrong K2 draws a stamped code-4 rejection; not openable, stands, points to the home node | + evidence, wrong_release |
| `false_rejection_refuted` | A device's false code-5 rejection of a good message shows as refuted: openable, blaming no one else | + evidence, false_rejection |
| `uncommitted_junk_k2_bounced` | [v1.3] A junk K2 whose commitment covers the honest wrap hash draws a signed Bounce with reason 13; nothing filed, no Accept, Delivery or Release receipt, nothing shown | admin, node, client, uncommitted_junk_k2 |
| `mislabelled_mek_blamed_on_sender` | [v1.3] K1 sealed to one of the recipient's MEKs, the entry naming the other: stamped code 2; not openable, both checks pass, stands, points to the sender | + evidence, mislabelled_mek |
| `swapped_k2_blamed_on_node` | [v1.3] The destination swaps the escrowed K2 when filing: stamped code 5; the commitment check fails, the rejection stands and points to the home node | + evidence, swap_k2 |
| `two_releases_blamed_on_node` | [v1.3] The home node gives the origin a correct release and the device a wrong grant with a second release: stamped code 4; two releases flagged, not openable, stands, points to the home node | + evidence, two_releases |
| `forged_from_unverified` | [v1.3] A Message naming another sender in `from`: shown as unverified, code 8, under the true sender's address; stamped code 8; not openable, both checks pass, stands, points to the sender | + evidence, forged_from |
| `relays_hold_no_receipt_in_clear` | [v1.4] No ReceiptEnvelope a relay holds contains a mailbox id or device kid (the stored acceptances, and any later receipt caught in a relay's custody while c1's and c2's devices answer); relayed acceptances for one and for two recipients have one size, at least 1280 bytes | admin, node, client |
| `lost_acceptance_resent_by_relay` | [v1.4] N1 drops a relayed acceptance after signing custody; on the re-send relay N2 answers with its stored acceptance; filed once, accepted, no Bounce | admin, node, client, lose_acceptance |
| `false_code4_disputed` | [v1.4] A false code 4 embedding the correct release shows as a dispute between recipient and node, not openable, never refuted; delivery still counts | + evidence, false_code4 |
| `foreign_release_not_counted` | [v1.4] A code 4 embedding another delivery's genuine release is malformed and not counted; openable, blaming no one | + evidence, foreign_release |
| `list_swap_blamed_on_sender_server` | [v1.4] The origin swaps a sealed list and files a matching key 9: A1b shows "your server changed this message"; from A1b's file (no key 9, every Envelope) the origin check fails and the code-5 rejection points to the sender's server | + evidence, swap_list |
| `joiner_joins` | N4, with stale kit addresses, finds N2 by LAN beacon while the N1–N3 link is down, and becomes allied in N1, N2 and N3's views in time | admin, node, beacons |
| `joiner_mail` | A user on N4 and a user on N1 exchange mail with every receipt; no plaintext on N1 or N4 | + client |
| `rogue_a_no_cert` | Rogue with no NodeCert: every session closed with 0x10, zero application bytes and no stream or datagram frame from the node, no beacon read, nothing stored (the node's mesh-state fingerprint unchanged, and its trust store, in memory and on disk, holding no object of the rogue's bundle it did not hold before and no note of the rogue), refusals logged with 0x10, and no node blocked the shared loopback host [v1.4] | admin, node, beacons, rogue |
| `rogue_b_uncertified_operator` | The same, for a NodeCert from an uncertified operator with random endorsements | as above |
| `rogue_c_stolen_kit` | The same, holding N4's join kit with its own key | as above |
| `rogue_d_stolen_kit_and_disc_key` | Refused the same way, holding N4's kit and the discovery key (it must be able to read beacons, and is refused anyway) | as above |
| `rogue_e_revoked_via_joiner` | [v1.4 row 14] A node with a complete bundle, revoked by its own operator before N4's kit was exported, dials N4 first, then every node: each closes with 0x11 before AuthAccept (a refusal it logs carries 0x11); no AuthAccept, no data, nothing stored. `tests/lone_joiner.rs` runs the same check against N4 alone, before it has met the mesh, so the 0x11 must come from its kit | as above |

The keys are stable: never rename one. A check whose prerequisite failed
(`genesis` for nearly all; `joiner_joins` for `joiner_mail` and rogue (e))
fails as "blocked" without running.

Design v1.4 row 12 (when a node may adopt a clock offset) is what
`clock_skew` already checks: N3 finds about −1 day, N1 and N2 keep about 0.
Rows 13 and 15 change no step of the run. Row 11's table entry says it
changes no step either; `evidence_survives_device_renewal` checks it all the
same, as a check of its own and after the mail phase, so a system without
renewal still gets `evidence_verifies` and the mail phase's timing is the
same with or without it. Rogue (e)'s list in §19.3 names no log, so the check
asks for none, only that any refusal it logs carries 0x11.

Every peer reaches a node through the harness's loopback relays, so all
share one host. Each node gets `NodeSpec::refusal_host_limit` (10 000) in
place of design §8.3's 20 a minute, and every rogue check fails if a node
reports a block in `NodeView::hosts_blocked` (design v1.4 §19.3 step 6).
The joiner joins before the rogues dial.

What a rogue learned is measured twice: the bytes it read on its auth
stream, and every stream or datagram frame the node sent it, as its QUIC
connection counted them on arrival. The second catches what the first
can't: bytes on another stream, and bytes that came in just before a close
(a close drops stream data not yet read). A node that writes and then
closes in the same step never sends the bytes at all; the frame count shows
that too, as zero.

What a refusal stored is measured twice too: the mesh-state fingerprint
(who is allied, and the directory) and the trust store
(`NodeView::trust_held`, `trust_peers`): no object the rogue presented that
no node held before the dial may be held afterwards, stored or waiting, in
memory or in `trust.db`, and `trust.db` may name the rogue in no bookmark and as no waiting
object's sender. Every rogue adds a canary to its bundle, an Endorsement
signed by its own key that no node holds before: rogue (a) presents nothing
else, and everything else rogues (c), (d) and (e) present every node already
holds, so without it a node that kept the whole bundle would show nothing
new. The honest nodes keep syncing during the dial, so the store as a whole
may change; only what the rogue brought counts. Notes a node keeps only in
memory (a peer's Hello, a junk count) are not read.

A refusal's close carries the code and nothing else: a close reason of any
length fails the check too.

Rogue (e) dials N4 after N4 has joined and synced, so its refusal there may
rest on what the mesh told N4. `tests/lone_joiner.rs` (in CI, a few
seconds) starts N4 alone from its kit, with no other node running, and has
rogues (a) and (e) dial it (all five with `slow-tests`), judged by the same
code: (e) must get 0x11 and (a) 0x10, so a joiner that answers 0x11 to
everyone does not pass. N4 must report no first contact afterwards. N4's
kit carries R5's NodeCert and endorsements beside the Revocation (kit key 7
as exported today), so this does not test the thinner kit of §19.3's text,
where the joiner must apply what R5's bundle resolves before it judges;
that is tested against `Responder` alone in `src/admission.rs`.

## The run

Topology and links follow 19.3: N1–N2 on P1 (9.6 kbit/s, 600 ms RTT, 2%
loss), N2–N3 on P3 (256 kbit/s, 3 s RTT, 5% bursty loss), N1–N3 on P2
(64 kbit/s, 1.2 s RTT, 1% loss); every client on P2 to its home node; N4 and
the rogues share a fast LAN segment with N2.

1. Genesis: `Admin::found` makes every kit at once; N1–N3 start.
2. Mail: every user sends to every other user, plus a multi-node message
   with Cc, one with Bcc, one with the attachment, one to everyone, one whose
   subject must be made stream-safe, and (with `junk_wrap`) one with a junk
   wrap. Sends spread over two thirds of the window while every link follows a random outage script (up 2–10, down
   1–30 design minutes, scaled), every node and client is pulled offline
   once, N1's disk fills, and N2 crashes at its crash point.
3. Heal, then wait (bounded by T = bytes / slowest bandwidth + 50 × RTT)
   until every copy shows. Display each once per recipient, wait for every
   receipt, then score. Last, with `device_renewal`, the renewal check above
   runs on the healed mesh, with deadlines of its own.
4. The cheating cases, one at a time on the healed mesh, each one message
   (sender device, then recipient): junk K2 (A2, c2); uncommitted junk K2
   (B1, c2); wrong release by N1 (C1, a2); false code 5 (A2, c1);
   mislabelled MEK (B2, a2, who holds two MEKs); K2 swapped by N2 (A2, b1);
   two releases by N2 (C2, b2); forged `from` naming b1 (A2, c1); false
   code 4 (B1, c2); a foreign release, after an earlier message (C1, b1);
   a list swapped by N1 (A1, b2, exported from A1b). A node hook is armed
   while the sender's device is offline, so it always comes first. Each
   waits until the exporting device holds the stamped rejection with the
   receipts it rests on (or the Bounce), then asks the verifier once.
5. A relayed acceptance: with the N1–N3 link cut, A2 sends c1 one message
   and c1 and c2 another; N1 drops the first acceptance once. The relay N2
   must answer the re-send. What the relays hold is scanned until c1's and
   c2's delivery and release receipts, which cross N2 too, reach A2.
6. Joiner, then the five rogues in turn.

## Plugging a piece in

The run drives Mesh Mail only through the seams in `src/sut.rs`:

| Part | Seam | Built by |
| --- | --- | --- |
| `admin` | `Admin::found(&Plan) -> Founding`: steward ceremony, Charter, operator certs, node certs, the joiner's endorsed kit, accounts and devices, rogue credentials, as opaque bytes | mm-crypto, node admin CLI |
| `node` | `NodeImpl::run(ctx, NodeSpec)` and `inspect -> NodeView` (allied view, mesh-state fingerprint, what the trust store holds, origin copies, filings, time state, refusals, host blocks, busy count, first contact; it honours `NodeSpec::refusal_host_limit`) | mm-node, mm-net, mm-sync |
| `client` | `ClientImpl::run`, `send(Draft)`, `display`, `inspect -> ClientView` (inbox and sent mail with receipts, each with its status-3 reason code in `Receipt::code`), `export_evidence` | mm-client |
| `evidence` | `EvidenceVerifier::verify(bundle) -> Verdict`: valid, delivered, could open (re-seal, grant and content checks), displayed, read time attested, rejected, refuted, and whom a standing rejection points to (`Party`: sender, home node, dispute) | mm-client |
| `rogue` | `RogueImpl::run(ctx, RogueSpec)` and `report` (sessions with close codes and close-reason lengths, application bytes and the stream and datagram frames the node sent, counted on arrival; beacons seen and verified; its key id and the ids of the objects it presented, its canary included) | built on mm-net |
| `beacons` | feature: nodes beacon and listen on `NodeSpec::lan`, and join in joiner mode | mm-discovery |
| `clock_skew` | feature: nodes honour `NodeSpec::clock_offset_ms` and report `NodeView::time`, `hlc_ms` (the HLC's milliseconds) and `mesh_offset_ms` (§13.2's estimate) | node |
| `disk_full` | feature: `NodeImpl::set_disk_full` and `NodeView::busy_answers` | node |
| `crash_point` | feature: honour `NodeSpec::crash_at` and report `NodeView::crash_point_reached` | node |
| `junk_wrap` | feature: honour `Draft::junk_wrap_for` (a cheating sender's junk wrap) | client |
| `junk_k2` | feature: honour `Draft::junk_k2_for` (a cheating sender's junk escrowed K2) | client |
| `wrong_release` | feature: `NodeImpl::arm_wrong_release(spec, msg, mailbox)`: the node's K2 release of that one message for that mailbox is wrong; every other release stays honest | node |
| `false_rejection` | feature: `ClientImpl::send_false_rejection(spec, msg)`: the device sends a stamped code-5 rejection for a message it opened | client |
| `uncommitted_junk_k2` | feature: honour `Draft::junk_k2_uncommitted_for` | client |
| `mislabelled_mek` | feature: honour `Draft::mislabel_mek_for`; `Admin::found` gives the users in `Plan::two_meks` two MEKs | client, admin |
| `swap_k2` | feature: `NodeImpl::arm_swap_k2(spec, msg, mailbox)` | node |
| `two_releases` | feature: `NodeImpl::arm_two_releases(spec, msg, mailbox)` | node |
| `forged_from` | feature: honour `Draft::forge_from`, and show such mail with `Received::unverified` | client |
| `lose_acceptance` | feature: `NodeImpl::arm_lose_acceptance(spec, msg)`, and report `NodeView::acceptances_dropped` and `acceptances_resent` | node |
| `false_code4` | feature: `ClientImpl::send_false_code4(spec, msg)` | client |
| `foreign_release` | feature: `ClientImpl::send_foreign_release(spec, msg, other)` | client |
| `swap_list` | feature: `NodeImpl::arm_swap_list(spec, msg, mailbox)`; the sender's other devices check key 9 and set `Sent::server_changed` | node, client |
| `device_renewal` | feature: `ClientImpl::renew_device(spec)`, returning once the home node accepted the new certificate (op 28, status 0 or 12; it retries while the node answers 23, not yet valid); `ClientView::device_cert` names the `oid` of the device's newest certificate; honour `Draft::certified_read` (the message waits outside the inbox until `display` makes the certified open); the verdict's `grant_certs` names, by `oid`, the certificate that recomputed each grant, the one its ReleaseReceipt carries (key 23) | client, evidence |

Plain data that every built part fills in, with no feature of its own:
`Founding::mailbox_ids` and `device_kids` (what the relay scan looks for),
`NodeView::relayed_receipts`, `Sent::rebuilt_envelopes` and
`server_changed`, `Received::unverified`, a Bounce's reason in
`Receipt::code`, `RogueSession::auth_accepted`, and the verdict's
`envelopes`, `list_hashes`, `committed_wraps`, `origin_check`,
`commitment_check`, `two_releases` and `malformed_rejection` (with
`Party::SenderServer`). Left empty, the checks that read them fail: they
never pass by default.

To plug one in: write an adapter in this crate that implements the trait by
calling the real crate, add the crate to `[dependencies]`, and register it in
`system::current()`. Add a feature to `System::features` only once it is
honoured. Nothing else changes: the checks that needed it start running.

Rules for adapters, so the faults are real:

- A node or client reaches peers only through `ctx.peer(name, proto)`
  (relay addresses), never a real address, and spawns background work with
  `ctx.spawn` so a stop ends it.
- Relay addresses differ for each node looking, so a signed PeerRecord can't
  carry one. In test mode the adapter keeps a map from node id to harness
  name (it made every kit in `Admin::found`) and installs a dial resolver in
  mm-net: node id → `ctx.peer(name, proto)`, nothing for an unknown id or a
  stale kit contact. PeerRecords are built and signed as the design says;
  only the dial is redirected, and the wire format doesn't change. The doc
  on `NodeImpl` in `src/sut.rs` has the details.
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

It is a slow suite (several minutes), so it runs on request and not in CI:
`cargo test -p mm-acceptance --features slow-tests --test stand_in`. Run it
on a change to this crate, with a few seeds (`MM_TEST_SEED`) and once on one
CPU (`taskset -c 0` on Linux): timing faults show there first.

`tests/stand_in.rs` runs the whole scenario, in a short `smoke` mode,
against an in-memory stand-in that implements every seam and moves mail only
while the harness's links are up. An honest stand-in scores 34 of 34. Its verifier weighs
evidence by the rules of the design's verdict model
(`design/protocol-v1.4-verdict-model.py`), and a test checks it against
the model's verdicts for every evidence case the run uses. Every
check has at least one planted fault that makes it fail, and each fault fails
exactly the checks listed for it, no more (`cases()` in the test; a test
checks that no check is left without one):

| Planted fault | Fails |
| --- | --- |
| never allies | everything (genesis, and the rest as blocked) |
| files twice | mail delivered, crash, clock, disk, junk K2, mislabelled MEK, lost acceptance, joiner mail |
| loses one accepted message | mail delivered, encrypted, signatures, delivery and read receipts, evidence, crash, disk |
| no read receipts | read receipts, both evidence checks, joiner mail |
| no SubmissionReceipt | send receipts, joiner mail |
| a1's second device sends no delivery receipts | delivery receipts |
| plaintext on disk; zstd-compressed plaintext on disk | encrypted, joiner mail |
| attachment bytes on disk | encrypted |
| forged signature | signatures, joiner mail |
| origin copies kept; N3's fingerprint differs | converged |
| crash files the committed item again | mail delivered, crash, disk |
| never syncs time; N1 and N2 dragged a day ahead; N3 claims synced | clock |
| full disk never answers busy | disk |
| verifier calls a junk wrap openable | junk wrap |
| wrong reason codes | junk wrap and every cheating case with a rejection (eleven) |
| verifier blames the wrong party | junk wrap, junk K2, wrong release, mislabelled MEK, swapped K2, two releases, forged from |
| verifier believes the lying device | false rejection |
| read time left unattested | both evidence checks |
| N4 joins from its kit, not a beacon | joiner joins, joiner mail and rogue (e) (blocked) |
| N4 withholds AcceptReceipts | joiner mail |
| a rogue gets data | the five rogue checks |
| rogues (a) to (c) read beacons | rogues (a), (b), (c) |
| no rebuilt Envelopes | both evidence checks, list swap |
| no committed wrap hashes in the file | both evidence checks, junk wrap, junk K2, mislabelled MEK, swapped K2, forged from |
| the cheating sender commits to the honest hash | junk K2, mislabelled MEK |
| destination skips the commitment check | uncommitted junk K2 |
| verifier re-seals to any bundle | mislabelled MEK |
| verifier blames the sender for an uncommitted wrap | swapped K2 |
| device embeds no release in a code 4 | wrong release, two releases |
| client trusts the `from` text | forged from |
| a dispute voids delivery; verifier refutes a false code 4 | false code 4 |
| verifier counts a foreign release | foreign release |
| other device trusts key 9; no origin check from the Envelopes | list swap |
| relay swallows the re-send | lost acceptance |
| relays store receipts in clear; later receipts cross relays in clear; unpadded | relays hold no receipt in clear |
| verifier uses only the newest certificate; renewal only returns Ok; renewal shows a new certificate but releases keep the old; the node seals K3 to the newest certificate; the device opens a certified message on delivery | evidence after renewal |
| text not stream-safe (the recipient rejects it) | mail delivered, encrypted, signatures, read receipts, evidence, crash, disk |
| marks dropped instead of U+034F | encrypted |
| N4 admits rogue (e); rogue (e) refused with 0x10 | rogue (e) |
| nodes keep the default per-host refusal bound (each rogue dials six times) | rogues (d) and (e) |

Missing parts leave only their checks unbuilt.
