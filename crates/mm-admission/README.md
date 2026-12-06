# mm-admission

Allied-node admission, per `protocol.md` v1.2: §6 (charter, root chain,
operators, node certificates, endorsements, revocation, suspension), §7.1
to §7.3 (PeerRecords, join kits, LAN beacons) and §8.3 (session
authentication and refusal).

Only allied nodes join the mesh. A node is allied at time τ when its
NodeCert, signed by its operator, is endorsed by the root or by a quorum of
operators that the root has certified, and nothing has revoked or suspended
it or its operator. Every connection is authenticated before any
application byte flows: a rogue gets close code `0x10`, an empty reason and
nothing else, after a random 200–800 ms delay.

## What is here

| Module | What it does |
| --- | --- |
| `object` | The signed trust objects (Charter, OperatorCert, NodeCert, Endorsement, NodeKeys, Revocation, SuspensionVote, SuspensionLift, PeerRecord) and their structural rules |
| `trust` | `TrustSet` (stores objects, holds out-of-order ones as pending, gossip order) and `Judge`, the deterministic allied rule of §6.6. `NodeStatus::Allied` carries a `Provenance`: the NodeCert, its operator, and who vouched for it, each voucher with the OperatorCert that made it count |
| `net` | `AlliedAuthenticator`, the `mm_net::Authenticator` that runs `auth` on each QUIC connection |
| `auth` | §8.3 modes 1 (node to node) and 4 (joiner) as a transport-free state machine: `Initiator`, `Responder`, `Admitted`, `Refusal`, `RefusalGuard` (5 refusals a minute blocks an address for 10 minutes) and `refusal_delay` |
| `kit` | The `.mmjoin` join kit and the `NodeBootstrap` file |
| `beacon` | LAN beacon tags, replay window and discovery-key adoption |
| `root` | The 3-of-5 FROST mesh root (trusted dealer or DKG) as a `Signer` |
| `mint` | Making statements: the stewards' and operators' side |
| `cbor`, `ids`, `sig` | Strict deterministic CBOR, key and object ids, strict Ed25519 |

Every decoder allocation is bounded by the bytes actually present (a count
is checked against what is left before anything is allocated), objects are
capped at 12 KiB, auth frames at 16 KiB and a joiner's bundle at 33
objects. A mode-4 bundle is judged through an overlay that stores nothing;
it is absorbed only once the joiner is admitted.

Revocations that wait for their signer (a node's self-revocation, or its
operator's, before its NodeCert is held) are never evicted, are bounded
per sending peer (`Source`, 4096 each; kit and local ones unbounded), and
are applied in the overlay before a mode-4 bundle is judged. When the
bundle resolves one, the revocation and the certificates that resolved it
are kept even though the session is refused (design v1.4 row 14). A join
kit's key 7 carries each such revocation with its resolving certificates
(`TrustSet::revocation_set`), so a new node holds none waiting.

## Tests

`cargo test -p mm-admission` runs in about 4 s. The raw-quinn refusal test
(`tests/quic_refusal.rs`, about 5 s of refusal waits) runs on request:
`cargo test -p mm-admission --features slow-tests`.

- `tests/admission.rs`: every rogue variant (no certificate, self-signed,
  too few endorsements, endorsements by non-operators, expired, not yet
  valid, revoked, revoked late by gossip, a replayed certificate of another
  node, a valid certificate with the wrong key at the handshake, a man in
  the middle, a wrong handshake epoch), uniform refusals, an impostor
  responder, hostile bytes, and the joiner joining and spreading by gossip.
- `tests/rules.rs`: root rotation and forks, charter parameters, operator
  revocation and forks, endorse quota, future-dated statements, suspension
  and lifts, unsynced clocks, malformed statements.
- `tests/net.rs`: the authenticator over mm-net's TLS and `Transport`:
  allies and the joiner admitted, a rogue refused, a revoked node closed
  with 0x11, §19.3 rogue (e) (a revoked node dialing a node that joined
  after its revocation, with and without the kit's resolving
  certificates), and the §8.4 dialer (mode 4 until the peer holds the
  NodeCert, then mode 1; one retry in mode 4 after a 0x10).
- `tests/review_pr8.rs`: the Architect's review probes as regression
  tests: waiting revocations applied before the mode-4 judgement and kept
  on refusal (A), never flushed by junk and bounded per peer (B), renewals
  that renew nothing counted under the quota (C), a falling hlc as a fork
  (D), revoked or forked operator keys unable to revoke nodes (E), kit
  key 7, and the session rogue variants (H).
- `tests/quic_refusal.rs`: a real quinn server running the `Responder`.
  Each rogue gets `0x10`, an empty reason, no application byte and nothing
  stored; the joiner is accepted.

`MM_ADMISSION_SEED=<n>` reruns the suites on other keys.

## Plugging into mm-net

`net::AlliedAuthenticator` implements `mm_net::Authenticator` (from #5) and
replaces the test-only `SharedSecretTrust`; mm-net itself is unchanged.
`AlliedAuthenticator::from_bootstrap` builds one from a node's bootstrap
file. As the dialer it follows §8.4: mode 4 (the full bundle) toward a peer
until it has seen its current NodeCert held there (a mode-4 AuthAccept from
that peer, or `note_cert_held` when trust sync shows the `oid`), then
mode 1. Any refusal in mode 1, or a renewal (`set_bundle`), puts the peer
back to mode 4; after a 0x10 in mode 1, `net::dial` retries once, at once,
in mode 4. That retry is not a failure for the node's backoff.

- `respond(conn)` reads the first frame's raw bytes on the first
  bidirectional stream, takes the exporters `EXPORTER-MM1-initiator` and
  `-responder` with context mesh_id, and calls `Responder::respond`
  against the live trust set. Admitted: it stores the joiner's bundle,
  judges the peer again, sends AuthAccept, and returns the peer. Refused:
  it keeps any revocation the bundle resolved, and returns
  `AuthError::Refused` (or `Status` with 0x11, 0x12, 0x13 for an
  identified node), holds the stream open, and mm-net's session waits its
  random 200–800 ms, counts the refusal against the source address and
  closes with the code.
- `initiate(conn, expected)` builds a `DialTarget` from the trust set,
  refuses to dial a node that is not allied, sends AuthInit and checks
  AuthAccept with `InitState::finish`.

`tests/net.rs` runs it over mm-net's own `Transport`. Switching mm-node's
`main.rs` from `SharedSecretTrust` to it is the node's change, left to the
node work.

## Rebasing onto the crypto core (#4)

`cbor`, `ids` and `sig` mirror #4's `mm-core` (cbor, object ids) and
`mm-crypto` (sig) API names on purpose. After #4 merges, delete the three
modules, depend on `mm-core` and `mm-crypto`, and fix the imports; the
encodings and domain-separation strings are the same, so no test vector
changes. `TrustSet` can then implement #4's `Directory` trait
(`allied_node_key`, `revoked_before`).

## Design

Built to `protocol.md` v1.4, including change-log rows 13 to 15 (mode-1
refusal and the dialer's mode rule; waiting revocations and kit key 7; the
renewal, fork and operator-revocation rules). Expired, revoked and
suspended nodes get `0x12`, `0x11`, `0x13`; every other refusal is `0x10`.
Two points the design leaves for its next revision are not built: `0x11`
only for the initiator's own revoked key, and `last_good` alone deciding
an operator revocation's reach.

## Not built yet

Succession Charters (they decode, and are refused as unsupported),
PendingAdmission and NameAssignment, user and device revocations, and the
discovery protocol loop around the beacon codec.
