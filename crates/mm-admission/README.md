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

## Tests

`cargo test -p mm-admission` runs in about 6 s, most of it the QUIC test's
refusal delays.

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
  with 0x11.
- `tests/quic_refusal.rs`: a real quinn server running the `Responder`.
  Each rogue gets `0x10`, an empty reason, no application byte and nothing
  stored; the joiner is accepted.

`MM_ADMISSION_SEED=<n>` reruns the suites on other keys.

## Plugging into mm-net

`net::AlliedAuthenticator` implements `mm_net::Authenticator` (from #5) and
replaces the test-only `SharedSecretTrust`; mm-net itself is unchanged.
`AlliedAuthenticator::from_bootstrap` builds one from a node's bootstrap
file: a root-endorsed node dials in mode 1, a joiner with its kit's bundle
in mode 4.

- `respond(conn)` reads the first frame's raw bytes on the first
  bidirectional stream, takes the exporters `EXPORTER-MM1-initiator` and
  `-responder` with context mesh_id, and calls `Responder::respond`
  against the live trust set. Admitted: it stores the joiner's bundle,
  sends AuthAccept, and returns the peer. Refused: it returns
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

## Design gaps (raised with the Architect)

- Mode 1 with a NodeCert the responder lacks: fetching it would reveal the
  responder's identity to an unauthenticated peer, so it is refused; a new
  node uses mode 4 with its kit's bundle.
- Join-kit contacts need their own endorsements to be judged; the kit
  carries them under key 3.
- Expired, revoked and suspended nodes get `0x12`, `0x11`, `0x13` as the
  design says; every other refusal is `0x10`.
- Requalification (`dependent_grace`) is moot under rule 3 as written.

## Not built yet

Succession Charters (they decode, and are refused as unsupported),
PendingAdmission and NameAssignment, user and device revocations, and the
discovery protocol loop around the beacon codec.
