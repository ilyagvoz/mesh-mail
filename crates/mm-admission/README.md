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
| `auth` | §8.3 modes 1 (node to node) and 4 (joiner) as a transport-free state machine: `Initiator`, `Responder`, `Admitted`, `Refusal` and `refusal_delay`. The per-address refusal limit lives in mm-net's `Transport`, which sees source addresses |
| `kit` | The `.mmjoin` join kit and the `NodeBootstrap` file |
| `beacon` | LAN beacon tags, replay window and discovery-key adoption |
| `root` | The 3-of-5 FROST mesh root (trusted dealer or DKG) as a `Signer` |
| `mint` | Making statements: the stewards' and operators' side |
| `cbor`, `ids`, `sig` | Strict deterministic CBOR, key and object ids, strict Ed25519 |

Every decoder allocation is bounded by the bytes actually present (a count
is checked against what is left before anything is allocated, and a
container reserves at most 64 elements before its items are read), objects
are capped at 12 KiB, auth frames at 16 KiB and a joiner's bundle at 33
objects. A SignedObject inside a kit, a bundle or any other CBOR item is a
byte string holding its exact encoding (§3.3). A mode-4 bundle must start
with the initiator's own NodeCert and is judged through an overlay that
stores nothing; once the joiner is admitted, only what made it allied (its
NodeCert, the counting endorsements and their OperatorCerts) is stored.
A handshake key is accepted only while this node's own NodeKeys for that
epoch is usable (§8.2).

Revocations that wait for their signer (a node's self-revocation, or its
operator's, before its NodeCert is held) are never evicted, are bounded
per sending peer (`Source`, 4096 each; kit and local ones unbounded), and
are applied in the overlay before a mode-4 bundle is judged. When the
bundle resolves one, the revocation and the certificates that resolved it
are kept even though the session is refused (design v1.4 row 14). A join
kit's key 7 carries each such revocation with its resolving certificates
(`TrustSet::revocation_set`), so a new node holds none waiting. Waiting
entries are indexed by what they wait for (the subject and signer), so a
new certificate, or a mode-4 bundle, is checked only against the entries it
can resolve, and a peer's full bound of junk costs a store nothing. Gossip
goes in through `insert_from` or `insert_bytes` with the peer's `Source`;
`insert` is for the node's own objects, and `absorb` stores only what
verifies, never holding anything.

An operator's revocation of a node counts against all the node's
NodeCerts when that operator signed one of them that is valid at τ, and
the revocation still counts in its chain (design v1.4 row 17, finding K).
A renewal's kind-2 endorsement is outside the quota only when the same
operator holds a counting endorsement of the renewed NodeCert earlier in
its chain (row 17, finding L); a mode-4 responder keeps the predecessor and
those endorsements from the bundle. `mint::sign_chained` refuses an `hlc`
below the chain head's, which would fork the signer's own chain.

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
- `tests/review_second_look.rs`: the Architect's second look (K to O): a
  node's current operator revokes it despite a former operator's valid
  certificate, also when the revocation waited or came in a kit (K); a
  throwaway predecessor buys no quota, an honest renewal stays outside it,
  and mode 4 keeps what keeps it there (L); waiting revocations found by
  what they wait for (M; the timing test runs with `slow-tests`); gossip
  bytes bounded per peer and `absorb` never holding (N); the signer
  refusing a falling `hlc`, and a refused bundle keeping only the
  resolvers (O).
- `tests/review_followups.rs`: the review's follow-ups: 0x10, not 0x11,
  for a fresh key under a revoked operator (F); embedded objects as byte
  strings (H); a failed signature never advancing a chain, a root fork by
  `cseq`, a suspended operator's votes, the mode-4 bundle rules and the
  handshake key window (J). The beacon cache (I) and the CBOR reservation
  bound are unit tests; the per-host refusal limit (G) is in mm-net.
- `tests/quic_refusal.rs`: a real quinn server running the `Responder`.
  Each rogue gets `0x10`, an empty reason, no application byte and nothing
  stored; the joiner is accepted.

`MM_ADMISSION_SEED=<n>` reruns the suites on other keys.

## Plugging into mm-net

`net::AlliedAuthenticator` implements `mm_net::Authenticator` (from #5) and
replaces the test-only `SharedSecretTrust`. mm-net counts refusals per
socket address (5 a minute) and per host (20 a minute; an IPv4 address or
an IPv6 /64), so changing the source port does not escape the limit, and
counts a status close (0x11 to 0x13) too.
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
  host, and closes with the code.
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

Built to `protocol.md` v1.4, including change-log rows 13 to 17 (mode-1
refusal and the dialer's mode rule; waiting revocations and kit key 7; the
renewal, fork and operator-revocation rules, as amended by row 17), and to
the first point the
design leaves open for its next revision: `0x11` goes only to an initiator
whose own key is the subject of a counting Revocation. A NodeCert that its
operator's revocation excludes gets `0x10`. Otherwise allied nodes that are
expired or suspended get `0x12` or `0x13`; every other refusal is `0x10`.
The second open point, `last_good` alone deciding an operator revocation's
reach, is not built.

## Not built yet

Succession Charters (they decode, and are refused as unsupported),
PendingAdmission and NameAssignment, user and device revocations, and the
discovery protocol loop around the beacon codec.
