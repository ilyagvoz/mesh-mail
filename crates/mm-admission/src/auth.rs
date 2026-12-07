//! Session authentication between nodes (design §8.3), as a transport-free
//! state machine: bytes in, bytes out.
//!
//! The initiator proves its identity first, HPKE-sealed to the responder's
//! published handshake key and bound to the TLS exporter `E_i`, so neither
//! side's identity reaches an impostor. The responder opens the seal,
//! checks the initiator's signature, and then judges its credentials with
//! the allied rule (§6.6). **Until all of that passes it sends nothing**:
//! every failure becomes a [`Refusal`] whose code is 0x10, the same for
//! every cause, and the caller closes the connection with that code and an
//! empty reason after a random 200–800 ms ([`refusal_delay`]). Only a peer
//! that has proven its own key, and whose own key the responder knows to
//! be revoked, or whose otherwise allied NodeCert is expired or suspended,
//! gets 0x11, 0x12 or 0x13, since it already knows its own status. A
//! NodeCert that its operator's revocation excludes gets 0x10.
//!
//! The per-address refusal limit of §8.3 lives in mm-net's transport, which
//! sees source addresses: it counts per socket address and per host.
//!
//! Modes handled here: 1 (node to node, NodeCert named by id) and 4
//! (joining node, full NodeCert bundle). Device modes (2, 3, 5–7) belong to
//! the client and account work and are refused with 0x10.
//!
//! The QUIC side lives in mm-net: an `Authenticator` there reads the first
//! frame of the first bidirectional stream, calls [`Responder::respond`]
//! with the exporters, and writes the [`Admitted::accept`] bytes or closes
//! with the refusal code. See `tests/quic_refusal.rs` for that wiring over
//! real QUIC connections.

use std::time::Duration;

use hpke::kem::X25519HkdfSha256 as Kem;
use hpke::{Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

use crate::cbor::{self, Value};
use crate::error::Error;
use crate::ids::{self, Kid, MeshId, NodeId, Oid};
use crate::object::{Body, SignedObject, Statement};
use crate::rng::{Rc10, Rng};
use crate::sig::{PublicKey, Signer};
use crate::trust::{ClockState, NeverVerifies, NodeStatus, Provenance, TrustSet};

type Kdf = hpke::kdf::HkdfSha256;
type Aead = hpke::aead::ChaCha20Poly1305;

/// Connection close codes (design §8.5).
pub const CLOSE_REFUSED: u64 = 0x10;
pub const CLOSE_REVOKED: u64 = 0x11;
pub const CLOSE_EXPIRED: u64 = 0x12;
pub const CLOSE_SUSPENDED: u64 = 0x13;

/// Largest authentication frame read (the smallest `max_frame`, §14.1).
pub const MAX_AUTH_FRAME: usize = 16 * 1024;

/// Crypto suite 1 (design §4.1).
pub const SUITE_1: u64 = 1;

/// TLS exporter labels (§8.3); the context is the mesh id, 32 bytes out.
pub const EXPORTER_INITIATOR: &[u8] = b"EXPORTER-MM1-initiator";
pub const EXPORTER_RESPONDER: &[u8] = b"EXPORTER-MM1-responder";

/// Most objects a joiner's bundle may carry.
pub(crate) const MAX_BUNDLE: usize = 33;

/// Authentication modes handled by this layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// 1: node to node; the initiator names its NodeCert by id.
    NodeToNode,
    /// 4: a joining node; it presents its whole NodeCert bundle.
    Joining,
}

impl Mode {
    pub fn code(self) -> u8 {
        match self {
            Self::NodeToNode => 1,
            Self::Joining => 4,
        }
    }
}

/// A node's X25519 handshake key for one epoch (published in NodeKeys).
#[derive(Clone)]
pub struct HandshakeKey {
    epoch: u64,
    sk: <Kem as KemTrait>::PrivateKey,
    pk: [u8; 32],
}

impl std::fmt::Debug for HandshakeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HandshakeKey(epoch {})", self.epoch)
    }
}

impl HandshakeKey {
    /// The key pair `DeriveKeyPair(seed)` (RFC 9180 §7.1.3).
    pub fn from_seed(epoch: u64, seed: &[u8; 32]) -> Self {
        let (sk, pk) = Kem::derive_keypair(seed);
        let mut out = [0u8; 32];
        out.copy_from_slice(&pk.to_bytes());
        Self { epoch, sk, pk: out }
    }

    pub fn generate(epoch: u64, rng: &mut dyn Rng) -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill(seed.as_mut());
        Self::from_seed(epoch, &seed)
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn public(&self) -> [u8; 32] {
        self.pk
    }
}

/// Why authentication failed. `reason` is for the local log only: the peer
/// sees nothing but the close code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub code: u64,
    pub reason: &'static str,
    /// Objects to store although the session is refused: waiting
    /// revocations that the presented bundle resolved, with the
    /// certificates that resolved them (§6.6). Usually empty.
    pub store: Vec<SignedObject>,
    /// Waiting revocations the presented bundle showed can never verify,
    /// to drop with [`crate::trust::TrustSet::discard_waiting`]. Usually
    /// empty.
    pub discard: Vec<NeverVerifies>,
}

impl Refusal {
    fn generic(reason: &'static str) -> Self {
        Self {
            code: CLOSE_REFUSED,
            reason,
            store: Vec::new(),
            discard: Vec::new(),
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "refused with {:#x}: {}", self.code, self.reason)
    }
}

impl std::error::Error for Refusal {}

/// The initiator's credentials (§8.3 `creds`).
#[derive(Clone, Debug)]
pub enum Creds {
    /// Mode 1: the id of its own NodeCert, which the responder must hold.
    Cert(Oid),
    /// Mode 4: `[NodeCert, Endorsement…, OperatorCert…]`.
    Bundle(Vec<SignedObject>),
}

impl Creds {
    pub fn mode(&self) -> Mode {
        match self {
            Self::Cert(_) => Mode::NodeToNode,
            Self::Bundle(_) => Mode::Joining,
        }
    }

    fn to_value(&self) -> Value {
        match self {
            Self::Cert(o) => Value::Array(vec![Value::bytes(o.0)]),
            Self::Bundle(objs) => Value::Array(objs.iter().map(SignedObject::embed).collect()),
        }
    }
}

/// Where and how to reach one responder: its expected identity key and the
/// handshake key to seal to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialTarget {
    pub node: NodeId,
    pub node_pk: PublicKey,
    pub kem_epoch: u64,
    pub handshake_pk: [u8; 32],
}

impl DialTarget {
    /// The target for an allied node in `trust`, with its newest usable
    /// handshake key. `None` if the node is not allied or has no NodeKeys.
    pub fn from_trust(
        trust: &TrustSet,
        node: &NodeId,
        tau_ms: u64,
        clock: ClockState,
    ) -> Option<Self> {
        let judge = trust.judge(tau_ms, clock);
        let cert = judge.allied_cert(node)?;
        let node_pk = PublicKey::from_bytes(&cert.node_pk).ok()?;
        let keys = trust.node_keys(node, tau_ms);
        let k = keys.iter().find(|k| k.suite == SUITE_1)?;
        Some(Self {
            node: *node,
            node_pk,
            kem_epoch: k.epoch,
            handshake_pk: k.handshake_pk.as_slice().try_into().ok()?,
        })
    }
}

fn info(mesh: &MeshId, responder: &NodeId, epoch: u64) -> Vec<u8> {
    let mut v = b"MM1-AUTH".to_vec();
    v.extend_from_slice(&mesh.0);
    v.extend_from_slice(&responder.0);
    v.extend_from_slice(&(epoch as u32).to_be_bytes());
    v
}

#[allow(clippy::too_many_arguments)]
fn init_sig_input(
    mesh: &MeshId,
    mode: Mode,
    initiator: &Kid,
    responder: &NodeId,
    e_i: &[u8; 32],
    creds: &[u8],
    nonce_i: &[u8; 16],
    hello: &[u8],
) -> Vec<u8> {
    let mut m = b"MM1-AUTH-I\0".to_vec();
    m.extend_from_slice(&mesh.0);
    m.push(mode.code());
    m.extend_from_slice(&initiator.0);
    m.extend_from_slice(&responder.0);
    m.extend_from_slice(e_i);
    m.extend_from_slice(&ids::sha256(&[creds]));
    m.extend_from_slice(nonce_i);
    m.extend_from_slice(&ids::sha256(&[hello]));
    m
}

#[allow(clippy::too_many_arguments)]
fn accept_sig_input(
    mesh: &MeshId,
    responder: &NodeId,
    initiator: &Kid,
    e_r: &[u8; 32],
    auth_init: &[u8],
    nonce_r: &[u8; 16],
    hello: &[u8],
) -> Vec<u8> {
    let mut m = b"MM1-AUTH-R\0".to_vec();
    m.extend_from_slice(&mesh.0);
    m.extend_from_slice(&responder.0);
    m.extend_from_slice(&initiator.0);
    m.extend_from_slice(e_r);
    m.extend_from_slice(&ids::sha256(&[auth_init]));
    m.extend_from_slice(nonce_r);
    m.extend_from_slice(&ids::sha256(&[hello]));
    m
}

/// The dialling side.
pub struct Initiator<'a> {
    pub mesh: MeshId,
    pub identity: &'a dyn Signer,
    pub creds: Creds,
    pub target: DialTarget,
    /// This side's Hello (§8.4), a CBOR map the session layer fills.
    pub hello: Value,
}

impl std::fmt::Debug for Initiator<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Initiator")
            .field("target", &self.target.node)
            .finish_non_exhaustive()
    }
}

/// What the initiator keeps between AuthInit and AuthAccept.
#[derive(Clone, Debug)]
pub struct InitState {
    mesh: MeshId,
    target: DialTarget,
    initiator: Kid,
    auth_init: Vec<u8>,
    pub nonce_i: [u8; 16],
}

/// The responder, as the initiator sees it after a good AuthAccept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    pub responder: NodeId,
    pub nonce_r: [u8; 16],
    pub hello: Value,
}

impl Initiator<'_> {
    /// Builds AuthInit for a connection whose initiator exporter is `e_i`.
    pub fn auth_init(
        &self,
        e_i: &[u8; 32],
        rng: &mut dyn Rng,
    ) -> Result<(Vec<u8>, InitState), Error> {
        let mode = self.creds.mode();
        let me = self.identity.public_key();
        let mut nonce_i = [0u8; 16];
        rng.fill(&mut nonce_i);
        let creds = self.creds.to_value();
        let creds_bytes = cbor::encode(&creds);
        let hello_bytes = cbor::encode(&self.hello);
        let sig = self.identity.sign_bytes(&init_sig_input(
            &self.mesh,
            mode,
            &me.kid(),
            &self.target.node,
            e_i,
            &creds_bytes,
            &nonce_i,
            &hello_bytes,
        ));
        let inner = cbor::encode(&Value::map([
            (0, Value::Uint(1)),
            (1, Value::bytes(me.to_bytes())),
            (2, creds),
            (3, Value::bytes(nonce_i)),
            (4, self.hello.clone()),
            (5, Value::bytes(sig)),
        ]));
        let pk = <Kem as KemTrait>::PublicKey::from_bytes(&self.target.handshake_pk)
            .map_err(|_| Error::Crypto("responder handshake key"))?;
        let (enc, ct) = hpke::single_shot_seal_with_rng::<Aead, Kdf, Kem>(
            &OpModeS::Base,
            &pk,
            &info(&self.mesh, &self.target.node, self.target.kem_epoch),
            &inner,
            e_i,
            &mut Rc10(rng),
        )
        .map_err(|_| Error::Crypto("HPKE seal"))?;
        let auth_init = cbor::encode(&Value::map([
            (0, Value::Uint(1)),
            (1, Value::Uint(u64::from(mode.code()))),
            (2, Value::bytes(self.target.node.0)),
            (3, Value::Uint(self.target.kem_epoch)),
            (4, Value::Uint(SUITE_1)),
            (5, Value::bytes(enc.to_bytes())),
            (6, Value::Bytes(ct)),
        ]));
        if auth_init.len() > MAX_AUTH_FRAME {
            return Err(Error::TooLarge {
                len: auth_init.len(),
                limit: MAX_AUTH_FRAME,
            });
        }
        Ok((
            auth_init.clone(),
            InitState {
                mesh: self.mesh,
                target: self.target.clone(),
                initiator: me.kid(),
                auth_init,
                nonce_i,
            },
        ))
    }
}

impl InitState {
    /// Checks AuthAccept: the expected responder key, and its signature
    /// bound to `e_r` and to our AuthInit. Any failure: close with 0x10.
    pub fn finish(&self, accept: &[u8], e_r: &[u8; 32]) -> Result<Accepted, Refusal> {
        let v =
            cbor::decode(accept, MAX_AUTH_FRAME).map_err(|_| Refusal::generic("bad AuthAccept"))?;
        let f = v.as_map().ok_or(Refusal::generic("bad AuthAccept"))?;
        let bad = |_| Refusal::generic("bad AuthAccept");
        if f.u64(0).map_err(bad)? != 1 {
            return Err(Refusal::generic("AuthAccept version"));
        }
        let pk: [u8; 32] = f.array_n(1).map_err(bad)?;
        if pk != self.target.node_pk.to_bytes() {
            return Err(Refusal::generic("responder is not the expected node"));
        }
        let nonce_r: [u8; 16] = f.array_n(2).map_err(bad)?;
        let hello = f.get(3).cloned().ok_or(Refusal::generic("no Hello"))?;
        if hello.as_map().is_none() {
            return Err(Refusal::generic("Hello is not a map"));
        }
        let sig: [u8; 64] = f.array_n(4).map_err(bad)?;
        self.target
            .node_pk
            .verify(
                &accept_sig_input(
                    &self.mesh,
                    &self.target.node,
                    &self.initiator,
                    e_r,
                    &self.auth_init,
                    &nonce_r,
                    &cbor::encode(&hello),
                ),
                &sig,
            )
            .map_err(|_| Refusal::generic("responder signature"))?;
        Ok(Accepted {
            responder: self.target.node,
            nonce_r,
            hello,
        })
    }
}

/// The accepting side.
pub struct Responder<'a> {
    pub identity: &'a dyn Signer,
    /// Handshake keys still accepted: the current epoch and any previous one
    /// within `node_kem_overlap`.
    pub handshake: &'a [HandshakeKey],
    pub trust: &'a TrustSet,
    pub tau_ms: u64,
    pub clock: ClockState,
    pub hello: Value,
    /// The rate at which this node receives from a peer, by the peer's
    /// key id, stated in the Hello as key 2 once the initiator is known
    /// (§8.4, §14.6). Called while the caller's trust set is locked: it
    /// must take no lock the trust set's holders take.
    pub link_rate: Option<&'a LinkRateFn>,
}

/// See [`Responder::link_rate`].
pub type LinkRateFn = dyn Fn(&Kid) -> Option<u64> + Send + Sync;

/// `hello` with key 2 (§8.4) stating `kbps`, the rate at which the sender
/// receives from the peer the Hello goes to (row 44): `{1: bw_kbps}`, the
/// key left out when there is none. A Hello that is not a map is left as
/// it is.
pub fn with_stated_rate(hello: Value, kbps: Option<u64>) -> Value {
    let Value::Map(mut entries) = hello else {
        return hello;
    };
    entries.retain(|(k, _)| *k != 2);
    if let Some(kbps) = kbps {
        let at = entries.partition_point(|(k, _)| *k < 2);
        entries.insert(at, (2, Value::map([(1, Value::Uint(kbps))])));
    }
    Value::Map(entries)
}

/// The rate a peer's Hello states (key 2, its `bw_kbps`), if any.
pub fn stated_rate(hello: &Value) -> Option<u64> {
    hello.as_map()?.get(2)?.as_map()?.get(1)?.as_u64()
}

impl std::fmt::Debug for Responder<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Responder")
            .field("tau_ms", &self.tau_ms)
            .finish_non_exhaustive()
    }
}

/// A peer that authenticated and is allied.
#[derive(Clone, Debug)]
pub struct Admitted {
    /// AuthAccept, to write on the same stream.
    pub accept: Vec<u8>,
    pub peer: NodeId,
    pub peer_pk: PublicKey,
    pub mode: Mode,
    pub nonce_i: [u8; 16],
    pub nonce_r: [u8; 16],
    pub peer_hello: Value,
    /// Who vouched for the peer.
    pub provenance: Provenance,
    /// The joiner's verified bundle objects, to store as mesh state and
    /// gossip (§6.7 step 5). Empty in mode 1.
    pub to_store: Vec<SignedObject>,
    /// As [`Refusal::discard`].
    pub discard: Vec<NeverVerifies>,
}

impl Responder<'_> {
    /// Judges one AuthInit. Nothing is stored and nothing is sent unless the
    /// result is [`Admitted`].
    pub fn respond(
        &self,
        auth_init: &[u8],
        e_i: &[u8; 32],
        e_r: &[u8; 32],
        rng: &mut dyn Rng,
    ) -> Result<Admitted, Refusal> {
        let mesh = self.trust.mesh_id();
        let me = self.identity.public_key();
        let my_id = me.kid();

        // 1. The outer message, strictly decoded within the frame limit.
        let v = cbor::decode(auth_init, MAX_AUTH_FRAME)
            .map_err(|_| Refusal::generic("AuthInit is not strict CBOR"))?;
        let f = v
            .as_map()
            .ok_or(Refusal::generic("AuthInit is not a map"))?;
        let bad = |_| Refusal::generic("malformed AuthInit");
        f.only_keys(&[0, 1, 2, 3, 4, 5, 6]).map_err(bad)?;
        if f.u64(0).map_err(bad)? != 1 {
            return Err(Refusal::generic("AuthInit version"));
        }
        let mode = match f.u64(1).map_err(bad)? {
            1 => Mode::NodeToNode,
            4 => Mode::Joining,
            _ => return Err(Refusal::generic("mode not served by node authentication")),
        };
        if Kid(f.array_n(2).map_err(bad)?) != my_id {
            return Err(Refusal::generic("AuthInit names another responder"));
        }
        let epoch = f.u64(3).map_err(bad)?;
        if f.u64(4).map_err(bad)? != SUITE_1 {
            return Err(Refusal::generic("unsupported suite"));
        }
        let key = self
            .handshake
            .iter()
            .find(|k| k.epoch == epoch)
            .ok_or(Refusal::generic("unknown handshake epoch"))?;
        // A handshake key is used from its NodeKeys' `not_before` to
        // `not_after` + `node_kem_overlap` (§8.2), and only as published:
        // this node's own NodeKeys for that epoch, with that key, must be
        // usable at τ.
        if !self
            .trust
            .node_keys(&my_id, self.tau_ms)
            .iter()
            .any(|k| k.epoch == epoch && k.handshake_pk == key.pk)
        {
            return Err(Refusal::generic("handshake key outside its validity"));
        }

        // 2. Open the seal, bound to E_i.
        let enc = <Kem as KemTrait>::EncappedKey::from_bytes(f.bytes(5).map_err(bad)?)
            .map_err(|_| Refusal::generic("bad encapsulated key"))?;
        let inner = hpke::single_shot_open::<Aead, Kdf, Kem>(
            &OpModeR::Base,
            &key.sk,
            &enc,
            &info(&mesh, &my_id, epoch),
            f.bytes(6).map_err(bad)?,
            e_i,
        )
        .map_err(|_| Refusal::generic("HPKE open failed"))?;
        let iv = cbor::decode(&inner, MAX_AUTH_FRAME)
            .map_err(|_| Refusal::generic("inner is not strict CBOR"))?;
        let i = iv.as_map().ok_or(Refusal::generic("inner is not a map"))?;
        i.only_keys(&[0, 1, 2, 3, 4, 5]).map_err(bad)?;
        if i.u64(0).map_err(bad)? != 1 {
            return Err(Refusal::generic("initiator is not a node"));
        }
        let peer_pk = PublicKey::from_bytes(&i.array_n(1).map_err(bad)?)
            .map_err(|_| Refusal::generic("bad initiator key"))?;
        let creds = i.get(2).ok_or(Refusal::generic("no creds"))?;
        let nonce_i: [u8; 16] = i.array_n(3).map_err(bad)?;
        let peer_hello = i.get(4).cloned().ok_or(Refusal::generic("no Hello"))?;
        if peer_hello.as_map().is_none() {
            return Err(Refusal::generic("Hello is not a map"));
        }
        let sig: [u8; 64] = i.array_n(5).map_err(bad)?;

        // 3. The initiator's signature, bound to E_i, this responder, its
        //    creds and its Hello.
        peer_pk
            .verify(
                &init_sig_input(
                    &mesh,
                    mode,
                    &peer_pk.kid(),
                    &my_id,
                    e_i,
                    &cbor::encode(creds),
                    &nonce_i,
                    &cbor::encode(&peer_hello),
                ),
                &sig,
            )
            .map_err(|_| Refusal::generic("initiator signature"))?;
        let peer = peer_pk.kid();
        if peer == my_id {
            return Err(Refusal::generic("initiator claims the responder's own key"));
        }

        // 4. The credentials, judged by the allied rule at our mesh time.
        let creds = creds
            .as_array()
            .ok_or(Refusal::generic("creds is not an array"))?;
        let (status, to_store, resolved, discard) = match mode {
            Mode::NodeToNode => {
                let [oid] = creds else {
                    return Err(Refusal::generic("mode 1 creds"));
                };
                let oid = Oid(oid
                    .as_bytes()
                    .and_then(|b| b.try_into().ok())
                    .ok_or(Refusal::generic("mode 1 creds"))?);
                // A NodeCert we do not hold is refused, not fetched: asking
                // for it would tell an unproven peer which node it reached.
                // A node we do not know dials again in mode 4.
                match self.trust.get(&oid).map(|s| &s.body) {
                    Some(Body::NodeCert(n)) if n.node_pk == peer_pk.to_bytes() => {}
                    _ => return Err(Refusal::generic("NodeCert unknown or not the initiator's")),
                }
                let status = self.trust.judge(self.tau_ms, self.clock).node(&peer);
                (status, Vec::new(), Vec::new(), Vec::new())
            }
            Mode::Joining => {
                if creds.is_empty() || creds.len() > MAX_BUNDLE {
                    return Err(Refusal::generic("bundle size"));
                }
                let limit = crate::object::MAX_OBJECT_BYTES;
                let objs = creds
                    .iter()
                    .map(|c| SignedObject::from_embedded(c, limit))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| Refusal::generic("bundle object"))?;
                // The bundle starts with the initiator's own NodeCert.
                match objs
                    .first()
                    .and_then(|o| Statement::parse(o.clone(), Some(&mesh)).ok())
                    .map(|s| s.body)
                {
                    Some(Body::NodeCert(n)) if n.node_pk == peer_pk.to_bytes() => {}
                    _ => return Err(Refusal::generic("bundle's NodeCert is not the initiator's")),
                }
                // Judged with every waiting revocation the bundle resolves
                // applied first (§8.3 step 2, §6.6).
                let overlay = self.trust.overlay(&objs);
                let judge = overlay.judge(self.tau_ms, self.clock);
                let status = judge.node(&peer);
                // Once admitted, store the NodeCert the bundle starts with,
                // whichever NodeCert made the joiner allied, so that a mode-4
                // AuthAccept means that NodeCert is held and the joiner's
                // next dial in mode 1 names one we hold (§8.3, rows 13 and
                // 25 (f)). With it, for that NodeCert when it is allied
                // here and for the one that made the joiner allied, what
                // made it allied (the counting endorsements, their
                // endorsers' OperatorCerts, a root endorsement) and what
                // keeps a renewal's endorsements outside the quota once
                // stored (below); and the waiting revocations the bundle
                // resolved. Nothing else the bundle carried is kept.
                let mut provenances: Vec<Provenance> = Vec::new();
                let mut keep: Vec<Oid> = Vec::new();
                if let NodeStatus::Allied(p) = &status {
                    let first = objs[0].oid();
                    if p.node_cert != first {
                        if let NodeStatus::Allied(f) = judge.cert(&peer, &first) {
                            provenances.push(*f);
                        } else {
                            // Row 35 (a): the bundle's NodeCert is stored
                            // only with an Endorsement that names it, or as
                            // a renewal by the operator of one held here.
                            let (named, held) = overlay.endorsements_naming(&first);
                            if named.is_empty() && !held && !overlay.renews_held(&objs[0]) {
                                return Err(Refusal {
                                    store: overlay.resolved_objects(),
                                    discard: overlay.discard(),
                                    ..Refusal::generic(
                                        "bundle's NodeCert has no Endorsement (row 35 (a))",
                                    )
                                });
                            }
                            keep.extend(named);
                        }
                    }
                    keep.push(first);
                    provenances.push((**p).clone());
                }
                for p in &provenances {
                    keep.push(p.node_cert);
                    keep.extend(p.root_endorsement);
                    for v in &p.endorsements {
                        keep.push(v.endorsement);
                        keep.push(v.operator_cert);
                    }
                    // A renewal's endorsements stay outside the quota only
                    // while the same operators' endorsements of the NodeCert
                    // it renews are held (§6.6 rule 3): keep, back along
                    // `renews`, its earlier NodeCerts, their endorsements by
                    // the operators whose kind-2 endorsements of the
                    // renewal are held, and those operators' OperatorCerts
                    // (§8.3). An earlier NodeCert this node already holds is
                    // walked too, so the bundle's endorsements of it are
                    // kept.
                    keep.extend(overlay.renewal_part(&p.node_cert));
                }
                let resolved = overlay.resolved_objects();
                let to_store = overlay
                    .verified_objects()
                    .into_iter()
                    .filter(|o| keep.contains(&o.oid()) || resolved.contains(o))
                    .collect();
                (status, to_store, resolved, overlay.discard())
            }
        };
        let provenance = match status {
            NodeStatus::Allied(p) => *p,
            // No NodeCert held for this key, or not allied: 0x10.
            NodeStatus::NotAllied(why) => {
                return Err(Refusal {
                    store: resolved,
                    discard,
                    ..Refusal::generic(why)
                });
            }
            other => {
                return Err(Refusal {
                    code: other.refusal_code().unwrap_or(CLOSE_REFUSED),
                    reason: "proven key whose status forbids service",
                    store: resolved,
                    discard,
                });
            }
        };

        // 5. AuthAccept.
        let mut nonce_r = [0u8; 16];
        rng.fill(&mut nonce_r);
        let hello = with_stated_rate(self.hello.clone(), self.link_rate.and_then(|f| f(&peer)));
        let hello_bytes = cbor::encode(&hello);
        let sig_r = self.identity.sign_bytes(&accept_sig_input(
            &mesh,
            &my_id,
            &peer,
            e_r,
            auth_init,
            &nonce_r,
            &hello_bytes,
        ));
        let accept = cbor::encode(&Value::map([
            (0, Value::Uint(1)),
            (1, Value::bytes(me.to_bytes())),
            (2, Value::bytes(nonce_r)),
            (3, hello),
            (4, Value::bytes(sig_r)),
        ]));
        let to_store = to_store
            .into_iter()
            .filter(|o| !self.trust.contains(&o.oid()))
            .collect();
        Ok(Admitted {
            accept,
            peer,
            peer_pk,
            mode,
            nonce_i,
            nonce_r,
            peer_hello,
            provenance,
            to_store,
            discard,
        })
    }
}

/// The bundle a joining node presents (mode 4 creds): its NodeCert first,
/// then its endorsements, then the endorsers' OperatorCerts.
pub fn joiner_bundle(
    node_cert: &SignedObject,
    endorsements: &[SignedObject],
    operator_certs: &[SignedObject],
) -> Vec<SignedObject> {
    let mut v = vec![node_cert.clone()];
    v.extend_from_slice(endorsements);
    v.extend_from_slice(operator_certs);
    v
}

/// A uniform wait of 200–800 ms, so the time to refusal tells nothing.
pub fn refusal_delay(rng: &mut dyn Rng) -> Duration {
    let mut b = [0u8; 8];
    rng.fill(&mut b);
    Duration::from_millis(200 + u64::from_le_bytes(b) % 601)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::SeededRng;

    #[test]
    fn refusal_delay_is_within_200_to_800_ms() {
        let mut rng = SeededRng::new(1);
        for _ in 0..1000 {
            let d = refusal_delay(&mut rng).as_millis() as u64;
            assert!((200..=800).contains(&d), "{d} ms");
        }
    }
}
