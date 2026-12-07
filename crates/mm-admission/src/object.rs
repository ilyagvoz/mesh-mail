//! The trust objects of design §6 and §7.1: signed objects, the common
//! header, and the typed bodies this layer judges.
//!
//! A [`SignedObject`] keeps its body as the exact bytes that were signed;
//! nothing here re-encodes a body after signing (§3.1). Parsing checks every
//! structural rule that needs no other object: header keys, the sequence
//! fields each signer class must carry, field types and sizes, name syntax,
//! key validity and the node's proof of possession. Rules that need other
//! objects (who may sign, chains, quorums, time) live in [`crate::trust`].

use crate::cbor::{self, FieldError, Fields, Value};
use crate::error::{Error, Result};
use crate::ids::{self, Kid, MeshId, NodeId, Oid};
use crate::sig::{PublicKey, Signer};

/// Default `max_object_bytes` (design §16, parameter 36).
pub const MAX_OBJECT_BYTES: usize = 12 * 1024;

/// The bytes the outer `[t, body, sig]` array adds around a body: the array
/// head, the type, the body's byte-string head and the 64-byte signature.
const EMBED_OVERHEAD: usize = 1 + 9 + 9 + 2 + 64;

/// Protocol version in key 0 of every body.
pub const PROTOCOL_VERSION: u64 = 1;

/// The statement types this layer handles (design §3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum ObjectType {
    Charter = 1,
    NodeCert = 2,
    Endorsement = 3,
    NodeKeys = 4,
    Revocation = 5,
    SuspensionVote = 6,
    PeerRecord = 7,
    PendingAdmission = 12,
    OperatorCert = 13,
    SuspensionLift = 14,
}

impl ObjectType {
    pub fn from_code(t: u64) -> Result<Self> {
        Ok(match t {
            1 => Self::Charter,
            2 => Self::NodeCert,
            3 => Self::Endorsement,
            4 => Self::NodeKeys,
            5 => Self::Revocation,
            6 => Self::SuspensionVote,
            7 => Self::PeerRecord,
            12 => Self::PendingAdmission,
            13 => Self::OperatorCert,
            14 => Self::SuspensionLift,
            other => return Err(Error::UnknownType(other)),
        })
    }

    pub fn code(self) -> u16 {
        self as u16
    }

    /// Whether this is in the trust class, which is reconciled before
    /// anything else on every session (design §9.1, §9.4).
    pub fn is_trust_class(self) -> bool {
        !matches!(self, Self::NodeKeys | Self::PeerRecord)
    }
}

/// `[t, body, sig]` as carried on the wire (design §3.3).
#[derive(Clone, PartialEq, Eq)]
pub struct SignedObject {
    t: ObjectType,
    body: Vec<u8>,
    sig: [u8; 64],
    oid: Oid,
}

impl std::fmt::Debug for SignedObject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SignedObject({:?}, {})", self.t, self.oid)
    }
}

impl SignedObject {
    pub fn from_parts(t: ObjectType, body: Vec<u8>, sig: [u8; 64]) -> Self {
        let oid = ids::oid(t.code(), &body);
        Self { t, body, sig, oid }
    }

    /// Decodes the outer array with the size limit checked first.
    pub fn decode(bytes: &[u8], limit: usize) -> Result<Self> {
        if bytes.len() > limit {
            return Err(Error::TooLarge {
                len: bytes.len(),
                limit,
            });
        }
        Self::from_value(&cbor::decode(bytes, limit)?, limit)
    }

    /// From an already decoded `[t, body, sig]` item (inside a kit or a
    /// bundle). The body must be within `limit`.
    pub fn from_value(v: &Value, limit: usize) -> Result<Self> {
        let [t, body, sig] = v.as_array().ok_or(Error::Malformed("not an array"))? else {
            return Err(Error::Malformed("signed object is not [t, body, sig]"));
        };
        let t = ObjectType::from_code(t.as_u64().ok_or(Error::Malformed("type"))?)?;
        let body = body.as_bytes().ok_or(Error::Malformed("body"))?;
        if body.len() > limit {
            return Err(Error::TooLarge {
                len: body.len(),
                limit,
            });
        }
        let sig: [u8; 64] = sig
            .as_bytes()
            .and_then(|s| s.try_into().ok())
            .ok_or(Error::Malformed("signature"))?;
        Ok(Self::from_parts(t, body.to_vec(), sig))
    }

    pub fn to_value(&self) -> Value {
        Value::Array(vec![
            Value::Uint(u64::from(self.t.code())),
            Value::bytes(&self.body),
            Value::bytes(self.sig),
        ])
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&self.to_value())
    }

    /// The object as it sits inside another CBOR item (a kit, a bundle, a
    /// request or response body): a byte string holding its exact encoding,
    /// never a nested array, so its bytes and its id stay exact (design
    /// §3.3 "Embedded objects").
    pub fn embed(&self) -> Value {
        Value::Bytes(self.encode())
    }

    /// Reads an embedded object: a byte string that must hold exactly one
    /// strictly encoded `[t, body, sig]` whose body is within `limit`.
    pub fn from_embedded(v: &Value, limit: usize) -> Result<Self> {
        let bytes = v.as_bytes().ok_or(Error::Malformed(
            "embedded signed object is not a byte string",
        ))?;
        // The outer array adds its own few bytes to the body's limit.
        Self::decode(bytes, limit.saturating_add(EMBED_OVERHEAD)).and_then(|o| {
            if o.body.len() > limit {
                Err(Error::TooLarge {
                    len: o.body.len(),
                    limit,
                })
            } else {
                Ok(o)
            }
        })
    }

    pub fn object_type(&self) -> ObjectType {
        self.t
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub fn sig(&self) -> &[u8; 64] {
        &self.sig
    }

    pub fn oid(&self) -> Oid {
        self.oid
    }

    pub fn signature_input(&self) -> Vec<u8> {
        ids::signature_input(self.t.code(), &self.body)
    }

    pub fn verify(&self, pk: &PublicKey) -> Result<()> {
        pk.verify(&self.signature_input(), &self.sig)
    }
}

/// The common header, keys 0–7 (design §3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub t: ObjectType,
    pub mesh: MeshId,
    pub signer: Kid,
    pub hlc: u64,
    /// `cseq` and `cprev`, carried by operator- and root-signed statements.
    pub chain: Option<ChainPos>,
}

/// A statement's place in its signing key's chain (`cseq`, `cprev`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainPos {
    pub cseq: u64,
    pub cprev: Option<Oid>,
}

impl Header {
    /// The milliseconds of the HLC (48-bit ms ‖ 16-bit counter, §13.1).
    pub fn hlc_ms(&self) -> u64 {
        self.hlc >> 16
    }

    fn entries(&self) -> Vec<(u64, Value)> {
        let mut e = vec![
            (0, Value::Uint(PROTOCOL_VERSION)),
            (1, Value::Uint(u64::from(self.t.code()))),
            (2, Value::bytes(self.mesh.0)),
            (3, Value::bytes(self.signer.0)),
            (4, Value::Uint(self.hlc)),
        ];
        if let Some(c) = self.chain {
            e.push((6, Value::Uint(c.cseq)));
            e.push((7, Value::opt_bytes(c.cprev.map(|o| o.0))));
        }
        e
    }

    fn parse(f: &Fields<'_>, t: ObjectType) -> Result<Self> {
        f.only_known_low_keys(&[0, 1, 2, 3, 4, 5, 6, 7])
            .map_err(|_| Error::Malformed("unknown header key"))?;
        if f.u64(0).map_err(fe)? != PROTOCOL_VERSION {
            return Err(Error::Malformed("protocol version"));
        }
        if f.u64(1).map_err(fe)? != u64::from(t.code()) {
            return Err(Error::Malformed("inner type differs from outer type"));
        }
        if f.get(5).is_some() {
            // Device-signed statements are not trust objects of this layer.
            return Err(Error::Malformed("dseq in a trust object"));
        }
        let chain = match (f.get(6), f.get(7)) {
            (None, None) => None,
            (Some(_), Some(_)) => {
                let cseq = f.u64(6).map_err(fe)?;
                let cprev = f.opt_array_n::<32>(7).map_err(fe)?.map(Oid);
                if cseq == 0 || (cseq == 1) != cprev.is_none() {
                    return Err(Error::Malformed("cseq/cprev"));
                }
                Some(ChainPos { cseq, cprev })
            }
            _ => return Err(Error::Malformed("cseq without cprev or the reverse")),
        };
        Ok(Self {
            t,
            mesh: Oid(f.array_n(2).map_err(fe)?),
            signer: Kid(f.array_n(3).map_err(fe)?),
            hlc: f.u64(4).map_err(fe)?,
            chain,
        })
    }
}

fn fe(e: FieldError) -> Error {
    let _ = e;
    Error::Malformed("a field is missing or of the wrong type")
}

/// The Charter (t = 1, design §6.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Charter {
    pub name: String,
    pub version: u64,
    pub prev: Option<Oid>,
    pub root_pk: [u8; 32],
    pub stewards: Vec<(String, Kid)>,
    pub threshold: u64,
    /// Parameter number → value (design §16.1). Missing means default.
    pub params: Vec<(u64, Value)>,
    pub suites: Vec<u64>,
    pub succession: (u64, u64),
    pub alpn: String,
    pub root_last: Option<Oid>,
}

/// An Operator Certificate (t = 13, design §6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatorCert {
    pub op_pk: [u8; 32],
    pub label: String,
    pub rights: u64,
    pub max_nodes: u64,
    pub not_before: u64,
    pub not_after: u64,
}

/// Rights bits of an Operator Certificate.
pub mod rights {
    pub const ENDORSE: u64 = 1;
    pub const VOTE: u64 = 2;
    pub const SPONSOR: u64 = 4;
}

/// A Node Certificate (t = 2, design §6.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeCert {
    pub node_pk: [u8; 32],
    pub pop: [u8; 64],
    pub name: String,
    pub op_label: String,
    pub roles: u64,
    pub not_before: u64,
    pub not_after: u64,
    pub nonce: [u8; 16],
    pub renews: Option<Oid>,
    pub kit_hint: Vec<NodeId>,
    pub op_pk: [u8; 32],
}

impl NodeCert {
    pub fn node_id(&self) -> NodeId {
        ids::kid(ids::KeyAlg::Ed25519, &self.node_pk)
    }

    pub fn operator(&self) -> Kid {
        ids::kid(ids::KeyAlg::Ed25519, &self.op_pk)
    }
}

/// The proof-of-possession input: `"MM1-POP" ‖ 0x00 ‖ mesh_id ‖
/// operator_kid ‖ name ‖ nonce` (design §6.5).
pub fn pop_input(mesh: &MeshId, operator: &Kid, name: &str, nonce: &[u8; 16]) -> Vec<u8> {
    let mut m = b"MM1-POP\0".to_vec();
    m.extend_from_slice(&mesh.0);
    m.extend_from_slice(&operator.0);
    m.extend_from_slice(name.as_bytes());
    m.extend_from_slice(nonce);
    m
}

/// Node names: `[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?` (design §6.5).
pub fn valid_node_name(name: &str) -> bool {
    let b = name.as_bytes();
    let alnum = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    match b.len() {
        1 => alnum(&b[0]),
        2..=32 => {
            alnum(&b[0])
                && alnum(&b[b.len() - 1])
                && b[1..b.len() - 1].iter().all(|c| alnum(c) || *c == b'-')
        }
        _ => false,
    }
}

/// An Endorsement (t = 3, design §6.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endorsement {
    pub subject: Oid,
    pub subject_node: NodeId,
    pub kind: u64,
    pub checked: u64,
    pub note: Option<String>,
}

/// Endorsement kinds.
pub mod endorse_kind {
    pub const ADMIT: u64 = 1;
    pub const RENEW: u64 = 2;
    pub const SUCCESSION: u64 = 3;
}

/// A node's published keys (t = 4, design §8.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeKeys {
    pub epoch: u64,
    pub suite: u64,
    pub handshake_pk: Vec<u8>,
    pub release_pk: Vec<u8>,
    pub not_before: u64,
    pub not_after: u64,
    pub bundle_pk: Vec<u8>,
}

/// A Revocation (t = 5, design §6.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocation {
    pub subject: Kid,
    pub subject_kind: u64,
    pub reason: u64,
    pub effective: u64,
    pub last_good: Option<Oid>,
    pub evidence: Vec<Oid>,
}

/// The most oids a Revocation's `evidence` may list (§6.8 field 21, design
/// v1.4 row 35 (d)); more is malformed, and no tool signs one.
pub const MAX_EVIDENCE: usize = 16;

/// Revocation subject kinds and reasons.
pub mod revoke {
    pub const NODE: u64 = 1;
    pub const OPERATOR: u64 = 2;
    pub const COMPROMISE: u64 = 1;
    pub const MISBEHAVIOUR: u64 = 2;
    pub const RETIRED: u64 = 3;
    pub const SUPERSEDED: u64 = 4;
}

/// A SuspensionVote (t = 6, design §6.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuspensionVote {
    pub subject: Kid,
    pub subject_kind: u64,
    pub reason: u64,
    pub evidence: Vec<Oid>,
    pub note: String,
}

/// A SuspensionLift (t = 14, design §6.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuspensionLift {
    pub subject: Kid,
    pub votes: Vec<Oid>,
}

/// A PendingAdmission (t = 12, design §6.7 step 3): a sponsoring
/// operator's request, in mesh state, that certified operators endorse a
/// NodeCert. Like every statement of an operator key it is a link of that
/// key's chain; it counts for nothing in the allied rule (design v1.4 row
/// 28).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingAdmission {
    /// The NodeCert to endorse, as its exact signed bytes (key 16).
    pub subject: SignedObject,
    /// When it leaves mesh state, ms (key 17; at most 14 days on, §6.7).
    pub expires: u64,
    /// The sponsor's message to the endorsers (key 18).
    pub message: String,
}

/// The longest a PendingAdmission stays in mesh state after its `hlc`
/// (§6.7 step 3: `expires` is at most 14 days on).
pub const PENDING_ADMISSION_MAX_LIFE: u64 = 14 * 86_400_000;

/// One address in a PeerRecord.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerAddr {
    /// 4 or 16 bytes; for kind 4, the rendezvous node's 32-byte id.
    pub ip: Vec<u8>,
    pub port: u16,
    /// 1 LAN, 2 public, 3 observed by a peer, 4 via rendezvous.
    pub kind: u64,
}

/// Most addresses a PeerRecord may list (§7.1, design v1.4 row 35 (c));
/// origination keeps the active ones first.
pub const PEER_RECORD_MAX_ADDRS: usize = 16;

/// Most links a PeerRecord may list (row 35 (c)).
pub const PEER_RECORD_MAX_LINKS: usize = 32;

/// Most bytes of a PeerRecord's `sw` (row 35 (c)).
pub const PEER_RECORD_MAX_SW: usize = 64;

/// A signed PeerRecord for discovery (t = 7, design §7.1). Fields this
/// layer does not interpret (links, queue, time, elog) are kept as they
/// came, so the routing layer can read them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRecord {
    pub seq: u64,
    pub addrs: Vec<PeerAddr>,
    pub links: Vec<Value>,
    pub queue: Option<Value>,
    pub time: Option<Value>,
    pub disc_epoch: u64,
    pub sw: String,
    pub elog: Option<Value>,
}

/// A typed body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Charter(Charter),
    NodeCert(NodeCert),
    Endorsement(Endorsement),
    NodeKeys(NodeKeys),
    Revocation(Revocation),
    SuspensionVote(SuspensionVote),
    PeerRecord(PeerRecord),
    OperatorCert(OperatorCert),
    SuspensionLift(SuspensionLift),
    PendingAdmission(PendingAdmission),
}

impl Body {
    pub fn object_type(&self) -> ObjectType {
        match self {
            Self::Charter(_) => ObjectType::Charter,
            Self::NodeCert(_) => ObjectType::NodeCert,
            Self::Endorsement(_) => ObjectType::Endorsement,
            Self::NodeKeys(_) => ObjectType::NodeKeys,
            Self::Revocation(_) => ObjectType::Revocation,
            Self::SuspensionVote(_) => ObjectType::SuspensionVote,
            Self::PeerRecord(_) => ObjectType::PeerRecord,
            Self::OperatorCert(_) => ObjectType::OperatorCert,
            Self::SuspensionLift(_) => ObjectType::SuspensionLift,
            Self::PendingAdmission(_) => ObjectType::PendingAdmission,
        }
    }

    fn entries(&self) -> Vec<(u64, Value)> {
        match self {
            Self::Charter(c) => vec![
                (16, Value::text(&c.name)),
                (17, Value::Uint(c.version)),
                (18, Value::opt_bytes(c.prev.map(|o| o.0))),
                (19, Value::bytes(c.root_pk)),
                (
                    20,
                    Value::Array(
                        c.stewards
                            .iter()
                            .map(|(l, k)| Value::map([(0, Value::text(l)), (1, Value::bytes(k.0))]))
                            .collect(),
                    ),
                ),
                (21, Value::Uint(c.threshold)),
                (22, Value::map(c.params.clone())),
                (
                    23,
                    Value::Array(c.suites.iter().map(|s| Value::Uint(*s)).collect()),
                ),
                (
                    24,
                    Value::map([
                        (0, Value::Uint(c.succession.0)),
                        (1, Value::Uint(c.succession.1)),
                    ]),
                ),
                (25, Value::text(&c.alpn)),
                (26, Value::opt_bytes(c.root_last.map(|o| o.0))),
            ],
            Self::OperatorCert(o) => vec![
                (16, Value::bytes(o.op_pk)),
                (17, Value::text(&o.label)),
                (18, Value::Uint(o.rights)),
                (19, Value::Uint(o.max_nodes)),
                (20, Value::Uint(o.not_before)),
                (21, Value::Uint(o.not_after)),
            ],
            Self::NodeCert(n) => vec![
                (16, Value::bytes(n.node_pk)),
                (17, Value::bytes(n.pop)),
                (18, Value::text(&n.name)),
                (19, Value::text(&n.op_label)),
                (20, Value::Uint(n.roles)),
                (21, Value::Uint(n.not_before)),
                (22, Value::Uint(n.not_after)),
                (23, Value::bytes(n.nonce)),
                (24, Value::opt_bytes(n.renews.map(|o| o.0))),
                (
                    25,
                    Value::Array(n.kit_hint.iter().map(|k| Value::bytes(k.0)).collect()),
                ),
                (26, Value::bytes(n.op_pk)),
            ],
            Self::Endorsement(e) => {
                let mut v = vec![
                    (16, Value::bytes(e.subject.0)),
                    (17, Value::bytes(e.subject_node.0)),
                    (18, Value::Uint(e.kind)),
                    (19, Value::Uint(e.checked)),
                ];
                if let Some(n) = &e.note {
                    v.push((20, Value::text(n)));
                }
                v
            }
            Self::NodeKeys(k) => vec![
                (16, Value::Uint(k.epoch)),
                (17, Value::Uint(k.suite)),
                (18, Value::bytes(&k.handshake_pk)),
                (19, Value::bytes(&k.release_pk)),
                (20, Value::Uint(k.not_before)),
                (21, Value::Uint(k.not_after)),
                (22, Value::bytes(&k.bundle_pk)),
            ],
            Self::Revocation(r) => vec![
                (16, Value::bytes(r.subject.0)),
                (17, Value::Uint(r.subject_kind)),
                (18, Value::Uint(r.reason)),
                (19, Value::Uint(r.effective)),
                (20, Value::opt_bytes(r.last_good.map(|o| o.0))),
                (21, oids(&r.evidence)),
            ],
            Self::SuspensionVote(s) => vec![
                (16, Value::bytes(s.subject.0)),
                (17, Value::Uint(s.subject_kind)),
                (18, Value::Uint(s.reason)),
                (19, oids(&s.evidence)),
                (20, Value::text(&s.note)),
            ],
            Self::SuspensionLift(s) => {
                vec![(16, Value::bytes(s.subject.0)), (17, oids(&s.votes))]
            }
            Self::PendingAdmission(p) => vec![
                (16, Value::Bytes(p.subject.encode())),
                (17, Value::Uint(p.expires)),
                (18, Value::text(&p.message)),
            ],
            Self::PeerRecord(p) => {
                let mut v = vec![
                    (16, Value::Uint(p.seq)),
                    (
                        17,
                        Value::Array(
                            p.addrs
                                .iter()
                                .map(|a| {
                                    Value::map([
                                        (0, Value::bytes(&a.ip)),
                                        (1, Value::Uint(u64::from(a.port))),
                                        (2, Value::Uint(a.kind)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (18, Value::Array(p.links.clone())),
                    (21, Value::Uint(p.disc_epoch)),
                    (22, Value::text(&p.sw)),
                ];
                for (k, o) in [(19, &p.queue), (20, &p.time), (23, &p.elog)] {
                    if let Some(val) = o {
                        v.push((k, val.clone()));
                    }
                }
                v
            }
        }
    }

    fn parse(t: ObjectType, f: &Fields<'_>) -> Result<Self> {
        Ok(match t {
            ObjectType::Charter => {
                let stewards = f
                    .array(20)
                    .map_err(fe)?
                    .iter()
                    .map(|s| {
                        let m = s.as_map().ok_or(Error::Malformed("steward"))?;
                        m.only_keys(&[0, 1]).map_err(fe)?;
                        Ok((
                            m.text(0).map_err(fe)?.to_owned(),
                            Kid(m.array_n(1).map_err(fe)?),
                        ))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let params = f.map(22).map_err(fe)?.0.to_vec();
                let suites = f
                    .array(23)
                    .map_err(fe)?
                    .iter()
                    .map(|s| s.as_u64().ok_or(Error::Malformed("suite")))
                    .collect::<Result<Vec<_>>>()?;
                let succ = f.map(24).map_err(fe)?;
                succ.only_keys(&[0, 1]).map_err(fe)?;
                let c = Charter {
                    name: f.text(16).map_err(fe)?.to_owned(),
                    version: f.u64(17).map_err(fe)?,
                    prev: f.opt_array_n::<32>(18).map_err(fe)?.map(Oid),
                    root_pk: f.array_n(19).map_err(fe)?,
                    stewards,
                    threshold: f.u64(21).map_err(fe)?,
                    params,
                    suites,
                    succession: (succ.u64(0).map_err(fe)?, succ.u64(1).map_err(fe)?),
                    alpn: f.text(25).map_err(fe)?.to_owned(),
                    root_last: f.absent_or_array_n::<32>(26).map_err(fe)?.map(Oid),
                };
                PublicKey::from_bytes(&c.root_pk)?;
                if c.version == 0 || (c.version == 1) != c.prev.is_none() {
                    return Err(Error::Malformed("charter version/prev"));
                }
                if c.threshold == 0 || c.threshold > c.stewards.len() as u64 {
                    return Err(Error::Malformed("charter threshold"));
                }
                crate::params::Params::check_charter(&c.params)?;
                Self::Charter(c)
            }
            ObjectType::OperatorCert => {
                let o = OperatorCert {
                    op_pk: f.array_n(16).map_err(fe)?,
                    label: f.text(17).map_err(fe)?.to_owned(),
                    rights: f.u64(18).map_err(fe)?,
                    max_nodes: f.u64(19).map_err(fe)?,
                    not_before: f.u64(20).map_err(fe)?,
                    not_after: f.u64(21).map_err(fe)?,
                };
                PublicKey::from_bytes(&o.op_pk)?;
                if o.not_after < o.not_before {
                    return Err(Error::Malformed("operator cert validity"));
                }
                Self::OperatorCert(o)
            }
            ObjectType::NodeCert => {
                let n = NodeCert {
                    node_pk: f.array_n(16).map_err(fe)?,
                    pop: f.array_n(17).map_err(fe)?,
                    name: f.text(18).map_err(fe)?.to_owned(),
                    op_label: f.text(19).map_err(fe)?.to_owned(),
                    roles: f.u64(20).map_err(fe)?,
                    not_before: f.u64(21).map_err(fe)?,
                    not_after: f.u64(22).map_err(fe)?,
                    nonce: f.array_n(23).map_err(fe)?,
                    renews: f.opt_array_n::<32>(24).map_err(fe)?.map(Oid),
                    kit_hint: match f.get(25) {
                        None => Vec::new(),
                        Some(_) => f
                            .array(25)
                            .map_err(fe)?
                            .iter()
                            .map(|v| {
                                v.as_bytes()
                                    .and_then(|b| b.try_into().ok())
                                    .map(Kid)
                                    .ok_or(Error::Malformed("kit_hint"))
                            })
                            .collect::<Result<Vec<_>>>()?,
                    },
                    op_pk: f.array_n(26).map_err(fe)?,
                };
                PublicKey::from_bytes(&n.node_pk)?;
                PublicKey::from_bytes(&n.op_pk)?;
                if !valid_node_name(&n.name) {
                    return Err(Error::Malformed("node name syntax"));
                }
                if n.not_after < n.not_before {
                    return Err(Error::Malformed("node cert validity"));
                }
                Self::NodeCert(n)
            }
            ObjectType::Endorsement => {
                let note = f.opt_text(20).map_err(fe)?.map(str::to_owned);
                if note.as_ref().is_some_and(|n| n.len() > 256) {
                    return Err(Error::Malformed("endorsement note over 256 bytes"));
                }
                let e = Endorsement {
                    subject: Oid(f.array_n(16).map_err(fe)?),
                    subject_node: Kid(f.array_n(17).map_err(fe)?),
                    kind: f.u64(18).map_err(fe)?,
                    checked: f.u64(19).map_err(fe)?,
                    note,
                };
                if !(1..=3).contains(&e.kind) {
                    return Err(Error::Malformed("endorsement kind"));
                }
                // A succession endorsement signs a proposal, not a node:
                // its `subject_node` is 32 zero bytes (§6.5, design v1.4
                // row 25 (d)).
                if e.kind == endorse_kind::SUCCESSION && e.subject_node != Kid([0; 32]) {
                    return Err(Error::Malformed("succession endorsement names a node"));
                }
                Self::Endorsement(e)
            }
            ObjectType::NodeKeys => Self::NodeKeys(NodeKeys {
                epoch: f.u64(16).map_err(fe)?,
                suite: f.u64(17).map_err(fe)?,
                handshake_pk: f.bytes(18).map_err(fe)?.to_vec(),
                release_pk: f.bytes(19).map_err(fe)?.to_vec(),
                not_before: f.u64(20).map_err(fe)?,
                not_after: f.u64(21).map_err(fe)?,
                bundle_pk: f.bytes(22).map_err(fe)?.to_vec(),
            }),
            ObjectType::Revocation => {
                let r = Revocation {
                    subject: Kid(f.array_n(16).map_err(fe)?),
                    subject_kind: f.u64(17).map_err(fe)?,
                    reason: f.u64(18).map_err(fe)?,
                    effective: f.u64(19).map_err(fe)?,
                    last_good: f.opt_array_n::<32>(20).map_err(fe)?.map(Oid),
                    evidence: read_oids(f, 21)?,
                };
                if !(1..=4).contains(&r.reason) || !(1..=5).contains(&r.subject_kind) {
                    return Err(Error::Malformed("revocation reason or kind"));
                }
                if r.subject_kind == revoke::OPERATOR && r.last_good.is_none() {
                    // §6.8: required for operator keys, for every reason.
                    return Err(Error::Malformed("operator revocation without last_good"));
                }
                if r.last_good.is_none() && r.reason > revoke::MISBEHAVIOUR {
                    return Err(Error::Malformed("last_good null with reason 3 or 4"));
                }
                if r.evidence.len() > MAX_EVIDENCE {
                    // §6.8 field 21, design v1.4 row 35 (d).
                    return Err(Error::Malformed("revocation evidence of more than 16 oids"));
                }
                Self::Revocation(r)
            }
            ObjectType::SuspensionVote => Self::SuspensionVote(SuspensionVote {
                subject: Kid(f.array_n(16).map_err(fe)?),
                subject_kind: f.u64(17).map_err(fe)?,
                reason: f.u64(18).map_err(fe)?,
                evidence: read_oids(f, 19)?,
                note: f.text(20).map_err(fe)?.to_owned(),
            }),
            ObjectType::SuspensionLift => Self::SuspensionLift(SuspensionLift {
                subject: Kid(f.array_n(16).map_err(fe)?),
                votes: read_oids(f, 17)?,
            }),
            ObjectType::PendingAdmission => {
                // The subject is a NodeCert's exact signed bytes; it is
                // parsed against the PendingAdmission's own mesh in
                // `Statement::parse`.
                let subject = SignedObject::decode(f.bytes(16).map_err(fe)?, MAX_OBJECT_BYTES)?;
                if subject.object_type() != ObjectType::NodeCert {
                    return Err(Error::Malformed(
                        "PendingAdmission subject is not a NodeCert",
                    ));
                }
                Self::PendingAdmission(PendingAdmission {
                    subject,
                    expires: f.u64(17).map_err(fe)?,
                    message: f.text(18).map_err(fe)?.to_owned(),
                })
            }
            ObjectType::PeerRecord => {
                let addrs = f
                    .array(17)
                    .map_err(fe)?
                    .iter()
                    .map(|a| {
                        let m = a.as_map().ok_or(Error::Malformed("peer address"))?;
                        m.only_keys(&[0, 1, 2]).map_err(fe)?;
                        let ip = m.bytes(0).map_err(fe)?.to_vec();
                        let kind = m.u64(2).map_err(fe)?;
                        let ok_len = if kind == 4 {
                            ip.len() == 32
                        } else {
                            ip.len() == 4 || ip.len() == 16
                        };
                        let port = u16::try_from(m.u64(1).map_err(fe)?)
                            .map_err(|_| Error::Malformed("port"))?;
                        if !ok_len || !(1..=4).contains(&kind) {
                            return Err(Error::Malformed("peer address"));
                        }
                        Ok(PeerAddr { ip, port, kind })
                    })
                    .collect::<Result<Vec<_>>>()?;
                Self::PeerRecord(PeerRecord {
                    seq: f.u64(16).map_err(fe)?,
                    addrs,
                    links: f.array(18).map_err(fe)?.to_vec(),
                    queue: f.get(19).cloned(),
                    time: f.get(20).cloned(),
                    disc_epoch: f.u64(21).map_err(fe)?,
                    sw: f.text(22).map_err(fe)?.to_owned(),
                    elog: f.get(23).cloned(),
                })
            }
        })
    }
}

fn oids(v: &[Oid]) -> Value {
    Value::Array(v.iter().map(|o| Value::bytes(o.0)).collect())
}

fn read_oids(f: &Fields<'_>, key: u64) -> Result<Vec<Oid>> {
    f.array(key)
        .map_err(fe)?
        .iter()
        .map(|v| {
            v.as_bytes()
                .and_then(|b| b.try_into().ok())
                .map(Oid)
                .ok_or(Error::Malformed("oid list"))
        })
        .collect()
}

/// A parsed statement: the signed bytes, header and typed body. Its
/// signature has not necessarily been checked; see [`crate::trust`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub obj: SignedObject,
    pub header: Header,
    pub body: Body,
}

impl Statement {
    /// Parses a signed object's body (design §3.3 verification order up to,
    /// not including, the signature): `body.t == t`, `v == 1`, the mesh id
    /// (`expected_mesh`; the genesis Charter carries 32 zero bytes), the
    /// sequence fields each type's signer class requires, and the body's own
    /// structural rules.
    pub fn parse(obj: SignedObject, expected_mesh: Option<&MeshId>) -> Result<Self> {
        let t = obj.object_type();
        let v = cbor::decode(obj.body(), obj.body().len())?;
        let f = v.as_map().ok_or(Error::Malformed("body is not a map"))?;
        let header = Header::parse(&f, t)?;
        let body = Body::parse(t, &f)?;
        let genesis = matches!(&body, Body::Charter(c) if c.version == 1);
        match (genesis, expected_mesh) {
            (true, _) if header.mesh != Oid::default() => {
                return Err(Error::Malformed(
                    "genesis charter must carry a zero mesh id",
                ));
            }
            (false, Some(m)) if header.mesh != *m => return Err(Error::WrongMesh),
            (false, None) => return Err(Error::WrongMesh),
            _ => {}
        }
        let needs_chain = match t {
            ObjectType::Charter
            | ObjectType::OperatorCert
            | ObjectType::SuspensionLift
            | ObjectType::NodeCert
            | ObjectType::Endorsement
            | ObjectType::SuspensionVote
            | ObjectType::PendingAdmission => Some(true),
            ObjectType::NodeKeys | ObjectType::PeerRecord => Some(false),
            // Depends on who signed it; checked when the signer is resolved.
            ObjectType::Revocation => None,
        };
        if needs_chain.is_some_and(|n| n != header.chain.is_some()) {
            return Err(Error::Malformed(
                "sequence fields do not fit the signer class",
            ));
        }
        if let Body::NodeCert(n) = &body {
            if header.signer != n.operator() {
                return Err(Error::Malformed("NodeCert signer is not its op_pk"));
            }
            let node = PublicKey::from_bytes(&n.node_pk)?;
            node.verify(
                &pop_input(&header.mesh, &header.signer, &n.name, &n.nonce),
                &n.pop,
            )
            .map_err(|_| Error::Invalid("proof of possession does not verify"))?;
        }
        if let Body::Revocation(r) = &body
            && r.effective > header.hlc_ms()
        {
            return Err(Error::Malformed("revocation effective after its hlc"));
        }
        if let Body::PendingAdmission(p) = &body {
            // Its NodeCert must be one of this mesh, with a valid proof of
            // possession and name; nothing else about it is judged here
            // (design v1.4 row 28: it counts for nothing).
            Self::parse(p.subject.clone(), Some(&header.mesh)).map_err(|_| {
                Error::Malformed("PendingAdmission subject is not a valid NodeCert")
            })?;
        }
        Ok(Self { obj, header, body })
    }

    /// Decodes and parses wire bytes.
    pub fn decode(bytes: &[u8], limit: usize, mesh: Option<&MeshId>) -> Result<Self> {
        Self::parse(SignedObject::decode(bytes, limit)?, mesh)
    }

    pub fn oid(&self) -> Oid {
        self.obj.oid()
    }
}

/// Encodes a header and body and signs them. The header must name the
/// signer's key id.
pub fn sign(signer: &dyn Signer, header: &Header, body: &Body) -> Result<SignedObject> {
    if header.signer != signer.kid() {
        return Err(Error::NotAuthorised("header does not name the signing key"));
    }
    if header.t != body.object_type() {
        return Err(Error::Malformed("header type differs from body type"));
    }
    let mut entries = header.entries();
    entries.extend(body.entries());
    let bytes = cbor::encode(&Value::map(entries));
    let input = ids::signature_input(header.t.code(), &bytes);
    let sig = signer.try_sign(&input)?;
    // A signer that failed without saying so (a broken FROST round, a
    // hardware key) must not hand out a statement that no node accepts:
    // in a chain it would take a `cseq` that nothing can then fill.
    signer
        .public_key()
        .verify(&input, &sig)
        .map_err(|_| Error::Crypto("the signer produced an invalid signature"))?;
    Ok(SignedObject::from_parts(header.t, bytes, sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_names() {
        for ok in ["a", "n1", "node-4", "a-b-c", &"x".repeat(32)] {
            assert!(valid_node_name(ok), "{ok}");
        }
        for bad in ["", "-a", "a-", "A", "a_b", "é", &"x".repeat(33)] {
            assert!(!valid_node_name(bad), "{bad}");
        }
    }

    #[test]
    fn signed_object_limit_is_checked_first() {
        let big = vec![0u8; MAX_OBJECT_BYTES + 1];
        assert!(matches!(
            SignedObject::decode(&big, MAX_OBJECT_BYTES),
            Err(Error::TooLarge { .. })
        ));
    }
}
