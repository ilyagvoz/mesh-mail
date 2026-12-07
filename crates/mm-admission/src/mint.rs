//! Making trust statements: the operator and steward side of admission
//! (design §6.3–§6.8). Each chain-signing key (the root, every operator)
//! keeps a [`Chain`] so its statements get consecutive `cseq` and the right
//! `cprev`; a tool persists it between runs.

use crate::error::Result;
use crate::ids::{Kid, MeshId, Oid};
use crate::object::{
    self, Body, ChainPos, Charter, Endorsement, Header, NodeCert, NodeKeys, ObjectType,
    OperatorCert, PeerRecord, PendingAdmission, Revocation, SignedObject, SuspensionLift,
    SuspensionVote, endorse_kind,
};
use crate::rng::Rng;
use crate::sig::{PublicKey, Signer};

/// An HLC for a wall-clock time in ms with counter 0 (§13.1).
pub fn hlc(ms: u64) -> u64 {
    ms << 16
}

/// One key's statement chain: the next `cseq`, the current head, and the
/// `hlc` of the head, which the next statement may not go below (§3.2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Chain {
    pub next: u64,
    pub head: Option<Oid>,
    /// The head's `hlc` (0 before the first statement).
    pub last_hlc: u64,
    /// The Charter's `max_object_bytes` (§16, parameter 36) that a
    /// statement must fit before it takes a position; 0 means the default
    /// (design v1.4 row 33 (h)).
    pub max_object_bytes: u64,
}

impl Chain {
    pub fn new() -> Self {
        Self {
            next: 1,
            head: None,
            last_hlc: 0,
            max_object_bytes: 0,
        }
    }

    /// The size limit a statement of this chain must fit.
    pub fn limit(&self) -> usize {
        match self.max_object_bytes {
            0 => crate::params::Params::default().max_object_bytes as usize,
            n => usize::try_from(n).unwrap_or(usize::MAX),
        }
    }

    fn pos(&self) -> ChainPos {
        ChainPos {
            cseq: self.next.max(1),
            cprev: self.head,
        }
    }

    fn advance(&mut self, oid: Oid, hlc: u64) {
        self.next = self.next.max(1) + 1;
        self.head = Some(oid);
        self.last_hlc = hlc;
    }
}

/// Signs a statement in `signer`'s chain and advances the chain.
///
/// Refuses an `hlc` lower than the chain head's: within one chain `hlc`
/// must not decrease (§3.2), and a node treats a falling one as a fork, so
/// signing it would stop every later statement of the key from counting.
/// Refuses too a statement that does not parse or whose whole encoded
/// object is over the chain's `max_object_bytes` (design v1.4 row 33 (h)),
/// as a peer's [`SignedObject::decode`] measures it: peers refuse it, so it
/// would leave a gap in the signer's own chain for good. Either way the
/// chain is left as it was.
pub fn sign_chained(
    signer: &dyn Signer,
    chain: &mut Chain,
    mesh: MeshId,
    hlc: u64,
    body: Body,
) -> Result<SignedObject> {
    if hlc < chain.last_hlc {
        return Err(crate::error::Error::Invalid(
            "hlc lower than the chain head's (design §3.2)",
        ));
    }
    let header = Header {
        t: body.object_type(),
        mesh,
        signer: signer.kid(),
        hlc,
        chain: Some(chain.pos()),
    };
    let obj = object::sign(signer, &header, &body)?;
    // The whole encoded object, as a peer's decode measures it.
    let limit = chain.limit();
    let len = obj.encode().len();
    if len > limit {
        return Err(crate::error::Error::TooLarge { len, limit });
    }
    object::Statement::parse(obj.clone(), Some(&mesh))?;
    chain.advance(obj.oid(), hlc);
    Ok(obj)
}

/// Signs a statement that carries no chain fields (node-signed).
pub fn sign_plain(signer: &dyn Signer, mesh: MeshId, hlc: u64, body: Body) -> Result<SignedObject> {
    let header = Header {
        t: body.object_type(),
        mesh,
        signer: signer.kid(),
        hlc,
        chain: None,
    };
    object::sign(signer, &header, &body)
}

/// The fields of a Charter a founder chooses.
#[derive(Clone, Debug)]
pub struct CharterSpec {
    pub name: String,
    pub stewards: Vec<(String, Kid)>,
    pub threshold: u64,
    pub params: Vec<(u64, crate::cbor::Value)>,
}

/// The genesis Charter, signed by the stewards' root (`cseq` 1). Its oid is
/// the mesh id. Refuses `params` that break a bound of §16.1
/// ([`crate::params::Params::check_charter`]) before it signs.
pub fn genesis_charter(
    root: &dyn Signer,
    chain: &mut Chain,
    spec: &CharterSpec,
    hlc: u64,
) -> Result<SignedObject> {
    crate::params::Params::check_charter(&spec.params)?;
    let body = Body::Charter(Charter {
        name: spec.name.clone(),
        version: 1,
        prev: None,
        root_pk: root.public_key().to_bytes(),
        stewards: spec.stewards.clone(),
        threshold: spec.threshold,
        params: spec.params.clone(),
        suites: vec![1],
        succession: (667, 30 * 86_400_000),
        alpn: "mm1".into(),
        root_last: None,
    });
    sign_chained(root, chain, MeshId::default(), hlc, body)
}

/// The next Charter after `prev`, signed by the current root. Passing a
/// new `root_pk` ends the current key's chain at this Charter (§6.2).
/// Refuses, before it signs and leaving the chain as it was, a `prev` that
/// is not a Charter of `mesh`, `params` that break a bound of §16.1, and an
/// `hlc` earlier than `prev`'s: a Charter takes force no earlier than the
/// one it follows, so a date before it would only mislead (design v1.4 row
/// 33, settled after pull request #32). Within one root key the chain
/// already refuses a falling `hlc`; this also covers a new root key's first
/// Charter, whose chain starts afresh. It also refuses a `root` that is not
/// the key `prev` names (`prev`'s `root_pk`, the new key after a handover),
/// whose Charter every node refuses (§6.2; the trust store's "Charter not
/// signed by the previous root key"); the key is read, nothing is signed.
pub fn next_charter(
    root: &dyn Signer,
    chain: &mut Chain,
    mesh: MeshId,
    prev: &SignedObject,
    new_root_pk: Option<[u8; 32]>,
    params: Option<Vec<(u64, crate::cbor::Value)>>,
    hlc: u64,
) -> Result<SignedObject> {
    let prev_oid = prev.oid();
    let prev = object::Statement::parse(prev.clone(), Some(&mesh))?;
    let Body::Charter(p) = &prev.body else {
        return Err(crate::error::Error::Invalid(
            "the Charter to follow is not a Charter",
        ));
    };
    if prev_oid != mesh && p.prev.is_none() {
        return Err(crate::error::Error::Invalid(
            "the Charter to follow is another mesh's genesis",
        ));
    }
    // The same test as the trust store's: the signer's key id against the
    // id of the key `prev` names.
    if PublicKey::from_bytes(&p.root_pk)?.kid() != root.kid() {
        return Err(crate::error::Error::NotAuthorised(
            "Charter not signed by the previous root key",
        ));
    }
    // The full HLC, counter bits included: two Charters in one millisecond
    // are still ordered.
    if hlc < prev.header.hlc {
        return Err(crate::error::Error::Invalid(
            "a Charter dated before the Charter it follows (design v1.4 row 33)",
        ));
    }
    let params = params.unwrap_or_else(|| p.params.clone());
    // Refused before any signing round, so no steward signs a Charter that
    // every node refuses (design v1.4 row 33 (e)).
    crate::params::Params::check_charter(&params)?;
    let body = Body::Charter(Charter {
        version: p.version + 1,
        prev: Some(prev_oid),
        root_pk: new_root_pk.unwrap_or(p.root_pk),
        params,
        ..p.clone()
    });
    sign_chained(root, chain, mesh, hlc, body)
}

/// An Operator Certificate from the root.
#[allow(clippy::too_many_arguments)]
pub fn operator_cert(
    root: &dyn Signer,
    chain: &mut Chain,
    mesh: MeshId,
    op: &dyn Signer,
    label: &str,
    rights: u64,
    validity: (u64, u64),
    hlc: u64,
) -> Result<SignedObject> {
    sign_chained(
        root,
        chain,
        mesh,
        hlc,
        Body::OperatorCert(OperatorCert {
            op_pk: op.public_key().to_bytes(),
            label: label.into(),
            rights,
            max_nodes: 0,
            not_before: validity.0,
            not_after: validity.1,
        }),
    )
}

/// What `node init` produces (§6.7 step 1): the node's proof that it holds
/// its key, bound to the mesh, its operator and its name.
#[derive(Clone, Debug)]
pub struct JoinRequest {
    pub node_pk: [u8; 32],
    pub name: String,
    pub pop: [u8; 64],
    pub nonce: [u8; 16],
}

pub fn join_request(
    node: &dyn Signer,
    mesh: &MeshId,
    operator: &Kid,
    name: &str,
    rng: &mut dyn Rng,
) -> JoinRequest {
    let mut nonce = [0u8; 16];
    rng.fill(&mut nonce);
    let pop = node.sign_bytes(&object::pop_input(mesh, operator, name, &nonce));
    JoinRequest {
        node_pk: node.public_key().to_bytes(),
        name: name.into(),
        pop,
        nonce,
    }
}

/// The operator signs the node's NodeCert (§6.7 step 2).
#[allow(clippy::too_many_arguments)]
pub fn node_cert(
    op: &dyn Signer,
    chain: &mut Chain,
    mesh: MeshId,
    req: &JoinRequest,
    op_label: &str,
    roles: u64,
    validity: (u64, u64),
    renews: Option<Oid>,
    hlc: u64,
) -> Result<SignedObject> {
    sign_chained(
        op,
        chain,
        mesh,
        hlc,
        Body::NodeCert(NodeCert {
            node_pk: req.node_pk,
            pop: req.pop,
            name: req.name.clone(),
            op_label: op_label.into(),
            roles,
            not_before: validity.0,
            not_after: validity.1,
            nonce: req.nonce,
            renews,
            kit_hint: Vec::new(),
            op_pk: op.public_key().to_bytes(),
        }),
    )
}

/// An endorsement of a NodeCert, by a certified operator or the root.
pub fn endorse(
    by: &dyn Signer,
    chain: &mut Chain,
    mesh: MeshId,
    node_cert: &SignedObject,
    checked: u64,
    hlc: u64,
) -> Result<SignedObject> {
    let s = object::Statement::parse(node_cert.clone(), Some(&mesh))?;
    let (node, kind) = match &s.body {
        Body::NodeCert(n) => (
            n.node_id(),
            if n.renews.is_some() {
                endorse_kind::RENEW
            } else {
                endorse_kind::ADMIT
            },
        ),
        _ => return Err(crate::error::Error::Invalid("not a NodeCert")),
    };
    sign_chained(
        by,
        chain,
        mesh,
        hlc,
        Body::Endorsement(Endorsement {
            subject: node_cert.oid(),
            subject_node: node,
            kind,
            checked,
            note: None,
        }),
    )
}

/// A node's published keys (§8.2).
pub fn node_keys(
    node: &dyn Signer,
    mesh: MeshId,
    epoch: u64,
    handshake_pk: [u8; 32],
    validity: (u64, u64),
    hlc: u64,
) -> Result<SignedObject> {
    sign_plain(
        node,
        mesh,
        hlc,
        Body::NodeKeys(NodeKeys {
            epoch,
            suite: 1,
            handshake_pk: handshake_pk.to_vec(),
            // The release and bundle keys belong to the mail and bundle
            // work; until then they repeat the handshake key's slot length.
            release_pk: handshake_pk.to_vec(),
            not_before: validity.0,
            not_after: validity.1,
            bundle_pk: handshake_pk.to_vec(),
        }),
    )
}

/// A node's signed PeerRecord (§7.1).
/// A node's PeerRecord (§7.1). Origination trims it to what every node
/// stores (design v1.4 row 35 (c)): the first 16 addresses and 32 links,
/// and `sw` to 64 bytes (at a character boundary).
pub fn peer_record(
    node: &dyn Signer,
    mesh: MeshId,
    mut record: PeerRecord,
    hlc: u64,
) -> Result<SignedObject> {
    record.addrs.truncate(object::PEER_RECORD_MAX_ADDRS);
    record.links.truncate(object::PEER_RECORD_MAX_LINKS);
    if record.sw.len() > object::PEER_RECORD_MAX_SW {
        let mut end = object::PEER_RECORD_MAX_SW;
        while !record.sw.is_char_boundary(end) {
            end -= 1;
        }
        record.sw.truncate(end);
    }
    sign_plain(node, mesh, hlc, Body::PeerRecord(record))
}

/// A revocation signed by a chain key (root or operator). Refuses `evidence`
/// of more than [`object::MAX_EVIDENCE`] oids, which every node refuses as
/// malformed (design v1.4 row 35 (d)), before it takes a chain position.
pub fn revoke_chained(
    by: &dyn Signer,
    chain: &mut Chain,
    mesh: MeshId,
    r: Revocation,
    hlc: u64,
) -> Result<SignedObject> {
    check_evidence(&r)?;
    sign_chained(by, chain, mesh, hlc, Body::Revocation(r))
}

/// A node revoking its own key (no chain fields). Refuses what
/// [`revoke_chained`] refuses.
pub fn revoke_self(
    node: &dyn Signer,
    mesh: MeshId,
    r: Revocation,
    hlc: u64,
) -> Result<SignedObject> {
    check_evidence(&r)?;
    sign_plain(node, mesh, hlc, Body::Revocation(r))
}

fn check_evidence(r: &Revocation) -> Result<()> {
    if r.evidence.len() > object::MAX_EVIDENCE {
        return Err(crate::error::Error::Malformed(
            "revocation evidence of more than 16 oids",
        ));
    }
    Ok(())
}

pub fn suspension_vote(
    by: &dyn Signer,
    chain: &mut Chain,
    mesh: MeshId,
    v: SuspensionVote,
    hlc: u64,
) -> Result<SignedObject> {
    sign_chained(by, chain, mesh, hlc, Body::SuspensionVote(v))
}

pub fn suspension_lift(
    root: &dyn Signer,
    chain: &mut Chain,
    mesh: MeshId,
    l: SuspensionLift,
    hlc: u64,
) -> Result<SignedObject> {
    sign_chained(root, chain, mesh, hlc, Body::SuspensionLift(l))
}

/// A sponsoring operator's PendingAdmission of `node_cert` (§6.7 step 3),
/// a link of its chain like any other statement of the key (design v1.4
/// row 28). `expires` is at most 14 days after `hlc`.
pub fn pending_admission(
    by: &dyn Signer,
    chain: &mut Chain,
    mesh: MeshId,
    node_cert: &SignedObject,
    expires: u64,
    message: &str,
    hlc: u64,
) -> Result<SignedObject> {
    if expires > (hlc >> 16).saturating_add(object::PENDING_ADMISSION_MAX_LIFE) {
        return Err(crate::error::Error::Invalid(
            "a PendingAdmission expires at most 14 days on (design §6.7)",
        ));
    }
    sign_chained(
        by,
        chain,
        mesh,
        hlc,
        Body::PendingAdmission(PendingAdmission {
            subject: node_cert.clone(),
            expires,
            message: message.to_owned(),
        }),
    )
}

/// The type of a signed object, for callers that sort kits.
pub fn type_of(o: &SignedObject) -> ObjectType {
    o.object_type()
}
