//! The mesh's trust set and the allied rule (design §6.2–§6.8).
//!
//! A [`TrustSet`] holds every verified trust object a node knows: the
//! Charter chain, Operator Certificates, Node Certificates, endorsements,
//! revocations, suspension votes and lifts, plus NodeKeys and PeerRecords.
//! An object is stored only after its signature verifies under a key the
//! set already trusts to sign that type; anything whose signer is not known
//! yet waits, bounded, in a pending list and is retried as objects arrive.
//!
//! Whether a node is allied is not stored: [`TrustSet::judge`] evaluates the
//! deterministic rule of §6.6 over the objects and a mesh time τ, so every
//! node with the same objects and the same τ reaches the same answer, and a
//! revocation that arrives late by gossip takes effect the moment it is
//! inserted.

use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use crate::error::{Error, Result};
use crate::ids::{Kid, MeshId, NodeId, Oid};
use crate::object::{
    Body, Charter, NodeCert, NodeKeys, ObjectType, OperatorCert, PeerRecord, SignedObject,
    Statement, endorse_kind, revoke, rights,
};
use crate::params::{Params, SUSPEND_QUOTA_WINDOW};
use crate::sig::PublicKey;

/// Most objects held as pending (signer not known yet), revocations and
/// suspension votes apart. Older ones are dropped first; they are fetched
/// again by id when needed (§9.1).
pub const MAX_PENDING: usize = 1024;

/// Most pending objects from one signer key, so one key cannot crowd out
/// the others.
pub const MAX_PENDING_PER_SIGNER: usize = 16;

/// Most revocations and suspension votes waiting for their signer that one
/// peer may have sent (§6.6 "Revocations waiting for their signer"). They
/// only ever remove trust, so none is ever evicted: a peer past its bound
/// has its new ones refused, and nothing can flush one already waiting.
/// Those from a kit or the node itself are not bounded.
pub const MAX_PENDING_REVOCATIONS_PER_PEER: usize = 4096;

/// What a waiting revocation or vote needs before it can be verified: the
/// certificate that names its signer (§6.6 "indexed by `subject` and
/// `signer`"). Only an object that names this key is checked against it, so
/// junk waiting for keys nobody certifies costs nothing. Entries that name
/// a real key are checked when that key's certificate is first stored
/// (those that fail are dropped then), or presented in a mode-4 bundle,
/// which only the certified node itself can present.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum WaitKey {
    /// A NodeCert of this node, by any operator: the node's own revocation.
    Node(NodeId),
    /// A NodeCert of this node signed by this operator key: that
    /// operator's revocation of the node.
    NodeBy(NodeId, Kid),
    /// An OperatorCert of this key, or a NodeCert it signed: the
    /// operator's own revocation, or its suspension vote.
    Operator(Kid),
    /// A Charter that makes this key a root key.
    Root(Kid),
}

impl WaitKey {
    /// What a waiting statement waits for.
    fn of(s: &Statement) -> Self {
        let signer = s.header.signer;
        match &s.body {
            Body::Revocation(r) if r.subject_kind == revoke::NODE => {
                if signer == r.subject {
                    Self::Node(r.subject)
                } else {
                    Self::NodeBy(r.subject, signer)
                }
            }
            Body::Revocation(r) if r.subject_kind == revoke::OPERATOR && signer == r.subject => {
                Self::Operator(signer)
            }
            Body::SuspensionVote(_) => Self::Operator(signer),
            _ => Self::Root(signer),
        }
    }
}

/// What a newly held statement can resolve: the waiting keys it names and
/// the pending signers it names. A Charter can change any key's standing,
/// so it resolves everything; it is signed by the root, and rare.
enum Resolves {
    All,
    Some {
        keys: Vec<WaitKey>,
        signers: Vec<Kid>,
    },
}

impl Resolves {
    fn of(s: &Statement) -> Self {
        match &s.body {
            Body::Charter(_) => Self::All,
            Body::NodeCert(n) => {
                let node = n.node_id();
                let op = s.header.signer;
                Self::Some {
                    keys: vec![
                        WaitKey::Node(node),
                        WaitKey::NodeBy(node, op),
                        WaitKey::Operator(op),
                    ],
                    // NodeKeys and PeerRecords signed by the node.
                    signers: vec![node],
                }
            }
            Body::OperatorCert(o) => {
                let op = crate::ids::kid(crate::ids::KeyAlg::Ed25519, &o.op_pk);
                Self::Some {
                    keys: vec![WaitKey::Operator(op)],
                    // Endorsements and votes signed by the operator.
                    signers: vec![op],
                }
            }
            _ => Self::Some {
                keys: Vec::new(),
                signers: Vec::new(),
            },
        }
    }

    fn names(&self, key: &WaitKey) -> bool {
        match self {
            Self::All => true,
            Self::Some { keys, .. } => keys.contains(key),
        }
    }
}

/// Where an object came from, for the bound on waiting revocations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    /// The node itself (its operator's tools, its own state).
    Local,
    /// A join kit.
    Kit,
    /// An allied peer, by node id.
    Peer(NodeId),
}

/// A revocation or suspension vote waiting for its signer.
#[derive(Clone, Debug)]
struct Waiting {
    obj: SignedObject,
    key: WaitKey,
    senders: Vec<Source>,
}

/// What [`TrustSet::admit`] did with one object.
enum Admit {
    Done(Inserted),
    /// Its signer is not known yet: the signer's key id, and what it waits
    /// for.
    Unresolved(Kid, WaitKey),
}

/// The evaluating node's clock state (design §13.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockState {
    Synced,
    /// Agreement within an hour: tolerance grows by the interval's half
    /// width.
    Loose {
        half_width_ms: u64,
    },
    /// Certificate validity windows are not enforced; revocations are.
    Unsynced,
}

/// What [`TrustSet::insert`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Inserted {
    /// Verified and stored. `also` lists pending objects that it unlocked.
    Stored {
        oid: Oid,
        t: ObjectType,
        also: Vec<Oid>,
    },
    /// Already held.
    Duplicate,
    /// Its signer is not known yet; held as pending.
    Pending,
    /// A PeerRecord older than the one held; dropped (§7.1).
    Stale,
}

impl Inserted {
    pub fn is_stored(&self) -> bool {
        matches!(self, Self::Stored { .. })
    }
}

/// Indexes over a set of verified statements. A [`TrustSet`] has one; a
/// session check builds a second, small one over a joiner's bundle and
/// judges both together without storing anything (see [`Overlay`]).
#[derive(Clone, Debug, Default)]
struct Index {
    stmts: HashMap<Oid, Arc<Statement>>,
    order: Vec<Oid>,
    charters: Vec<Oid>,
    op_certs: HashMap<Kid, Vec<Oid>>,
    node_certs: HashMap<NodeId, Vec<Oid>>,
    endorsements: HashMap<Oid, Vec<Oid>>,
    chains: HashMap<Kid, Vec<Oid>>,
    revocations: HashMap<Kid, Vec<Oid>>,
    votes: HashMap<Kid, Vec<Oid>>,
    lifts: HashMap<Kid, Vec<Oid>>,
    node_keys: HashMap<NodeId, Vec<Oid>>,
    peer_records: HashMap<NodeId, Oid>,
}

impl Index {
    fn add(&mut self, s: Statement) -> Oid {
        let oid = s.oid();
        let h = &s.header;
        if h.chain.is_some() {
            self.chains.entry(h.signer).or_default().push(oid);
        }
        match &s.body {
            Body::Charter(_) => self.charters.push(oid),
            Body::OperatorCert(o) => self
                .op_certs
                .entry(crate::ids::kid(crate::ids::KeyAlg::Ed25519, &o.op_pk))
                .or_default()
                .push(oid),
            Body::NodeCert(n) => self.node_certs.entry(n.node_id()).or_default().push(oid),
            Body::Endorsement(e) => self.endorsements.entry(e.subject).or_default().push(oid),
            Body::Revocation(r) => self.revocations.entry(r.subject).or_default().push(oid),
            Body::SuspensionVote(v) => self.votes.entry(v.subject).or_default().push(oid),
            Body::SuspensionLift(l) => self.lifts.entry(l.subject).or_default().push(oid),
            Body::NodeKeys(_) => self.node_keys.entry(h.signer).or_default().push(oid),
            Body::PeerRecord(_) => {
                if let Some(old) = self.peer_records.insert(h.signer, oid) {
                    self.stmts.remove(&old);
                    self.order.retain(|o| *o != old);
                }
            }
        }
        self.order.push(oid);
        self.stmts.insert(oid, Arc::new(s));
        oid
    }
}

/// Read access over one or two indexes.
#[derive(Clone, Copy)]
struct View<'a> {
    layers: [Option<&'a Index>; 2],
}

impl<'a> View<'a> {
    fn layers(&self) -> impl Iterator<Item = &'a Index> + '_ {
        self.layers.iter().flatten().copied()
    }

    fn get(&self, oid: &Oid) -> Option<&'a Statement> {
        self.layers()
            .find_map(|l| l.stmts.get(oid))
            .map(|a| a.as_ref())
    }

    fn list(&self, pick: impl Fn(&'a Index) -> Option<&'a Vec<Oid>>) -> Vec<&'a Statement> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for l in self.layers() {
            if let Some(v) = pick(l) {
                for oid in v {
                    if seen.insert(*oid)
                        && let Some(s) = self.get(oid)
                    {
                        out.push(s);
                    }
                }
            }
        }
        out
    }

    fn charters(&self) -> Vec<&'a Statement> {
        self.list(|l| Some(&l.charters))
    }

    fn op_certs(&self, op: &Kid) -> Vec<&'a Statement> {
        self.list(|l| l.op_certs.get(op))
    }

    fn node_certs(&self, node: &NodeId) -> Vec<&'a Statement> {
        self.list(|l| l.node_certs.get(node))
    }

    fn endorsements(&self, subject: &Oid) -> Vec<&'a Statement> {
        self.list(|l| l.endorsements.get(subject))
    }

    fn chain(&self, signer: &Kid) -> Vec<&'a Statement> {
        self.list(|l| l.chains.get(signer))
    }

    fn revocations(&self, subject: &Kid) -> Vec<&'a Statement> {
        self.list(|l| l.revocations.get(subject))
    }

    /// Every held Revocation, whatever its subject.
    fn all_revocations(&self) -> Vec<&'a Statement> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for l in self.layers() {
            for oids in l.revocations.values() {
                for oid in oids {
                    if seen.insert(*oid)
                        && let Some(s) = self.get(oid)
                    {
                        out.push(s);
                    }
                }
            }
        }
        out.sort_by_key(|s| s.oid());
        out
    }

    fn votes(&self, subject: &Kid) -> Vec<&'a Statement> {
        self.list(|l| l.votes.get(subject))
    }

    fn lifts(&self, subject: &Kid) -> Vec<&'a Statement> {
        self.list(|l| l.lifts.get(subject))
    }

    /// The endorsements of NodeCert `cert` that can vouch for it: of kind 1
    /// or 2, about the node it certifies (§6.6 rule 3, design v1.4 row
    /// 25 (d)). A kind-3 (succession) endorsement never counts for a
    /// NodeCert, so it is neither carried nor kept with one.
    fn node_endorsements(&self, cert: &Oid) -> Vec<&'a Statement> {
        let Some(Body::NodeCert(n)) = self.get(cert).map(|c| &c.body) else {
            return Vec::new();
        };
        let node = n.node_id();
        self.endorsements(cert)
            .into_iter()
            .filter(|e| is_node_endorsement(e, &node))
            .collect()
    }

    /// A NodeCert's endorsements of kind 1 or 2, each preceded by its
    /// signer's OperatorCerts (none for a root key), so a joiner that
    /// inserts them in this order resolves every signer at once.
    fn endorsements_with_signers(&self, cert: &Oid) -> Vec<&'a Statement> {
        let mut v = Vec::new();
        for e in self.node_endorsements(cert) {
            v.extend(self.op_certs(&e.header.signer));
            v.push(e);
        }
        v
    }

    /// What §8.3 has a renewing node's bundle carry for NodeCert `cert`
    /// (§6.7 kit key 8): each earlier NodeCert it renews, back along
    /// `renews` with the same `node_pk`, then that NodeCert's endorsements
    /// by the operators whose kind-2 endorsements of its renewal are held,
    /// each preceded by those operators' OperatorCerts. Empty when `cert`
    /// renews nothing held.
    fn renewal_part(&self, cert: &'a Statement) -> Vec<&'a Statement> {
        let mut out = Vec::new();
        let mut seen: HashSet<Oid> = HashSet::new();
        let mut cur = cert;
        while let Body::NodeCert(n) = &cur.body {
            let Some(prev_oid) = n.renews else { break };
            if !seen.insert(prev_oid) {
                break;
            }
            let Some(prev) = self.get(&prev_oid) else {
                break;
            };
            if !matches!(&prev.body, Body::NodeCert(p) if p.node_pk == n.node_pk) {
                break;
            }
            let renewers: Vec<Kid> = self
                .node_endorsements(&cur.oid())
                .into_iter()
                .filter(
                    |e| matches!(&e.body, Body::Endorsement(en) if en.kind == endorse_kind::RENEW),
                )
                .map(|e| e.header.signer)
                .collect();
            out.push(prev);
            for e in self.node_endorsements(&prev_oid) {
                if renewers.contains(&e.header.signer) {
                    out.extend(self.op_certs(&e.header.signer));
                    out.push(e);
                }
            }
            cur = prev;
        }
        out
    }

    /// Every root public key named by a held Charter.
    fn root_key(&self, kid: &Kid) -> Option<PublicKey> {
        self.charters().into_iter().find_map(|c| match &c.body {
            Body::Charter(ch) => PublicKey::from_bytes(&ch.root_pk)
                .ok()
                .filter(|pk| pk.kid() == *kid),
            _ => None,
        })
    }

    /// An operator key known from an OperatorCert.
    fn certified_operator_key(&self, kid: &Kid) -> Option<PublicKey> {
        self.op_certs(kid).into_iter().find_map(|s| match &s.body {
            Body::OperatorCert(o) => PublicKey::from_bytes(&o.op_pk).ok(),
            _ => None,
        })
    }

    /// An operator key known from an OperatorCert or a NodeCert it signed.
    fn any_operator_key(&self, kid: &Kid) -> Option<PublicKey> {
        self.certified_operator_key(kid).or_else(|| {
            self.chain(kid).into_iter().find_map(|s| match &s.body {
                Body::NodeCert(n) => PublicKey::from_bytes(&n.op_pk).ok(),
                _ => None,
            })
        })
    }

    fn node_key(&self, node: &NodeId) -> Option<PublicKey> {
        self.node_certs(node)
            .into_iter()
            .find_map(|s| match &s.body {
                Body::NodeCert(n) => PublicKey::from_bytes(&n.node_pk).ok(),
                _ => None,
            })
    }

    /// Resolves and checks the signer of a parsed statement: the key that
    /// may sign it, by type (design §3.5, §6.2–§6.8). `None` when the key is
    /// not known yet (the statement is held as pending).
    fn signer_key(&self, s: &Statement, mesh: &MeshId) -> Result<Option<PublicKey>> {
        let h = &s.header;
        let key = match &s.body {
            Body::Charter(c) => {
                if c.root_last.is_some() {
                    return Err(Error::Unsupported("succession Charters (design §6.3.4)"));
                }
                match c.prev {
                    None => {
                        let pk = PublicKey::from_bytes(&c.root_pk)?;
                        if pk.kid() != h.signer || s.oid() != *mesh {
                            return Err(Error::NotAuthorised("genesis Charter"));
                        }
                        if h.chain.is_some_and(|p| p.cseq != 1) {
                            return Err(Error::Malformed("genesis Charter is cseq 1"));
                        }
                        Some(pk)
                    }
                    Some(prev) => match self.get(&prev) {
                        Some(Statement {
                            body: Body::Charter(p),
                            ..
                        }) => {
                            if p.version + 1 != c.version {
                                return Err(Error::Invalid("Charter version does not follow"));
                            }
                            let pk = PublicKey::from_bytes(&p.root_pk)?;
                            if pk.kid() != h.signer {
                                return Err(Error::NotAuthorised(
                                    "Charter not signed by the previous root key",
                                ));
                            }
                            Some(pk)
                        }
                        Some(_) => return Err(Error::Invalid("Charter prev is not a Charter")),
                        None => None,
                    },
                }
            }
            Body::OperatorCert(_) | Body::SuspensionLift(_) => self.root_key(&h.signer),
            Body::NodeCert(n) => Some(PublicKey::from_bytes(&n.op_pk)?),
            Body::Endorsement(_) => self
                .root_key(&h.signer)
                .or_else(|| self.certified_operator_key(&h.signer)),
            Body::SuspensionVote(_) => self.certified_operator_key(&h.signer),
            Body::NodeKeys(_) | Body::PeerRecord(_) => self.node_key(&h.signer),
            Body::Revocation(r) => {
                let root = self.root_key(&h.signer);
                let (key, chain_signer) = match r.subject_kind {
                    revoke::NODE => {
                        if let Some(k) = root {
                            (Some(k), true)
                        } else if h.signer == r.subject {
                            (self.node_key(&r.subject), false)
                        } else {
                            // The operator key that signed a NodeCert of the
                            // node. Until such a NodeCert is held the
                            // revocation waits, even when NodeCerts by other
                            // operators are held: the node may have moved
                            // to the signer, and dropping it here would let
                            // the order of arrival undo a revocation.
                            let signed_by = self
                                .node_certs(&r.subject)
                                .into_iter()
                                .any(|c| c.header.signer == h.signer);
                            if signed_by {
                                (self.any_operator_key(&h.signer), true)
                            } else {
                                (None, true)
                            }
                        }
                    }
                    revoke::OPERATOR => {
                        if let Some(k) = root {
                            (Some(k), true)
                        } else if h.signer == r.subject {
                            (self.any_operator_key(&h.signer), true)
                        } else {
                            return Err(Error::NotAuthorised(
                                "operator revocation by a key that is not its own or the root's",
                            ));
                        }
                    }
                    _ => {
                        return Err(Error::Unsupported(
                            "user, device and key-bundle revocations belong to the identity layer",
                        ));
                    }
                };
                if key.is_some() && chain_signer != h.chain.is_some() {
                    return Err(Error::Malformed(
                        "revocation sequence fields do not fit its signer",
                    ));
                }
                key
            }
        };
        Ok(key)
    }
}

/// A node's mesh trust store.
#[derive(Clone, Debug)]
pub struct TrustSet {
    mesh: MeshId,
    index: Index,
    /// Pending objects, each with its signer's key id.
    pending: VecDeque<(Kid, SignedObject)>,
    /// Revocations and suspension votes waiting for their signer: never
    /// evicted.
    pending_revocations: BTreeMap<Oid, Waiting>,
    /// The same, by what each waits for, so a new certificate is checked
    /// only against the entries it can resolve.
    waiting_by_key: HashMap<WaitKey, BTreeSet<Oid>>,
    /// How many waiting entries each peer sent.
    waiting_per_peer: HashMap<NodeId, usize>,
}

/// Objects that only remove trust: a pending one is never evicted, and a
/// joiner's bundle is judged against them (§6.8).
/// Whether `e` is an Endorsement that can vouch for a NodeCert of `node`:
/// of kind 1 (admit) or 2 (renew), with `subject_node` naming that node
/// (§6.5, §6.6 rule 3, design v1.4 row 25 (d)).
fn is_node_endorsement(e: &Statement, node: &NodeId) -> bool {
    matches!(
        &e.body,
        Body::Endorsement(en)
            if en.subject_node == *node
                && matches!(en.kind, endorse_kind::ADMIT | endorse_kind::RENEW)
    )
}

fn removes_trust(t: ObjectType) -> bool {
    matches!(t, ObjectType::Revocation | ObjectType::SuspensionVote)
}

impl TrustSet {
    /// A trust set founded on a genesis Charter.
    pub fn new(genesis: SignedObject) -> Result<Self> {
        let mesh = genesis.oid();
        let s = Statement::parse(genesis, None)?;
        match &s.body {
            Body::Charter(c) if c.version == 1 && c.prev.is_none() => {}
            _ => return Err(Error::Invalid("not a genesis Charter")),
        }
        let mut t = Self {
            mesh,
            index: Index::default(),
            pending: VecDeque::new(),
            pending_revocations: BTreeMap::new(),
            waiting_by_key: HashMap::new(),
            waiting_per_peer: HashMap::new(),
        };
        let key = View {
            layers: [Some(&t.index), None],
        }
        .signer_key(&s, &mesh)?
        .ok_or(Error::Invalid("genesis Charter"))?;
        s.obj.verify(&key)?;
        t.index.add(s);
        Ok(t)
    }

    pub fn mesh_id(&self) -> MeshId {
        self.mesh
    }

    fn view(&self) -> View<'_> {
        View {
            layers: [Some(&self.index), None],
        }
    }

    pub fn len(&self) -> usize {
        self.index.stmts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.stmts.is_empty()
    }

    /// Objects held as pending, revocations and suspension votes included.
    pub fn pending_len(&self) -> usize {
        self.pending.len() + self.pending_revocations.len()
    }

    pub fn contains(&self, oid: &Oid) -> bool {
        self.index.stmts.contains_key(oid)
    }

    pub fn get(&self, oid: &Oid) -> Option<&Statement> {
        self.index.stmts.get(oid).map(|a| a.as_ref())
    }

    /// Decodes wire bytes (size limit first) and inserts them, recording
    /// where they came from: gossip from a peer passes `Source::Peer`, so
    /// the per-peer bounds on waiting revocations apply (design §6.6).
    pub fn insert_bytes(&mut self, bytes: &[u8], from: Source) -> Result<Inserted> {
        let limit = self.params_now().max_object_bytes as usize;
        self.insert_from(SignedObject::decode(bytes, limit)?, from)
    }

    /// Verifies and stores one of the node's own objects (design §3.3
    /// order: structure, mesh, signer, strict signature, then type rules).
    /// Its waiting revocations are not bounded: objects from a peer go
    /// through [`Self::insert_from`] or [`Self::insert_bytes`].
    pub fn insert(&mut self, obj: SignedObject) -> Result<Inserted> {
        self.insert_from(obj, Source::Local)
    }

    /// As [`Self::insert`], recording where the object came from.
    pub fn insert_from(&mut self, obj: SignedObject, from: Source) -> Result<Inserted> {
        match self.admit(obj.clone())? {
            Admit::Done(Inserted::Stored { oid, t, .. }) => {
                let also = self.retry_after(oid);
                Ok(Inserted::Stored { oid, t, also })
            }
            Admit::Done(r) => Ok(r),
            Admit::Unresolved(signer, key) => {
                self.hold(obj, signer, key, from)?;
                Ok(Inserted::Pending)
            }
        }
    }

    fn admit(&mut self, obj: SignedObject) -> Result<Admit> {
        if self.index.stmts.contains_key(&obj.oid()) {
            return Ok(Admit::Done(Inserted::Duplicate));
        }
        let limit = self.params_now().max_object_bytes as usize;
        if obj.body().len() > limit {
            return Err(Error::TooLarge {
                len: obj.body().len(),
                limit,
            });
        }
        let s = Statement::parse(obj, Some(&self.mesh))?;
        if let Body::PeerRecord(p) = &s.body
            && let Some(old) = self.index.peer_records.get(&s.header.signer)
            && let Some(Body::PeerRecord(o)) = self.get(old).map(|s| &s.body)
            && o.seq >= p.seq
        {
            return Ok(Admit::Done(Inserted::Stale));
        }
        match self.view().signer_key(&s, &self.mesh)? {
            None => Ok(Admit::Unresolved(s.header.signer, WaitKey::of(&s))),
            Some(key) => {
                s.obj.verify(&key)?;
                let t = s.obj.object_type();
                let oid = self.index.add(s);
                Ok(Admit::Done(Inserted::Stored {
                    oid,
                    t,
                    also: Vec::new(),
                }))
            }
        }
    }

    /// Holds an object whose signer is not known yet.
    fn hold(&mut self, obj: SignedObject, signer: Kid, key: WaitKey, from: Source) -> Result<()> {
        let oid = obj.oid();
        if removes_trust(obj.object_type()) {
            // Already waiting: nothing more to hold or to check later.
            if self.pending_revocations.contains_key(&oid) {
                return Ok(());
            }
            if let Source::Peer(peer) = from {
                if self.waiting_per_peer.get(&peer).copied().unwrap_or(0)
                    >= MAX_PENDING_REVOCATIONS_PER_PEER
                {
                    return Err(Error::Invalid(
                        "peer is past its bound of waiting revocations",
                    ));
                }
                *self.waiting_per_peer.entry(peer).or_default() += 1;
            }
            self.waiting_by_key.entry(key).or_default().insert(oid);
            self.pending_revocations.insert(
                oid,
                Waiting {
                    obj,
                    key,
                    senders: vec![from],
                },
            );
            return Ok(());
        }
        if self.pending.iter().any(|(_, p)| p.oid() == oid) {
            return Ok(());
        }
        let mine: Vec<usize> = self
            .pending
            .iter()
            .enumerate()
            .filter(|(_, (k, _))| *k == signer)
            .map(|(i, _)| i)
            .collect();
        if mine.len() >= MAX_PENDING_PER_SIGNER {
            self.pending.remove(mine[0]);
        } else if self.pending.len() >= MAX_PENDING {
            self.pending.pop_front();
        }
        self.pending.push_back((signer, obj));
        Ok(())
    }

    /// Takes a waiting revocation or vote out of the waiting store, with its
    /// index entries and its senders' counts.
    fn take_waiting(&mut self, oid: &Oid) -> Option<Waiting> {
        let w = self.pending_revocations.remove(oid)?;
        if let Some(set) = self.waiting_by_key.get_mut(&w.key) {
            set.remove(oid);
            if set.is_empty() {
                self.waiting_by_key.remove(&w.key);
            }
        }
        for s in &w.senders {
            if let Source::Peer(peer) = s
                && let Some(n) = self.waiting_per_peer.get_mut(peer)
            {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    self.waiting_per_peer.remove(peer);
                }
            }
        }
        Some(w)
    }

    /// Puts back an entry that [`Self::take_waiting`] took and that still
    /// waits.
    fn put_back(&mut self, w: Waiting) {
        let oid = w.obj.oid();
        for s in &w.senders {
            if let Source::Peer(peer) = s {
                *self.waiting_per_peer.entry(*peer).or_default() += 1;
            }
        }
        self.waiting_by_key.entry(w.key).or_default().insert(oid);
        self.pending_revocations.insert(oid, w);
    }

    /// The waiting entries a statement can resolve.
    fn waiting_for(&self, r: &Resolves) -> BTreeSet<Oid> {
        match r {
            Resolves::All => self.pending_revocations.keys().copied().collect(),
            Resolves::Some { keys, .. } => keys
                .iter()
                .filter_map(|k| self.waiting_by_key.get(k))
                .flatten()
                .copied()
                .collect(),
        }
    }

    /// After `first` is stored, checks again only the waiting and pending
    /// objects that it, or what it unlocks in turn, can resolve (§6.6): the
    /// work is bounded by what the new object names, not by how much waits.
    fn retry_after(&mut self, first: Oid) -> Vec<Oid> {
        let mut unlocked = Vec::new();
        let mut queue = VecDeque::from([first]);
        while let Some(oid) = queue.pop_front() {
            let Some(s) = self.index.stmts.get(&oid).cloned() else {
                continue;
            };
            let r = Resolves::of(&s);
            for w_oid in self.waiting_for(&r) {
                let Some(w) = self.take_waiting(&w_oid) else {
                    continue;
                };
                match self.admit(w.obj.clone()) {
                    Ok(Admit::Done(Inserted::Stored { oid, .. })) => {
                        unlocked.push(oid);
                        queue.push_back(oid);
                    }
                    Ok(Admit::Unresolved(..)) => self.put_back(w),
                    // Duplicates and objects that turned out invalid go.
                    Ok(Admit::Done(_)) | Err(_) => {}
                }
            }
            let names_signer = |k: &Kid| match &r {
                Resolves::All => true,
                Resolves::Some { signers, .. } => signers.contains(k),
            };
            if !self.pending.iter().any(|(k, _)| names_signer(k)) {
                continue;
            }
            let (try_now, keep): (VecDeque<_>, VecDeque<_>) = std::mem::take(&mut self.pending)
                .into_iter()
                .partition(|(k, _)| names_signer(k));
            self.pending = keep;
            for (signer, obj) in try_now {
                match self.admit(obj.clone()) {
                    Ok(Admit::Done(Inserted::Stored { oid, .. })) => {
                        unlocked.push(oid);
                        queue.push_back(oid);
                    }
                    Ok(Admit::Unresolved(..)) => self.pending.push_back((signer, obj)),
                    Ok(Admit::Done(_)) | Err(_) => {}
                }
            }
        }
        unlocked
    }

    /// Every stored object in gossip order: revocations first, then the rest
    /// of the trust class, then NodeKeys and PeerRecords (design §6.8
    /// "Propagation", §9.4).
    pub fn objects(&self) -> Vec<&SignedObject> {
        let mut out: Vec<(u8, &SignedObject)> = self
            .index
            .order
            .iter()
            .filter_map(|o| self.index.stmts.get(o))
            .map(|s| {
                let t = s.obj.object_type();
                let rank = match t {
                    ObjectType::Revocation
                    | ObjectType::SuspensionVote
                    | ObjectType::SuspensionLift => 0,
                    _ if t.is_trust_class() => 1,
                    _ => 2,
                };
                (rank, &s.obj)
            })
            .collect();
        out.sort_by_key(|(r, _)| *r);
        out.into_iter().map(|(_, o)| o).collect()
    }

    /// The parameters of the newest Charter held, for size limits before a
    /// time is known.
    fn params_now(&self) -> Params {
        self.view()
            .charters()
            .into_iter()
            .filter_map(|s| match &s.body {
                Body::Charter(c) => Some(c),
                _ => None,
            })
            .max_by_key(|c| c.version)
            .map(|c| Params::from_charter(&c.params))
            .unwrap_or_default()
    }

    /// Evaluates the allied rule at mesh time `tau_ms`.
    pub fn judge(&self, tau_ms: u64, clock: ClockState) -> Judge<'_> {
        Judge::new(self.view(), self.mesh, tau_ms, clock)
    }

    /// The newest NodeKeys of `node` usable at `tau_ms` (§8.2): `not_before
    /// ≤ τ ≤ not_after + node_kem_overlap`.
    pub fn node_keys(&self, node: &NodeId, tau_ms: u64) -> Vec<NodeKeys> {
        let overlap = self.params_now().node_kem_overlap;
        let mut keys: Vec<NodeKeys> = self
            .view()
            .list(|l| l.node_keys.get(node))
            .into_iter()
            .filter_map(|s| match &s.body {
                Body::NodeKeys(k) => Some(k.clone()),
                _ => None,
            })
            .filter(|k| k.not_before <= tau_ms && tau_ms <= k.not_after.saturating_add(overlap))
            .collect();
        keys.sort_by_key(|k| std::cmp::Reverse(k.epoch));
        keys
    }

    /// The newest PeerRecord of `node`.
    pub fn peer_record(&self, node: &NodeId) -> Option<&PeerRecord> {
        let oid = self.index.peer_records.get(node)?;
        match &self.get(oid)?.body {
            Body::PeerRecord(p) => Some(p),
            _ => None,
        }
    }

    /// The NodeCerts held for `node`.
    pub fn node_certs(&self, node: &NodeId) -> Vec<(&SignedObject, &NodeCert)> {
        self.view()
            .node_certs(node)
            .into_iter()
            .filter_map(|s| match &s.body {
                Body::NodeCert(n) => Some((&s.obj, n)),
                _ => None,
            })
            .collect()
    }

    /// Every node id with a NodeCert held.
    pub fn known_nodes(&self) -> Vec<NodeId> {
        let mut v: Vec<NodeId> = self.index.node_certs.keys().copied().collect();
        v.sort();
        v
    }

    /// The revocation and suspension sets for a join kit (§6.7 key 7):
    /// every stored Revocation and SuspensionVote, each one not signed by
    /// the root preceded by the NodeCert or OperatorCert that names its
    /// signer, so the joiner can check every revocation at once. An
    /// operator's revocation of a node brings every NodeCert of the node
    /// that operator signed, with the endorsements that let the joiner see
    /// whether a quorum vouched for it and their endorsers' OperatorCerts,
    /// so the joiner judges it as the rest of the mesh does (§6.8).
    ///
    /// An operator key's Revocation travels after that key's chain run, as
    /// far down from its `last_good` as this set holds it, in `cseq` order
    /// and preceded by the key's OperatorCerts, so the joiner can prove
    /// which of the key's statements still count (§6.7 key 7, §6.8 "Chain
    /// links"; design v1.4 row 23).
    pub fn revocation_set(&self) -> Vec<SignedObject> {
        let view = self.view();
        let mut out: Vec<SignedObject> = Vec::new();
        let mut seen: HashSet<Oid> = HashSet::new();
        let mut push = |o: &SignedObject, out: &mut Vec<SignedObject>| {
            if seen.insert(o.oid()) {
                out.push(o.clone());
            }
        };
        for oid in &self.index.order {
            let Some(s) = self.index.stmts.get(oid) else {
                continue;
            };
            let signer = s.header.signer;
            let op_cert = || view.op_certs(&signer).into_iter().next();
            let resolvers: Vec<&Statement> = match &s.body {
                Body::Revocation(_) | Body::SuspensionVote(_) | Body::SuspensionLift(_)
                    if view.root_key(&signer).is_some() =>
                {
                    Vec::new()
                }
                // Signed by the node itself: its NodeCert.
                Body::Revocation(r) if r.subject_kind == revoke::NODE && signer == r.subject => {
                    view.node_certs(&r.subject).into_iter().take(1).collect()
                }
                // Signed by its operator: the OperatorCert, if any, and every
                // NodeCert of the node that the operator signed, each with
                // its endorsements and their endorsers' OperatorCerts (and,
                // for a renewal, what keeps its endorsements outside the
                // quota), so the joiner can tell whether a quorum vouched
                // for one when the revocation was made, and so whether the
                // revocation counts against all the node's NodeCerts (§6.8,
                // design v1.4 row 22).
                Body::Revocation(r) if r.subject_kind == revoke::NODE => {
                    let mut v: Vec<&Statement> = op_cert().into_iter().collect();
                    for c in view
                        .node_certs(&r.subject)
                        .into_iter()
                        .filter(|c| c.header.signer == signer)
                    {
                        v.push(c);
                        v.extend(view.endorsements_with_signers(&c.oid()));
                        v.extend(view.renewal_part(c));
                    }
                    v
                }
                // An operator's own revocation, or a vote: its OperatorCert,
                // or else a NodeCert it signed.
                Body::Revocation(_) | Body::SuspensionVote(_) => op_cert()
                    .or_else(|| {
                        view.chain(&signer)
                            .into_iter()
                            .find(|c| matches!(c.body, Body::NodeCert(_)))
                    })
                    .into_iter()
                    .collect(),
                _ => continue,
            };
            for c in resolvers {
                push(&c.obj, &mut out);
            }
            if let Body::Revocation(r) = &s.body
                && r.subject_kind == revoke::OPERATOR
                && let Some(lg) = r.last_good
            {
                for c in view.op_certs(&r.subject) {
                    push(&c.obj, &mut out);
                }
                for c in chain_run(&view, &lg) {
                    push(&c.obj, &mut out);
                }
            }
            push(&s.obj, &mut out);
        }
        out
    }

    /// The links to fetch by `oid` (GetObjects, op 4, unsalted; §6.8 "Chain
    /// links", design v1.4 row 23): for each revoked operator key, where
    /// the walk down from a `last_good` breaks, or that `last_good` when it
    /// is not held, whenever the key has a held statement that the gap
    /// leaves undecided. The node asks its Ready peers for them after each
    /// trust sync and whenever it stores an operator Revocation, and alerts
    /// operators when none holds one. Only the first missing link of each
    /// walk is known (the one below it is named by the link itself), so the
    /// node asks again after storing a fetched link, until this is empty or
    /// nothing new arrives. Sorted, without repeats.
    pub fn missing_links(&self) -> Vec<Oid> {
        let mut out: Vec<Oid> = self.missing_link_details().iter().map(|m| m.oid).collect();
        out.sort();
        out.dedup();
        out
    }

    /// [`Self::missing_links`] with what an alert to operators shows as
    /// evidence (§6.8 "Chain links"): for each link, the revoked key, the
    /// `last_good` whose walk breaks there, and the key's held statements
    /// the gap leaves undecided. One entry per (key, `last_good`).
    pub fn missing_link_details(&self) -> Vec<MissingLink> {
        let view = self.view();
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for (key, lg) in self.last_goods() {
            if !seen.insert((key, lg)) {
                continue;
            }
            let chain = view.chain(&key);
            let held_at_or_below = |m: u64| -> Vec<Oid> {
                let mut v: Vec<Oid> = chain
                    .iter()
                    .filter(|s| {
                        s.header.signer == key && s.header.chain.is_some_and(|p| p.cseq <= m)
                    })
                    .map(|s| s.oid())
                    .collect();
                v.sort();
                v
            };
            let (oid, undecided) = match walk_end(&view, &lg) {
                WalkEnd::Missing(m, oid) => (oid, held_at_or_below(m)),
                WalkEnd::NoHead(oid) => (oid, held_at_or_below(u64::MAX)),
                WalkEnd::Complete => continue,
            };
            if !undecided.is_empty() {
                out.push(MissingLink {
                    oid,
                    key,
                    last_good: lg,
                    undecided,
                });
            }
        }
        out.sort_by_key(|m| (m.oid, m.key, m.last_good));
        out
    }

    /// Held operator Revocations that can bind their key (by the key itself
    /// or a root key) with their `last_good`, by revoked key.
    fn last_goods(&self) -> Vec<(Kid, Oid)> {
        let view = self.view();
        let mut out = Vec::new();
        for s in view.all_revocations() {
            if let Body::Revocation(r) = &s.body
                && r.subject_kind == revoke::OPERATOR
                && (s.header.signer == r.subject || view.root_key(&s.header.signer).is_some())
                && let Some(lg) = r.last_good
            {
                out.push((r.subject, lg));
            }
        }
        out
    }

    /// Whether the §9.1 pruner must keep statement `oid` at mesh time
    /// `tau_ms`, whatever its own row of §9.1 says (design v1.4 rows 22 and
    /// 23). True for:
    /// - a node Revocation by an operator key that counts, or would but for
    ///   a missing link, while its node is not also revoked by its own key
    ///   or a root key; with the signer's NodeCert of the node that a quorum
    ///   vouched for at the Revocation's date, that NodeCert's counting
    ///   endorsements, and, for a renewal, its predecessor with the
    ///   endorsements that keep the renewal's outside the quota;
    /// - a link of an operator chain: a statement above one of the same key
    ///   that keeps the run above it (one of those above, or one live under
    ///   its own row whose `hlc` is within `node_cert_max_life` + 365 d of
    ///   τ), for a revoked key only up to its lowest `last_good`;
    /// - any statement signed by a root key.
    ///
    /// The pruner keeps an object while its own row or this holds. To ask
    /// about many objects, [`Self::kept_links`] is one pass.
    pub fn kept_as_link(&self, oid: &Oid, tau_ms: u64) -> bool {
        let Some(s) = self.get(oid) else {
            return false;
        };
        self.keep_plan(tau_ms).keeps(&self.view(), s)
    }

    /// Every held statement [`Self::kept_as_link`] keeps at `tau_ms`,
    /// sorted.
    pub fn kept_links(&self, tau_ms: u64) -> Vec<Oid> {
        let view = self.view();
        let plan = self.keep_plan(tau_ms);
        let mut out: Vec<Oid> = self
            .index
            .stmts
            .values()
            .filter(|s| plan.keeps(&view, s))
            .map(|s| s.oid())
            .collect();
        out.sort();
        out
    }

    fn keep_plan(&self, tau_ms: u64) -> KeepPlan {
        const D: u64 = 86_400_000;
        let view = self.view();
        let j = self.judge(tau_ms, ClockState::Synced);
        let l = j.lenient().unwrap_or(&j);
        let p = &j.params;
        // Row 22: what each node Revocation by an operator relies on.
        let mut pinned: HashSet<Oid> = HashSet::new();
        for r in view.all_revocations() {
            let Body::Revocation(rv) = &r.body else {
                continue;
            };
            if rv.subject_kind != revoke::NODE
                || r.header.signer == rv.subject
                || view.root_key(&r.header.signer).is_some()
                || !l.op_relied(r)
                || j.node_revoked(&rv.subject)
            {
                continue;
            }
            // Only a Revocation with rule K's power pins: one whose signer's
            // NodeCert of the node a quorum vouched for at its date. One
            // that strikes only its signer's own NodeCerts needs no older
            // links: if they go, the hold-back keeps those NodeCerts out.
            let mut vouched = false;
            let at = r.header.hlc_ms();
            for c in view
                .node_certs(&rv.subject)
                .into_iter()
                .filter(|c| c.header.signer == r.header.signer)
            {
                if !l.vouched_at(&rv.subject, c, at) {
                    continue;
                }
                vouched = true;
                pinned.insert(c.oid());
                if let Some((_, vouchers, _)) = l.endorsed(&rv.subject, c) {
                    pinned.extend(vouchers.iter().map(|v| v.endorsement));
                }
                pinned.extend(
                    view.renewal_part(c)
                        .into_iter()
                        .filter(|x| x.header.chain.is_some())
                        .map(Statement::oid),
                );
            }
            if vouched {
                pinned.insert(r.oid());
            }
        }
        // Row 23: the lowest statement of each key that keeps the run above.
        let window = p.node_cert_max_life.saturating_add(365 * D);
        let cert_live = |c: &Oid| {
            pinned.contains(c)
                || matches!(view.get(c).map(|x| &x.body),
                    Some(Body::NodeCert(n)) if tau_ms <= n.not_after.saturating_add(365 * D))
        };
        let own_live = |t: &Statement| match &t.body {
            Body::NodeCert(_) => cert_live(&t.oid()),
            Body::Endorsement(e) => match view.get(&e.subject) {
                Some(_) => cert_live(&e.subject),
                // Stored as a link before its NodeCert: live for 7 days (from
                // its `hlc`; the store does not know when it arrived, and the
                // node's own 7-day timer may run later).
                None => tau_ms <= t.header.hlc_ms().saturating_add(7 * D),
            },
            Body::SuspensionVote(_) => {
                tau_ms
                    <= t.header
                        .hlc_ms()
                        .saturating_add(p.suspension_period)
                        .saturating_add(30 * D)
            }
            Body::Revocation(_) => true,
            _ => false,
        };
        let mut from: HashMap<Kid, u64> = HashMap::new();
        for t in self.index.stmts.values() {
            let Some(pos) = t.header.chain else { continue };
            let key = t.header.signer;
            if view.root_key(&key).is_some() {
                continue;
            }
            let keeps_run = pinned.contains(&t.oid())
                || (tau_ms <= t.header.hlc_ms().saturating_add(window) && own_live(t));
            if keeps_run {
                let f = from.entry(key).or_insert(pos.cseq);
                *f = (*f).min(pos.cseq);
            }
        }
        // For a revoked key, only up to its lowest `last_good`; one that is
        // not held yet sets no cap, so the run is kept until it arrives.
        let mut cap: HashMap<Kid, u64> = HashMap::new();
        for r in view.all_revocations() {
            let Body::Revocation(rv) = &r.body else {
                continue;
            };
            if rv.subject_kind != revoke::OPERATOR || cap.contains_key(&rv.subject) {
                continue;
            }
            let lowest = j
                .operator_revocations(&rv.subject)
                .iter()
                .filter_map(|o| match &o.body {
                    Body::Revocation(x) => Some(match x.last_good {
                        None => 0,
                        Some(lg) => view
                            .get(&lg)
                            .and_then(|g| g.header.chain)
                            .map_or(u64::MAX, |c| c.cseq),
                    }),
                    _ => None,
                })
                .min();
            if let Some(c) = lowest {
                cap.insert(rv.subject, c);
            }
        }
        KeepPlan { pinned, from, cap }
    }

    /// The renewal set for a join kit (§6.7 key 8): for each NodeCert named
    /// in `certs` that renews another (the kit's own NodeCert and its
    /// contacts'), what §8.3 has a renewing node's bundle carry: its earlier
    /// NodeCerts, each with its endorsements by the operators whose kind-2
    /// endorsements of the renewal are held, and those operators'
    /// OperatorCerts. Without it a renewal's kind-2 endorsements count under
    /// the quota where the kit is used, which errs toward refusing.
    pub fn renewal_set(&self, certs: &[Oid]) -> Vec<SignedObject> {
        let view = self.view();
        let mut out: Vec<SignedObject> = Vec::new();
        let mut seen: HashSet<Oid> = HashSet::new();
        for oid in certs {
            let Some(c) = view.get(oid) else { continue };
            for s in view.renewal_part(c) {
                if seen.insert(s.oid()) {
                    out.push(s.obj.clone());
                }
            }
        }
        out
    }

    /// Checks a joiner's bundle (§8.3 mode 4) against this set without
    /// storing anything: NodeCert, Endorsements and OperatorCerts only, each
    /// verified under keys this set (or the bundle's own verified
    /// OperatorCerts) already trusts. Objects that fail are skipped, so a
    /// bundle can never add trust it cannot prove.
    pub fn overlay(&self, bundle: &[SignedObject]) -> Overlay<'_> {
        let mut extra = Index::default();
        // OperatorCerts first (root-signed), then NodeCerts, then
        // Endorsements, so each can resolve its signer.
        let rank = |t: ObjectType| match t {
            ObjectType::OperatorCert => 0,
            ObjectType::NodeCert => 1,
            ObjectType::Endorsement => 2,
            _ => 3,
        };
        let mut objs: Vec<&SignedObject> = bundle
            .iter()
            .filter(|o| rank(o.object_type()) < 3)
            .collect();
        objs.sort_by_key(|o| rank(o.object_type()));
        let limit = self.params_now().max_object_bytes as usize;
        for obj in objs {
            if obj.body().len() > limit
                || self.contains(&obj.oid())
                || extra.stmts.contains_key(&obj.oid())
            {
                continue;
            }
            let Ok(s) = Statement::parse(obj.clone(), Some(&self.mesh)) else {
                continue;
            };
            let view = View {
                layers: [Some(&self.index), Some(&extra)],
            };
            if let Ok(Some(key)) = view.signer_key(&s, &self.mesh)
                && s.obj.verify(&key).is_ok()
            {
                extra.add(s);
            }
        }
        // A revocation or suspension vote that waits for a signer the bundle
        // names counts now: the bundle cannot be judged without it (§6.6
        // rule 4, §6.8 "a Revocation counts as soon as it is valid"). Only
        // the entries waiting for a key that a verified bundle certificate
        // names are checked, so a long waiting list costs a stranger's
        // attempt nothing.
        let mut candidates: BTreeSet<Oid> = BTreeSet::new();
        for st in extra.stmts.values() {
            candidates.extend(self.waiting_for(&Resolves::of(st)));
        }
        let mut resolved = Vec::new();
        for oid in candidates {
            let Some(w) = self.pending_revocations.get(&oid) else {
                continue;
            };
            let Ok(s) = Statement::parse(w.obj.clone(), Some(&self.mesh)) else {
                continue;
            };
            let view = View {
                layers: [Some(&self.index), Some(&extra)],
            };
            if let Ok(Some(key)) = view.signer_key(&s, &self.mesh)
                && s.obj.verify(&key).is_ok()
            {
                resolved.push((extra.add(s), w.key));
            }
        }
        Overlay {
            base: self,
            extra,
            resolved,
        }
    }

    /// Stores the objects an [`Overlay`] verified: those that made a joiner
    /// allied, or the revocations it resolved with their resolvers. Each is
    /// stored only if it verifies now; nothing is held as pending from here,
    /// so a joiner's bundle never adds to the waiting store.
    pub fn absorb(&mut self, overlay_objects: Vec<SignedObject>) -> Vec<Oid> {
        let mut stored = Vec::new();
        for o in overlay_objects {
            if let Ok(Admit::Done(Inserted::Stored { oid, .. })) = self.admit(o) {
                stored.push(oid);
                stored.extend(self.retry_after(oid));
            }
        }
        stored
    }
}

/// A chain link to fetch (design v1.4 row 23), with the evidence an alert
/// shows when no Ready peer holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingLink {
    /// The statement to ask for with GetObjects (op 4).
    pub oid: Oid,
    /// The revoked operator key whose chain it belongs to.
    pub key: Kid,
    /// The `last_good` whose walk down breaks at it.
    pub last_good: Oid,
    /// The key's held statements left undecided until it arrives.
    pub undecided: Vec<Oid>,
}

/// A trust set plus a joiner's verified bundle, judged together, storing
/// nothing.
#[derive(Debug)]
pub struct Overlay<'a> {
    base: &'a TrustSet,
    extra: Index,
    /// Waiting revocations and votes that the bundle resolved, with what
    /// each waited for.
    resolved: Vec<(Oid, WaitKey)>,
}

impl Overlay<'_> {
    pub fn judge(&self, tau_ms: u64, clock: ClockState) -> Judge<'_> {
        Judge::new(
            View {
                layers: [Some(&self.base.index), Some(&self.extra)],
            },
            self.base.mesh,
            tau_ms,
            clock,
        )
    }

    /// What to store even when the session is refused (§6.6): every waiting
    /// revocation or vote the bundle resolved, with the bundle's verified
    /// certificates that resolved it and no others. Empty when none was
    /// resolved.
    pub fn resolved_objects(&self) -> Vec<SignedObject> {
        if self.resolved.is_empty() {
            return Vec::new();
        }
        self.extra
            .order
            .iter()
            .filter_map(|o| self.extra.stmts.get(o))
            .filter(|s| {
                let oid = s.oid();
                if self.resolved.iter().any(|(r, _)| *r == oid) {
                    return true;
                }
                let names = Resolves::of(s);
                matches!(s.body, Body::NodeCert(_) | Body::OperatorCert(_))
                    && self.resolved.iter().any(|(_, k)| names.names(k))
            })
            .map(|s| s.obj.clone())
            .collect()
    }

    /// What §8.3 has a responder keep for a renewal admitted on NodeCert
    /// `cert`: the oids of its earlier NodeCerts, back along `renews`, with
    /// their endorsements by the operators whose kind-2 endorsements of the
    /// renewal are held here or in the bundle, and those operators'
    /// OperatorCerts. Empty when `cert` renews nothing held.
    pub fn renewal_part(&self, cert: &Oid) -> Vec<Oid> {
        let view = View {
            layers: [Some(&self.base.index), Some(&self.extra)],
        };
        view.get(cert)
            .map(|c| {
                view.renewal_part(c)
                    .into_iter()
                    .map(Statement::oid)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The bundle objects that verified, to store once the joiner is
    /// admitted.
    pub fn verified_objects(&self) -> Vec<SignedObject> {
        self.extra
            .order
            .iter()
            .filter_map(|o| self.extra.stmts.get(o))
            .map(|s| s.obj.clone())
            .collect()
    }
}

/// Why a node is not allied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeStatus {
    Allied(Box<Provenance>),
    /// The node's own key is the subject of a counting Revocation: by the
    /// root, by itself, by the operator that signed the NodeCert being
    /// judged, or by an operator that signed a NodeCert of the node that a
    /// quorum had endorsed and that was valid at the revocation's own time
    /// (§6.8), in a statement that still counts. Only this gives
    /// 0x11; a NodeCert that its operator's revocation excludes is
    /// `NotAllied`.
    Revoked,
    /// It would be allied but its certificate is outside its validity.
    Expired,
    /// It would be allied but is suspended now.
    Suspended,
    /// No NodeCert held, or none with a quorum of counting endorsements.
    NotAllied(&'static str),
}

impl NodeStatus {
    pub fn is_allied(&self) -> bool {
        matches!(self, Self::Allied(_))
    }

    /// The close code a session with this node gets once it has proven its
    /// key (design §8.3, §8.5): 0x11 revoked, 0x12 expired, 0x13 suspended,
    /// 0x10 otherwise. `None` when allied.
    pub fn refusal_code(&self) -> Option<u64> {
        match self {
            Self::Allied(_) => None,
            Self::Revoked => Some(crate::auth::CLOSE_REVOKED),
            Self::Expired => Some(crate::auth::CLOSE_EXPIRED),
            Self::Suspended => Some(crate::auth::CLOSE_SUSPENDED),
            Self::NotAllied(_) => Some(crate::auth::CLOSE_REFUSED),
        }
    }
}

/// Who vouched for an allied node, link by link to the root: the trail an
/// operator can check (design §6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    pub node: NodeId,
    pub name: String,
    pub node_cert: Oid,
    pub operator: Kid,
    pub operator_label: String,
    /// The endorsing root statement, for a genesis node.
    pub root_endorsement: Option<Oid>,
    /// The counting operator endorsements, in `hlc` order (ties by key id).
    pub endorsements: Vec<Voucher>,
    /// The Charter chain from genesis to the current Charter.
    pub charter_chain: Vec<Oid>,
    /// The `hlc` of the endorsement that completed the quorum (§6.6 rule 5).
    pub effective_hlc: u64,
}

/// One endorsement in a provenance trail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Voucher {
    pub endorsement: Oid,
    pub operator: Kid,
    pub label: String,
    /// The root-signed OperatorCert that made the endorser an endorser.
    pub operator_cert: Oid,
    /// What the endorser says it verified (§6.5 `checked`).
    pub checked: u64,
    pub hlc: u64,
}

impl Provenance {
    /// A plain account for an operator's screen.
    pub fn describe(&self) -> String {
        let mut s = format!(
            "node {} ({}), certificate {} signed by operator {} ({})\n",
            self.name,
            crate::ids::fingerprint(&self.node),
            self.node_cert,
            self.operator_label,
            self.operator
        );
        if let Some(r) = self.root_endorsement {
            s.push_str(&format!("  endorsed by the mesh root in {r}\n"));
        }
        for v in &self.endorsements {
            s.push_str(&format!(
                "  endorsed by {} ({}) in {}, certified by the root in {}\n",
                v.label, v.operator, v.endorsement, v.operator_cert
            ));
        }
        s.push_str(&format!(
            "  root chain: {} Charter(s), current {}\n",
            self.charter_chain.len(),
            self.charter_chain
                .last()
                .map(|o| o.to_string())
                .unwrap_or_default()
        ));
        s
    }
}

/// The root chain as of τ (§6.2, §6.6 rule 1).
#[derive(Clone, Debug)]
struct RootView {
    chain: Vec<Oid>,
    current: Charter,
    /// Root key → the statement that ends its chain (`None` for the current
    /// key).
    keys: BTreeMap<Kid, Option<Oid>>,
    /// Ancestors (inclusive) of each ended key's last statement.
    ended_sets: HashMap<Kid, HashSet<Oid>>,
    /// A root fork froze the Charter: the fork position, by the current
    /// key's `cseq`.
    frozen_at: Option<u64>,
}

/// The allied rule evaluated over a view at one mesh time.
pub struct Judge<'a> {
    view: View<'a>,
    tau: u64,
    clock: ClockState,
    root: RootView,
    params: Params,
    tol: u64,
    /// Suspension answers by (subject, kind, at, votes before).
    suspensions: RefCell<HashMap<(Kid, u64, u64, u64), bool>>,
    /// Each operator key's endorsements, judged once per judge (§6.6
    /// rule 3).
    tallies: RefCell<HashMap<Kid, Arc<HashMap<Oid, Tally>>>>,
    /// Each key's fork point, and the ancestors of each `last_good`, kept
    /// for the life of the judge: every statement of a chain asks them.
    forks: RefCell<HashMap<Kid, Option<u64>>>,
    ancestry: RefCell<HashMap<Oid, Arc<HashSet<Oid>>>>,
    /// Where the walk down from each `last_good` stops (row 23).
    walks: RefCell<HashMap<Oid, WalkEnd>>,
    /// Revoked operator keys whose walk from some `last_good` breaks: the
    /// only keys with undecided statements (row 23).
    gapped: OnceCell<HashSet<Kid>>,
    /// Judges as if every undecided statement a node Revocation relies on
    /// counted (§6.8 "Chain links"): only the twin of [`Self::lenient`].
    lenient: bool,
    /// That twin, built when first needed and only when some key has a gap.
    lenient_twin: OnceCell<Box<Judge<'a>>>,
    mesh: MeshId,
    /// The same view judged as if synced, for §6.8's test of an operator's
    /// node revocation, which reads no clock state. Built when first needed
    /// by a judge whose clock is not synced.
    synced: OnceCell<Box<Judge<'a>>>,
}

/// One endorsement in its signer's chain (§6.6 rule 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Tally {
    /// Listed under the quota: kind 1, or kind 2 not outside it.
    listed: bool,
    /// Counts: certified signer, in its chain's counting part, in time, and
    /// within the quota if listed.
    counts: bool,
}

impl std::fmt::Debug for Judge<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Judge")
            .field("tau", &self.tau)
            .field("clock", &self.clock)
            .finish_non_exhaustive()
    }
}

/// The lowest `cseq` from which a key's chain stops counting: where it
/// holds two statements at one position, or where `hlc` falls below the
/// statement it follows (§3.2 "within one chain hlc MUST NOT decrease";
/// both are evidence of a misused key).
fn chain_fork_at(view: &View<'_>, signer: &Kid) -> Option<u64> {
    let mut seen: HashMap<u64, Oid> = HashMap::new();
    let mut fork: Option<u64> = None;
    let mut mark = |c: u64| fork = Some(fork.map_or(c, |f: u64| f.min(c)));
    for s in view.chain(signer) {
        if s.header.signer != *signer {
            continue;
        }
        let Some(p) = s.header.chain else { continue };
        if let Some(o) = seen.insert(p.cseq, s.oid())
            && o != s.oid()
        {
            mark(p.cseq);
        }
        if let Some(prev) = p.cprev.and_then(|o| view.get(&o))
            && prev.header.signer == *signer
            && prev.header.hlc > s.header.hlc
        {
            mark(p.cseq);
        }
    }
    fork
}

/// Where a walk down a chain from a `last_good` stopped (design v1.4
/// row 23).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WalkEnd {
    /// Every link from `last_good` down to the start of the chain is held.
    Complete,
    /// The link at this `cseq`, with this oid, is not held: statements at
    /// or below that position are neither proven in the chain nor out of
    /// it.
    Missing(u64, Oid),
    /// `last_good` itself is not held: nothing of the key is decided.
    NoHead(Oid),
}

/// Walks down from `from` along `cprev` and says where the walk stopped.
fn walk_end(view: &View<'_>, from: &Oid) -> WalkEnd {
    let Some(mut cur) = view.get(from) else {
        return WalkEnd::NoHead(*from);
    };
    let mut seen = HashSet::new();
    loop {
        if !seen.insert(cur.oid()) {
            return WalkEnd::Complete;
        }
        let Some(pos) = cur.header.chain else {
            return WalkEnd::Complete;
        };
        let Some(prev) = pos.cprev else {
            return WalkEnd::Complete;
        };
        match view.get(&prev) {
            Some(p) => cur = p,
            None => return WalkEnd::Missing(pos.cseq.saturating_sub(1), prev),
        }
    }
}

/// How a statement of an operator key stands in its chain (§6.6 rule 3,
/// §6.8 "Chain links"; design v1.4 row 23).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChainVerdict {
    /// In the counting part of the chain.
    Counts,
    /// Proven outside it: past a fork, or off the run of a `last_good`.
    Excluded,
    /// Below a link not held on the walk down from a `last_good` (or that
    /// `last_good` is not held): neither proven in nor out. It adds no
    /// trust, but a node Revocation that relies on it holds its node back.
    Undecided,
}

/// The [`NodeStatus::NotAllied`] reason of a node held back by a
/// revocation behind a missing chain link (design v1.4 row 23): refused
/// with 0x10 until [`TrustSet::missing_links`] are fetched.
pub const HELD_BACK: &str = "a revocation of it waits for a missing chain link";

/// What the §9.1 pruner keeps of operator chains at one τ (design v1.4
/// rows 22 and 23).
struct KeepPlan {
    /// Statements a node Revocation that counts (or would, but for a
    /// missing link) relies on: the Revocation, its signer's NodeCert of
    /// the node that a quorum vouched for, that NodeCert's counting
    /// endorsements, and what keeps a renewal's endorsements outside the
    /// quota.
    pinned: HashSet<Oid>,
    /// By operator key: the lowest `cseq` of a statement that keeps the run
    /// above it.
    from: HashMap<Kid, u64>,
    /// By revoked operator key: the lowest `cseq` of its `last_good`s (0
    /// when a revocation keeps nothing).
    cap: HashMap<Kid, u64>,
}

impl KeepPlan {
    fn keeps(&self, view: &View<'_>, s: &Statement) -> bool {
        let Some(pos) = s.header.chain else {
            return false;
        };
        let key = s.header.signer;
        if view.root_key(&key).is_some() || self.pinned.contains(&s.oid()) {
            return true;
        }
        self.from.get(&key).is_some_and(|f| *f < pos.cseq)
            && pos.cseq <= self.cap.get(&key).copied().unwrap_or(u64::MAX)
    }
}

/// The run of a chain held from `last_good` down, in `cseq` order (oldest
/// first).
fn chain_run<'a>(view: &View<'a>, last_good: &Oid) -> Vec<&'a Statement> {
    let mut run = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = view.get(last_good);
    while let Some(c) = cur {
        if !seen.insert(c.oid()) {
            break;
        }
        run.push(c);
        cur = c
            .header
            .chain
            .and_then(|p| p.cprev)
            .and_then(|o| view.get(&o));
    }
    run.reverse();
    run
}

/// Walks `cprev` links back from `from` through held statements.
fn ancestors(view: &View<'_>, from: &Oid) -> HashSet<Oid> {
    let mut out = HashSet::new();
    let mut cur = Some(*from);
    while let Some(o) = cur {
        if !out.insert(o) {
            break;
        }
        cur = view
            .get(&o)
            .and_then(|s| s.header.chain.and_then(|c| c.cprev));
    }
    out
}

impl<'a> Judge<'a> {
    fn new(view: View<'a>, mesh: MeshId, tau: u64, clock: ClockState) -> Self {
        Self::build(view, mesh, tau, clock, false)
    }

    fn build(view: View<'a>, mesh: MeshId, tau: u64, clock: ClockState, lenient: bool) -> Self {
        let root = Self::root_view(&view, mesh, tau, clock);
        let params = Params::from_charter(&root.current.params);
        let tol = match clock {
            ClockState::Synced | ClockState::Unsynced => params.cert_skew_tolerance,
            ClockState::Loose { half_width_ms } => {
                params.cert_skew_tolerance.saturating_add(half_width_ms)
            }
        };
        Self {
            view,
            tau,
            clock,
            root,
            params,
            tol,
            suspensions: RefCell::default(),
            tallies: RefCell::default(),
            forks: RefCell::default(),
            ancestry: RefCell::default(),
            walks: RefCell::default(),
            gapped: OnceCell::new(),
            lenient,
            lenient_twin: OnceCell::new(),
            mesh,
            synced: OnceCell::new(),
        }
    }

    /// This judge if its clock is synced, else a synced twin over the same
    /// view and τ: so that a test that must not depend on the clock state
    /// checks every time bound, as a synced node does.
    fn as_synced(&self) -> &Judge<'a> {
        if self.clock == ClockState::Synced {
            return self;
        }
        self.synced.get_or_init(|| {
            Box::new(Judge::build(
                self.view,
                self.mesh,
                self.tau,
                ClockState::Synced,
                self.lenient,
            ))
        })
    }

    /// A synced twin of this judge over the same view and τ that takes
    /// every undecided statement as counting where a node Revocation relies
    /// on it (the Revocation, its signer's NodeCert, that NodeCert's
    /// endorsements; §6.8 "Chain links", design v1.4 row 23). `None` when
    /// no revoked operator key has a gap, so nothing is undecided and the
    /// twin would judge as this one does. Votes stay judged strictly: an
    /// undecided vote never suspends an endorser and so never lifts a hold.
    fn lenient(&self) -> Option<&Judge<'a>> {
        if self.gapped().is_empty() {
            return None;
        }
        if self.lenient && self.clock == ClockState::Synced {
            return Some(self);
        }
        Some(self.lenient_twin.get_or_init(|| {
            Box::new(Judge::build(
                self.view,
                self.mesh,
                self.tau,
                ClockState::Synced,
                true,
            ))
        }))
    }

    /// Revoked operator keys whose walk down from some `last_good` breaks.
    fn gapped(&self) -> &HashSet<Kid> {
        self.gapped.get_or_init(|| {
            let mut keys: HashSet<Kid> = HashSet::new();
            for r in self.view.all_revocations() {
                let Body::Revocation(rv) = &r.body else {
                    continue;
                };
                if rv.subject_kind != revoke::OPERATOR || keys.contains(&rv.subject) {
                    continue;
                }
                let broken = self.operator_revocations(&rv.subject).iter().any(|o| {
                    matches!(&o.body, Body::Revocation(x)
                        if x.last_good.is_some_and(|lg| self.walk_end(&lg) != WalkEnd::Complete))
                });
                if broken {
                    keys.insert(rv.subject);
                }
            }
            keys
        })
    }

    /// [`walk_end`], kept for the life of the judge.
    fn walk_end(&self, from: &Oid) -> WalkEnd {
        if let Some(w) = self.walks.borrow().get(from) {
            return *w;
        }
        let w = walk_end(&self.view, from);
        self.walks.borrow_mut().insert(*from, w);
        w
    }

    fn root_view(view: &View<'a>, mesh: MeshId, tau: u64, clock: ClockState) -> RootView {
        let loose = match clock {
            ClockState::Loose { half_width_ms } => half_width_ms,
            _ => 0,
        };
        let charters = view.charters();
        let charter = |s: &Statement| match &s.body {
            Body::Charter(c) => Some(c.clone()),
            _ => None,
        };
        let genesis = view.get(&mesh).and_then(charter);
        let Some(mut current) = genesis else {
            unreachable!("a trust set always holds its genesis Charter");
        };
        let mut cur_oid = mesh;
        let mut chain = vec![mesh];
        let mut keys = BTreeMap::new();
        let mut ended_sets = HashMap::new();
        let mut frozen_at = None;
        let key_of = |c: &Charter| crate::ids::kid(crate::ids::KeyAlg::Ed25519, &c.root_pk);
        loop {
            // A Charter counts once mesh time reaches its hlc (§6.6).
            let tol = Params::from_charter(&current.params).cert_skew_tolerance + loose;
            let next: Vec<&Statement> = charters
                .iter()
                .copied()
                .filter(|s| match &s.body {
                    Body::Charter(c) => c.prev == Some(cur_oid),
                    _ => false,
                })
                .filter(|s| s.header.hlc_ms() <= tau.saturating_add(tol))
                .collect();
            // A fork in the current root key's chain, by two statements at
            // one `cseq` (of any type) or a falling `hlc`, freezes the
            // Charter there too, not only two Charters with one `prev`
            // (§6.2): a Charter at or past the fork is not followed.
            if let Some(f) = chain_fork_at(view, &key_of(&current))
                && next
                    .iter()
                    .any(|s| s.header.chain.is_none_or(|c| c.cseq >= f))
            {
                frozen_at = Some(f);
                break;
            }
            match next.as_slice() {
                [] => break,
                [one] => {
                    let Some(c) = charter(one) else { break };
                    if key_of(&c) != key_of(&current) {
                        let old = key_of(&current);
                        keys.insert(old, Some(one.oid()));
                        ended_sets.insert(old, ancestors(view, &one.oid()));
                    }
                    cur_oid = one.oid();
                    chain.push(cur_oid);
                    current = c;
                }
                many => {
                    // A root fork: no tie-break; keep the Charter before it,
                    // count nothing at or after the fork position (§6.2).
                    frozen_at = many
                        .iter()
                        .filter_map(|s| s.header.chain.map(|c| c.cseq))
                        .min();
                    break;
                }
            }
        }
        keys.insert(key_of(&current), None);
        RootView {
            chain,
            current,
            keys,
            ended_sets,
            frozen_at,
        }
    }

    pub fn params(&self) -> &Params {
        &self.params
    }

    pub fn tau(&self) -> u64 {
        self.tau
    }

    /// The current Charter's id.
    pub fn charter(&self) -> Oid {
        self.root.chain.last().copied().unwrap_or_default()
    }

    pub fn charter_chain(&self) -> &[Oid] {
        &self.root.chain
    }

    /// Whether a root fork has frozen the Charter.
    pub fn root_frozen(&self) -> bool {
        self.root.frozen_at.is_some()
    }

    fn in_time(&self, s: &Statement) -> bool {
        s.header.hlc_ms() <= self.tau.saturating_add(self.tol)
    }

    fn bounds_ok(&self, not_before: u64, not_after: u64, at: u64) -> bool {
        if self.clock == ClockState::Unsynced {
            return true;
        }
        not_before.saturating_sub(self.tol) <= at && at <= not_after.saturating_add(self.tol)
    }

    /// Whether a root-signed statement counts (§6.6 rule 1). Revocations are
    /// exempt from the timing rule.
    fn root_counts(&self, s: &Statement) -> bool {
        let Some(end) = self.root.keys.get(&s.header.signer) else {
            return false;
        };
        if !matches!(s.body, Body::Revocation(_)) && !self.in_time(s) {
            return false;
        }
        let Some(pos) = s.header.chain else {
            return false;
        };
        match end {
            Some(_) => self
                .root
                .ended_sets
                .get(&s.header.signer)
                .is_some_and(|set| set.contains(&s.oid())),
            None => {
                if self.root.frozen_at.is_some_and(|f| pos.cseq >= f) {
                    return false;
                }
                // Two root statements at one position: count neither from
                // there on.
                self.chain_fork_at(&s.header.signer)
                    .is_none_or(|f| pos.cseq < f)
            }
        }
    }

    /// The lowest `cseq` from which a key's chain stops counting: where it
    /// holds two statements at one position, or where `hlc` falls below the
    /// statement it follows (§3.2 "within one chain hlc MUST NOT decrease";
    /// both are evidence of a misused key).
    fn chain_fork_at(&self, signer: &Kid) -> Option<u64> {
        if let Some(f) = self.forks.borrow().get(signer) {
            return *f;
        }
        let f = chain_fork_at(&self.view, signer);
        self.forks.borrow_mut().insert(*signer, f);
        f
    }

    /// [`ancestors`], kept for the life of the judge.
    fn ancestors(&self, from: &Oid) -> Arc<HashSet<Oid>> {
        if let Some(a) = self.ancestry.borrow().get(from) {
            return Arc::clone(a);
        }
        let a = Arc::new(ancestors(&self.view, from));
        self.ancestry.borrow_mut().insert(*from, Arc::clone(&a));
        a
    }

    /// Valid revocations of an operator key: signed by itself or by a
    /// counting root statement.
    fn operator_revocations(&self, op: &Kid) -> Vec<&'a Statement> {
        self.view
            .revocations(op)
            .into_iter()
            .filter(|s| match &s.body {
                Body::Revocation(r) => {
                    r.subject_kind == revoke::OPERATOR
                        && (s.header.signer == *op || self.root_counts(s))
                }
                _ => false,
            })
            .collect()
    }

    /// Whether an operator-signed chain statement still counts: forks stop
    /// a chain at the fork, and a revocation keeps only the chain up to its
    /// `last_good` (§6.8).
    fn op_counts(&self, s: &Statement) -> bool {
        self.op_chain(s) == ChainVerdict::Counts
    }

    /// Where an operator-signed chain statement stands (design v1.4 row
    /// 23). For a revoked key, a statement on the walk down from every
    /// `last_good` counts; one that some walk proves off its run is
    /// excluded; one at or below a link a walk lacks (or under a
    /// `last_good` not held) is undecided, since the missing link may be
    /// the only thing between it and `last_good`.
    fn op_chain(&self, s: &Statement) -> ChainVerdict {
        let op = s.header.signer;
        let Some(pos) = s.header.chain else {
            return ChainVerdict::Excluded;
        };
        let revs = self.operator_revocations(&op);
        if !revs.is_empty() {
            let mut verdict = ChainVerdict::Counts;
            for r in revs {
                let Body::Revocation(rv) = &r.body else {
                    return ChainVerdict::Excluded;
                };
                let Some(lg) = rv.last_good else {
                    return ChainVerdict::Excluded;
                };
                if self.ancestors(&lg).contains(&s.oid()) {
                    continue;
                }
                // At `m` itself too: parsing does not bind a `cprev` to the
                // position below, so a held statement at the missing
                // link's place is not proven off the run. Undecided only
                // holds back; it never adds trust.
                match self.walk_end(&lg) {
                    WalkEnd::Missing(m, _) if pos.cseq <= m => verdict = ChainVerdict::Undecided,
                    WalkEnd::NoHead(_) => verdict = ChainVerdict::Undecided,
                    _ => return ChainVerdict::Excluded,
                }
            }
            return verdict;
        }
        if self.chain_fork_at(&op).is_none_or(|f| pos.cseq < f) {
            ChainVerdict::Counts
        } else {
            ChainVerdict::Excluded
        }
    }

    /// Whether a statement a node Revocation relies on counts: as
    /// [`Self::op_counts`], except on the lenient twin, where an undecided
    /// one counts too (§6.8 "Chain links").
    fn op_relied(&self, s: &Statement) -> bool {
        if self.lenient && self.gapped().contains(&s.header.signer) {
            self.op_chain(s) != ChainVerdict::Excluded
        } else {
            self.op_counts(s)
        }
    }

    fn earliest_revocation(&self, op: &Kid) -> Option<u64> {
        self.operator_revocations(op)
            .iter()
            .filter_map(|s| match &s.body {
                Body::Revocation(r) => Some(r.effective),
                _ => None,
            })
            .min()
    }

    /// An OperatorCert making `op` certified at `x` with `right`, ignoring
    /// suspensions (§6.6 rule 2).
    fn certification(
        &self,
        op: &Kid,
        x: u64,
        right: u64,
    ) -> Option<(&'a Statement, &'a OperatorCert)> {
        if self.earliest_revocation(op).is_some_and(|e| e <= x) {
            return None;
        }
        self.view
            .op_certs(op)
            .into_iter()
            .find_map(|s| match &s.body {
                Body::OperatorCert(oc)
                    if self.root_counts(s)
                        && oc.rights & right != 0
                        && oc.not_after.saturating_sub(oc.not_before)
                            <= self.params.operator_cert_max_life
                        && self.bounds_ok(oc.not_before, oc.not_after, x) =>
                {
                    Some((s, oc))
                }
                _ => None,
            })
    }

    /// Certified operator at `x` with `right`, not suspended at `x`.
    fn certified(&self, op: &Kid, x: u64, right: u64) -> Option<(&'a Statement, &'a OperatorCert)> {
        let c = self.certification(op, x, right)?;
        if self.suspended_at(op, revoke::OPERATOR, x) {
            return None;
        }
        Some(c)
    }

    /// Whether `subject` is suspended at `at` (§6.8).
    fn suspended_at(&self, subject: &Kid, kind: u64, at: u64) -> bool {
        self.suspended_by_votes_before(subject, kind, at, at.saturating_add(1))
    }

    /// Whether `subject` is suspended at `at` by votes whose `hlc` is below
    /// `before`. A vote counts only from an operator certified when it
    /// voted, and that includes not being suspended then (§6.6 rule 2,
    /// §6.8): judged by votes strictly earlier than that vote, so the
    /// question always moves back in time and two operators voting against
    /// each other cannot loop. Results are kept for the life of the judge.
    fn suspended_by_votes_before(&self, subject: &Kid, kind: u64, at: u64, before: u64) -> bool {
        let key = (*subject, kind, at, before);
        if let Some(r) = self.suspensions.borrow().get(&key) {
            return *r;
        }
        let r = self.suspended_uncached(subject, kind, at, before);
        self.suspensions.borrow_mut().insert(key, r);
        r
    }

    fn suspended_uncached(&self, subject: &Kid, kind: u64, at: u64, before: u64) -> bool {
        let own_ops: BTreeSet<Kid> = if kind == revoke::NODE {
            self.view
                .node_certs(subject)
                .iter()
                .map(|s| s.header.signer)
                .collect()
        } else {
            BTreeSet::from([*subject])
        };
        let lifted: HashSet<Oid> = self
            .view
            .lifts(subject)
            .into_iter()
            .filter(|s| self.root_counts(s))
            .flat_map(|s| match &s.body {
                Body::SuspensionLift(l) => l.votes.clone(),
                _ => Vec::new(),
            })
            .collect();
        let mut votes: Vec<(u64, Kid)> = self
            .view
            .votes(subject)
            .into_iter()
            .filter(|s| match &s.body {
                Body::SuspensionVote(v) => v.subject_kind == kind,
                _ => false,
            })
            .filter(|s| s.header.hlc_ms() < before)
            .filter(|s| self.in_time(s) && !lifted.contains(&s.oid()))
            .filter(|s| !own_ops.contains(&s.header.signer))
            .filter(|s| {
                let h = s.header.hlc_ms();
                self.certification(&s.header.signer, h, rights::VOTE)
                    .is_some()
                    && !self.suspended_by_votes_before(&s.header.signer, revoke::OPERATOR, h, h)
            })
            .filter(|s| self.op_counts(s) && self.within_vote_quota(s))
            .map(|s| (s.header.hlc_ms(), s.header.signer))
            .collect();
        votes.sort();
        let period = self.params.suspension_period;
        for (i, (h, _)) in votes.iter().enumerate() {
            let distinct: BTreeSet<Kid> = votes[..=i]
                .iter()
                .filter(|(vh, _)| vh.saturating_add(period) > *h)
                .map(|(_, k)| *k)
                .collect();
            if distinct.len() as u64 >= self.params.admission_quorum
                && *h <= at
                && at < h.saturating_add(period)
            {
                return true;
            }
        }
        false
    }

    fn within_vote_quota(&self, vote: &Statement) -> bool {
        let Some(pos) = vote.header.chain else {
            return false;
        };
        let h = vote.header.hlc_ms();
        let earlier = self
            .view
            .chain(&vote.header.signer)
            .into_iter()
            .filter(|s| matches!(s.body, Body::SuspensionVote(_)))
            .filter(|s| s.header.chain.is_some_and(|p| p.cseq < pos.cseq))
            .filter(|s| s.header.hlc_ms().saturating_add(SUSPEND_QUOTA_WINDOW) > h)
            .count() as u64;
        earlier < self.params.suspend_quota
    }

    /// The endorsements in `op`'s chain, each judged under rule 3. They are
    /// taken in `cseq` order, so whether a kind-2 endorsement is outside
    /// the quota depends only on earlier ones, and every chain is judged in
    /// one pass, however its renewals nest.
    fn tallies(&self, op: &Kid) -> Arc<HashMap<Oid, Tally>> {
        if let Some(t) = self.tallies.borrow().get(op) {
            return Arc::clone(t);
        }
        let t = Arc::new(self.tally_chain(op));
        self.tallies.borrow_mut().insert(*op, Arc::clone(&t));
        t
    }

    fn tally_chain(&self, op: &Kid) -> HashMap<Oid, Tally> {
        let mut chain: Vec<(u64, &'a Statement, &'a crate::object::Endorsement)> = self
            .view
            .chain(op)
            .into_iter()
            .filter(|s| s.header.signer == *op)
            .filter_map(|s| match (&s.header.chain, &s.body) {
                (Some(p), Body::Endorsement(e)) => Some((p.cseq, s, e)),
                _ => None,
            })
            .collect();
        chain.sort_by_key(|(c, s, _)| (*c, s.oid()));
        let window = self.params.quota_window;
        let quota = self.params.endorse_quota;
        let mut out: HashMap<Oid, Tally> = HashMap::new();
        // The `hlc` (ms) of every listed endorsement at a lower `cseq`,
        // sorted, so the count within the window is a binary search.
        let mut listed_before: Vec<u64> = Vec::new();
        let mut i = 0;
        while i < chain.len() {
            let cseq = chain[i].0;
            let mut group_listed = Vec::new();
            // Statements at one `cseq` (a fork) do not see each other.
            while i < chain.len() && chain[i].0 == cseq {
                let (_, e, en) = chain[i];
                i += 1;
                let listed = match en.kind {
                    endorse_kind::ADMIT => true,
                    endorse_kind::RENEW => !self.renewal_vouched(op, en, cseq, &out),
                    _ => false,
                };
                let h = e.header.hlc_ms();
                // Earlier listed ones with hlc + window > h.
                let in_window = || {
                    let first = listed_before.partition_point(|lh| lh.saturating_add(window) <= h);
                    (listed_before.len() - first) as u64
                };
                let counts = self.endorsement_ok(e, en) && (!listed || in_window() < quota);
                if listed {
                    group_listed.push(h);
                }
                out.insert(e.oid(), Tally { listed, counts });
            }
            for h in group_listed {
                let at = listed_before.partition_point(|lh| *lh <= h);
                listed_before.insert(at, h);
            }
        }
        out
    }

    /// Rule 3 for one operator endorsement, apart from the quota: of a
    /// NodeCert, of kind 1 or 2 and about the node it certifies (design
    /// v1.4 row 25 (d)); in time, in the counting part of its signer's
    /// chain, and the signer certified with right 1 at its `hlc`.
    fn endorsement_ok(&self, e: &Statement, en: &crate::object::Endorsement) -> bool {
        if let Some(Body::NodeCert(n)) = self.view.get(&en.subject).map(|c| &c.body)
            && !is_node_endorsement(e, &n.node_id())
        {
            return false;
        }
        self.in_time(e)
            && self.op_relied(e)
            && self
                .certified(&e.header.signer, e.header.hlc_ms(), rights::ENDORSE)
                .is_some()
    }

    /// Whether a kind-2 endorsement by `op` at `cseq` is outside the quota
    /// (§6.6 rule 3): its subject renews a held NodeCert with the same
    /// `node_pk`, and `op` holds a counting endorsement of kind 1 or 2 of
    /// that NodeCert earlier in its chain. So an operator renews outside
    /// its quota only a node it already vouched for, and a throwaway
    /// predecessor that no one endorsed buys nothing. A kind-3
    /// (succession) endorsement is outside the quota itself, so it vouches
    /// for no predecessor (design v1.4 row 25 (d)): otherwise each
    /// throwaway NodeCert endorsed so would admit a node for free.
    fn renewal_vouched(
        &self,
        op: &Kid,
        en: &crate::object::Endorsement,
        cseq: u64,
        earlier: &HashMap<Oid, Tally>,
    ) -> bool {
        let Some(Body::NodeCert(n)) = self.view.get(&en.subject).map(|c| &c.body) else {
            // Its subject is not held: it cannot be judged, and counts
            // against the quota.
            return false;
        };
        let Some(prev) = n.renews else {
            return false;
        };
        if !matches!(
            self.view.get(&prev).map(|p| &p.body),
            Some(Body::NodeCert(old)) if old.node_pk == n.node_pk
        ) {
            return false;
        }
        let node = n.node_id();
        self.view.endorsements(&prev).into_iter().any(|p| {
            is_node_endorsement(p, &node)
                && p.header.signer == *op
                && p.header.chain.is_some_and(|c| c.cseq < cseq)
                && earlier.get(&p.oid()).is_some_and(|t| t.counts)
        })
    }

    /// Whether `node` is revoked by its own key or a counting root
    /// statement. Revocations by an operator are judged per NodeCert
    /// ([`Self::revoked_by_operator`]).
    fn node_revoked(&self, node: &NodeId) -> bool {
        self.view
            .revocations(node)
            .into_iter()
            .any(|s| match &s.body {
                Body::Revocation(r) => {
                    r.subject_kind == revoke::NODE
                        && (s.header.signer == *node || self.root_counts(s))
                }
                _ => false,
            })
    }

    /// Whether the operator that signed NodeCert `cert` revoked the node,
    /// in a statement that still counts in its chain (§6.8: the operator key
    /// "that signed its current NodeCert"; a revoked or forked key's later
    /// statements do not count).
    fn revoked_by_operator(&self, node: &NodeId, cert: &Statement) -> bool {
        let op = cert.header.signer;
        self.operator_node_revocations(node)
            .any(|s| s.header.signer == op)
    }

    /// Node revocations of `node` signed by an operator key (neither the
    /// node's own nor a root key) that still count in that key's chain.
    fn operator_node_revocations(&self, node: &NodeId) -> impl Iterator<Item = &'a Statement> {
        self.view
            .revocations(node)
            .into_iter()
            .filter(move |s| match &s.body {
                Body::Revocation(r) => {
                    r.subject_kind == revoke::NODE
                        && s.header.signer != *node
                        && !self.root.keys.contains_key(&s.header.signer)
                        && self.op_relied(s)
                }
                _ => false,
            })
    }

    /// Whether an operator that a quorum vouched runs the node revoked it
    /// (§6.8; design v1.4 rows 17 and 22, from building finding K of the
    /// second look at pull request #8). Its counting revocation of the node
    /// counts against every NodeCert of the node, not only those it signed,
    /// when it signed a held NodeCert of the node that counts in its chain,
    /// is within `node_cert_max_life`, is within its validity at the
    /// revocation's own `hlc` (± `tol`, whatever the clock state), and has a
    /// counting root endorsement or `admission_quorum` counting
    /// endorsements, the one that completes them (rule 5) dated no later
    /// than the revocation's `hlc` + `tol`.
    ///
    /// A NodeCert nobody endorsed gives no such power, so a kept join
    /// request lets nobody remove the node alone. The test is made at the
    /// revocation's date, not at τ, so a revocation that counts keeps
    /// counting after the NodeCert expires; it stops only if the vouching
    /// itself is struck (an endorser's or the signer's key revoked with a
    /// `last_good` that excludes it, or a fork below it). Rule 3 never reads
    /// a node's revocation status, so this cannot loop through rule L.
    fn revoked_by_a_vouching_operator(&self, node: &NodeId, certs: &[&'a Statement]) -> bool {
        // Judged as a synced node judges it, whatever this node's clock
        // state: the endorsers' certification at their endorsements' dates
        // then checks its time bounds (rule 2), and `tol` is the Charter's.
        let strict = self.as_synced();
        self.operator_node_revocations(node).any(|r| {
            let at = r.header.hlc_ms();
            certs
                .iter()
                .any(|c| c.header.signer == r.header.signer && strict.vouched_at(node, c, at))
        })
    }

    /// Whether NodeCert `c` of `node` was one a quorum vouched for at `at`
    /// (ms), for §6.8's test of an operator's node revocation, on a synced
    /// judge ([`Self::as_synced`]): it counts in
    /// its signer's chain, its lifetime is within `node_cert_max_life`, it
    /// is within its validity at `at` whatever the clock state, and its
    /// root endorsement or the endorsement that completed its quorum is
    /// dated no later than `at` + `tol`.
    fn vouched_at(&self, node: &NodeId, c: &'a Statement, at: u64) -> bool {
        let Body::NodeCert(n) = &c.body else {
            return false;
        };
        if n.not_after.saturating_sub(n.not_before) > self.params.node_cert_max_life
            || !self.in_time(c)
            || !self.op_relied(c)
        {
            return false;
        }
        if !(n.not_before.saturating_sub(self.tol) <= at
            && at <= n.not_after.saturating_add(self.tol))
        {
            return false;
        }
        let Some((root_e, vouchers, _)) = self.endorsed(node, c) else {
            return false;
        };
        let by_root = root_e
            .and_then(|o| self.view.get(&o))
            .map(|e| e.header.hlc_ms());
        let q = self.params.admission_quorum as usize;
        let by_quorum = (q > 0 && vouchers.len() >= q).then(|| vouchers[q - 1].hlc >> 16);
        let completed = match (by_root, by_quorum) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => return false,
        };
        completed <= at.saturating_add(self.tol)
    }

    /// The allied rule for one node at τ (§6.6 rule 4).
    pub fn node(&self, node: &NodeId) -> NodeStatus {
        if self.node_revoked(node) {
            return NodeStatus::Revoked;
        }
        let certs = self.view.node_certs(node);
        if certs.is_empty() {
            return NodeStatus::NotAllied("no NodeCert");
        }
        if self.revoked_by_a_vouching_operator(node, &certs) {
            return NodeStatus::Revoked;
        }
        // Row 23: a node Revocation that would count under rule K if the
        // undecided statements it relies on counted holds the node back
        // until the missing link is fetched. Not allied, so refused with
        // 0x10: a stranger learns nothing, and a missing link never lets a
        // revoked node back.
        if let Some(l) = self.lenient()
            && l.revoked_by_a_vouching_operator(node, &certs)
        {
            return NodeStatus::NotAllied(HELD_BACK);
        }
        let mut best = NodeStatus::NotAllied("no NodeCert with a quorum of counting endorsements");
        for s in certs {
            let st = self.judge_cert(node, s);
            // A NodeCert held back by a gap says so rather than the
            // generic reason (both refuse with 0x10).
            let rank = |x: &NodeStatus| match x {
                NodeStatus::Allied(_) => 5,
                NodeStatus::Revoked => 4,
                NodeStatus::Suspended => 3,
                NodeStatus::Expired => 2,
                NodeStatus::NotAllied(HELD_BACK) => 1,
                NodeStatus::NotAllied(_) => 0,
            };
            if rank(&st) > rank(&best) {
                best = st;
            }
            if best.is_allied() {
                break;
            }
        }
        best
    }

    /// The allied rule for one NodeCert `cert` of `node` at τ: what
    /// [`Self::node`] gives when that NodeCert is the one judged. A mode-4
    /// responder uses it to keep the provenance of the NodeCert the joiner
    /// presents first, when another of its NodeCerts made it allied
    /// (§8.3, design v1.4 row 25 (f)).
    pub fn cert(&self, node: &NodeId, cert: &Oid) -> NodeStatus {
        if self.node_revoked(node) {
            return NodeStatus::Revoked;
        }
        let certs = self.view.node_certs(node);
        let Some(s) = certs.iter().copied().find(|c| c.oid() == *cert) else {
            return NodeStatus::NotAllied("no such NodeCert of the node");
        };
        if self.revoked_by_a_vouching_operator(node, &certs) {
            return NodeStatus::Revoked;
        }
        self.judge_cert(node, s)
    }

    /// The counting endorsements of NodeCert `s` (§6.6 rules 3 and 5): a
    /// counting root endorsement, or the vouchers of at least
    /// `admission_quorum` distinct operators, with the effective `hlc`.
    /// `None` when there are too few.
    fn endorsed(
        &self,
        node: &NodeId,
        s: &'a Statement,
    ) -> Option<(Option<Oid>, Vec<Voucher>, u64)> {
        let mut root_e: Option<Oid> = None;
        let mut by_op: BTreeMap<Kid, Voucher> = BTreeMap::new();
        for e in self.view.endorsements(&s.oid()) {
            let Body::Endorsement(en) = &e.body else {
                continue;
            };
            if en.subject_node != *node {
                continue;
            }
            if !matches!(en.kind, endorse_kind::ADMIT | endorse_kind::RENEW) {
                continue;
            }
            if self.root.keys.contains_key(&e.header.signer) {
                // The earliest counting one, so the answer does not depend
                // on the order of arrival (rule 6), and §6.8 sees when the
                // root first vouched.
                if self.root_counts(e)
                    && root_e
                        .and_then(|o| self.view.get(&o))
                        .is_none_or(|r| (e.header.hlc, e.oid()) < (r.header.hlc, r.oid()))
                {
                    root_e = Some(e.oid());
                }
                continue;
            }
            // Rule 3, the quota included: a renewal outside the quota needs
            // its signer's counting endorsement of the renewed NodeCert.
            if !self
                .tallies(&e.header.signer)
                .get(&e.oid())
                .is_some_and(|t| t.counts)
            {
                continue;
            }
            let Some((oc_s, oc)) =
                self.certified(&e.header.signer, e.header.hlc_ms(), rights::ENDORSE)
            else {
                continue;
            };
            let v = Voucher {
                endorsement: e.oid(),
                operator: e.header.signer,
                label: oc.label.clone(),
                operator_cert: oc_s.oid(),
                checked: en.checked,
                hlc: e.header.hlc,
            };
            by_op
                .entry(e.header.signer)
                .and_modify(|old| {
                    if v.hlc < old.hlc {
                        *old = v.clone();
                    }
                })
                .or_insert(v);
        }
        let mut vouchers: Vec<Voucher> = by_op.into_values().collect();
        vouchers.sort_by_key(|v| (v.hlc, v.operator));
        let quorum = self.params.admission_quorum as usize;
        let effective_hlc = if root_e.is_some() {
            s.header.hlc
        } else if vouchers.len() >= quorum && quorum > 0 {
            vouchers[quorum - 1].hlc
        } else {
            return None;
        };
        Some((root_e, vouchers, effective_hlc))
    }

    fn judge_cert(&self, node: &NodeId, s: &'a Statement) -> NodeStatus {
        let Body::NodeCert(n) = &s.body else {
            return NodeStatus::NotAllied("not a NodeCert");
        };
        if !self.in_time(s) {
            return NodeStatus::NotAllied("NodeCert dated in the future");
        }
        if n.not_after.saturating_sub(n.not_before) > self.params.node_cert_max_life {
            return NodeStatus::NotAllied("NodeCert lifetime over node_cert_max_life");
        }
        let operator = s.header.signer;
        if self.revoked_by_operator(node, s) {
            return NodeStatus::Revoked;
        }
        // Row 23: the same for a revocation by this NodeCert's own signer.
        if let Some(l) = self.lenient()
            && l.revoked_by_operator(node, s)
        {
            return NodeStatus::NotAllied(HELD_BACK);
        }
        if !self.op_counts(s) {
            // Its operator's revocation (or a fork) excludes it. That is not
            // a revocation of this node's own key, so it is NotAllied (0x10),
            // never Revoked (0x11): otherwise whoever holds a revoked
            // operator key could mint a NodeCert for a fresh key and learn,
            // from 0x11, which node is at an address and that it holds the
            // revocation (design §8.3, open item of v1.4).
            return NodeStatus::NotAllied(if self.operator_revocations(&operator).is_empty() {
                "operator chain forked"
            } else if self.op_chain(s) == ChainVerdict::Undecided {
                "NodeCert below a missing link of its revoked operator's chain"
            } else {
                "NodeCert outside its revoked operator's last_good"
            });
        }
        let Some((root_e, vouchers, effective_hlc)) = self.endorsed(node, s) else {
            return NodeStatus::NotAllied("too few counting endorsements");
        };
        if !self.bounds_ok(n.not_before, n.not_after, self.tau) {
            return NodeStatus::Expired;
        }
        if self.suspended_at(node, revoke::NODE, self.tau)
            || self.suspended_at(&operator, revoke::OPERATOR, self.tau)
        {
            return NodeStatus::Suspended;
        }
        NodeStatus::Allied(Box::new(Provenance {
            node: *node,
            name: n.name.clone(),
            node_cert: s.oid(),
            operator,
            operator_label: n.op_label.clone(),
            root_endorsement: root_e,
            endorsements: vouchers,
            charter_chain: self.root.chain.clone(),
            effective_hlc,
        }))
    }

    /// Every node allied at τ, with its provenance.
    pub fn allied_nodes(&self) -> Vec<Provenance> {
        let mut ids: BTreeSet<NodeId> = BTreeSet::new();
        for l in self.view.layers() {
            ids.extend(l.node_certs.keys().copied());
        }
        ids.into_iter()
            .filter_map(|id| match self.node(&id) {
                NodeStatus::Allied(p) => Some(*p),
                _ => None,
            })
            .collect()
    }

    /// Whether `op` is a certified operator with `right` at τ.
    pub fn operator_certified(&self, op: &Kid, right: u64) -> bool {
        self.certified(op, self.tau, right).is_some()
    }

    /// The NodeCert of an allied node, if allied.
    pub fn allied_cert(&self, node: &NodeId) -> Option<&'a NodeCert> {
        match self.node(node) {
            NodeStatus::Allied(p) => match self.view.get(&p.node_cert).map(|s| &s.body) {
                Some(Body::NodeCert(n)) => Some(n),
                _ => None,
            },
            _ => None,
        }
    }
}
