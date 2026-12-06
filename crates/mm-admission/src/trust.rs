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

use std::cell::RefCell;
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
    senders: Vec<Source>,
}

/// What [`TrustSet::admit`] did with one object.
enum Admit {
    Done(Inserted),
    /// Its signer is not known yet.
    Unresolved(Kid),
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

    fn votes(&self, subject: &Kid) -> Vec<&'a Statement> {
        self.list(|l| l.votes.get(subject))
    }

    fn lifts(&self, subject: &Kid) -> Vec<&'a Statement> {
        self.list(|l| l.lifts.get(subject))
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
                            // node.
                            let signed_by = self
                                .node_certs(&r.subject)
                                .into_iter()
                                .any(|c| c.header.signer == h.signer);
                            if signed_by {
                                (self.any_operator_key(&h.signer), true)
                            } else if self.node_certs(&r.subject).is_empty() {
                                (None, true)
                            } else {
                                return Err(Error::NotAuthorised(
                                    "node revocation by a key that is not its own, its operator's or the root's",
                                ));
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
    pending_revocations: Vec<Waiting>,
}

/// Objects that only remove trust: a pending one is never evicted, and a
/// joiner's bundle is judged against them (§6.8).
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
            pending_revocations: Vec::new(),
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

    /// Decodes wire bytes (size limit first) and inserts them.
    pub fn insert_bytes(&mut self, bytes: &[u8]) -> Result<Inserted> {
        let limit = self.params_now().max_object_bytes as usize;
        self.insert(SignedObject::decode(bytes, limit)?)
    }

    /// Verifies and stores one object (design §3.3 order: structure, mesh,
    /// signer, strict signature, then type rules), from the node itself.
    pub fn insert(&mut self, obj: SignedObject) -> Result<Inserted> {
        self.insert_from(obj, Source::Local)
    }

    /// As [`Self::insert`], recording where the object came from.
    pub fn insert_from(&mut self, obj: SignedObject, from: Source) -> Result<Inserted> {
        match self.admit(obj.clone())? {
            Admit::Done(Inserted::Stored { oid, t, .. }) => {
                let also = self.retry_pending();
                Ok(Inserted::Stored { oid, t, also })
            }
            Admit::Done(r) => Ok(r),
            Admit::Unresolved(signer) => {
                self.hold(obj, signer, from)?;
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
            None => Ok(Admit::Unresolved(s.header.signer)),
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
    fn hold(&mut self, obj: SignedObject, signer: Kid, from: Source) -> Result<()> {
        let oid = obj.oid();
        if removes_trust(obj.object_type()) {
            if let Some(w) = self
                .pending_revocations
                .iter_mut()
                .find(|w| w.obj.oid() == oid)
            {
                if !w.senders.contains(&from) {
                    w.senders.push(from);
                }
                return Ok(());
            }
            if let Source::Peer(_) = from {
                let sent = self
                    .pending_revocations
                    .iter()
                    .filter(|w| w.senders.contains(&from))
                    .count();
                if sent >= MAX_PENDING_REVOCATIONS_PER_PEER {
                    return Err(Error::Invalid(
                        "peer is past its bound of waiting revocations",
                    ));
                }
            }
            self.pending_revocations.push(Waiting {
                obj,
                senders: vec![from],
            });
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

    fn retry_pending(&mut self) -> Vec<Oid> {
        let mut unlocked = Vec::new();
        loop {
            let mut progress = false;
            for w in std::mem::take(&mut self.pending_revocations) {
                match self.admit(w.obj.clone()) {
                    Ok(Admit::Done(Inserted::Stored { oid, .. })) => {
                        unlocked.push(oid);
                        progress = true;
                    }
                    Ok(Admit::Unresolved(_)) => self.pending_revocations.push(w),
                    // Duplicates and objects that turned out invalid go.
                    Ok(Admit::Done(_)) | Err(_) => {}
                }
            }
            for (signer, obj) in std::mem::take(&mut self.pending) {
                match self.admit(obj.clone()) {
                    Ok(Admit::Done(Inserted::Stored { oid, .. })) => {
                        unlocked.push(oid);
                        progress = true;
                    }
                    Ok(Admit::Unresolved(_)) => self.pending.push_back((signer, obj)),
                    Ok(Admit::Done(_)) | Err(_) => {}
                }
            }
            if !progress {
                return unlocked;
            }
        }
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
    /// signer, so the joiner can check every revocation at once.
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
                // Signed by its operator: the OperatorCert, if any, and the
                // NodeCert of the node that the operator signed.
                Body::Revocation(r) if r.subject_kind == revoke::NODE => op_cert()
                    .into_iter()
                    .chain(
                        view.node_certs(&r.subject)
                            .into_iter()
                            .find(|c| c.header.signer == signer),
                    )
                    .collect(),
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
            push(&s.obj, &mut out);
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
        // rule 4, §6.8 "a Revocation counts as soon as it is valid").
        let mut resolved = Vec::new();
        for w in &self.pending_revocations {
            let Ok(s) = Statement::parse(w.obj.clone(), Some(&self.mesh)) else {
                continue;
            };
            let view = View {
                layers: [Some(&self.index), Some(&extra)],
            };
            if let Ok(Some(key)) = view.signer_key(&s, &self.mesh)
                && s.obj.verify(&key).is_ok()
            {
                resolved.push(extra.add(s));
            }
        }
        Overlay {
            base: self,
            extra,
            resolved,
        }
    }

    /// Stores the objects an [`Overlay`] verified (after the joiner was found
    /// allied).
    pub fn absorb(&mut self, overlay_objects: Vec<SignedObject>) -> Vec<Oid> {
        let mut stored = Vec::new();
        for o in overlay_objects {
            if let Ok(Inserted::Stored { oid, also, .. }) = self.insert(o) {
                stored.push(oid);
                stored.extend(also);
            }
        }
        stored
    }
}

/// A trust set plus a joiner's verified bundle, judged together, storing
/// nothing.
#[derive(Debug)]
pub struct Overlay<'a> {
    base: &'a TrustSet,
    extra: Index,
    /// Waiting revocations and votes that the bundle resolved.
    resolved: Vec<Oid>,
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

    /// The bundle objects that verified, to store once the joiner is
    /// admitted.
    /// What to store even when the session is refused (§6.6): every waiting
    /// revocation or vote the bundle resolved, with the bundle's verified
    /// certificates that resolved it. Empty when none was resolved.
    pub fn resolved_objects(&self) -> Vec<SignedObject> {
        if self.resolved.is_empty() {
            return Vec::new();
        }
        self.extra
            .order
            .iter()
            .filter_map(|o| self.extra.stmts.get(o))
            .filter(|s| {
                matches!(s.body, Body::NodeCert(_) | Body::OperatorCert(_))
                    || self.resolved.contains(&s.oid())
            })
            .map(|s| s.obj.clone())
            .collect()
    }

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
    /// root, by itself, or by the operator that signed the NodeCert being
    /// judged, in a statement that still counts. Only this gives 0x11; a
    /// NodeCert that its operator's revocation excludes is `NotAllied`.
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
        }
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
        chain_fork_at(&self.view, signer)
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
        let op = s.header.signer;
        let Some(pos) = s.header.chain else {
            return false;
        };
        let revs = self.operator_revocations(&op);
        if !revs.is_empty() {
            return revs.iter().all(|r| match &r.body {
                Body::Revocation(rv) => rv
                    .last_good
                    .is_some_and(|lg| ancestors(&self.view, &lg).contains(&s.oid())),
                _ => false,
            });
        }
        self.chain_fork_at(&op).is_none_or(|f| pos.cseq < f)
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

    fn within_endorse_quota(&self, e: &Statement) -> bool {
        let Some(pos) = e.header.chain else {
            return false;
        };
        let h = e.header.hlc_ms();
        let earlier = self
            .view
            .chain(&e.header.signer)
            .into_iter()
            .filter(|s| self.counts_as_admit(s))
            .filter(|s| s.header.chain.is_some_and(|p| p.cseq < pos.cseq))
            // Every earlier one in the chain whose time is within the
            // window, whatever its order by hlc.
            .filter(|s| s.header.hlc_ms().saturating_add(self.params.quota_window) > h)
            .count() as u64;
        earlier < self.params.endorse_quota
    }

    /// Whether a NodeCert renews a held NodeCert of the same key: only then
    /// are its kind-2 endorsements outside the quota (§6.5, §6.6 rule 3).
    fn renews_held(&self, n: &NodeCert) -> bool {
        n.renews.is_some_and(|prev| {
            matches!(
                self.view.get(&prev).map(|p| &p.body),
                Some(Body::NodeCert(old)) if old.node_pk == n.node_pk
            )
        })
    }

    /// Whether an endorsement is listed under the quota: kind 1, or kind 2
    /// whose subject renews no held NodeCert of the same key.
    fn counts_as_admit(&self, s: &Statement) -> bool {
        match &s.body {
            Body::Endorsement(e) if e.kind == endorse_kind::ADMIT => true,
            Body::Endorsement(e) if e.kind == endorse_kind::RENEW => {
                match self.view.get(&e.subject).map(|c| &c.body) {
                    Some(Body::NodeCert(n)) => !self.renews_held(n),
                    // Its subject is not held: it cannot be judged, and
                    // counts against the quota.
                    _ => true,
                }
            }
            _ => false,
        }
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
        self.view
            .revocations(node)
            .into_iter()
            .any(|s| match &s.body {
                Body::Revocation(r) => {
                    r.subject_kind == revoke::NODE
                        && s.header.signer == op
                        && s.header.signer != *node
                        && self.op_counts(s)
                }
                _ => false,
            })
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
        let mut best = NodeStatus::NotAllied("no NodeCert with a quorum of counting endorsements");
        for s in certs {
            let st = self.judge_cert(node, s);
            let rank = |x: &NodeStatus| match x {
                NodeStatus::Allied(_) => 4,
                NodeStatus::Revoked => 3,
                NodeStatus::Suspended => 2,
                NodeStatus::Expired => 1,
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
        if !self.op_counts(s) {
            // Its operator's revocation (or a fork) excludes it. That is not
            // a revocation of this node's own key, so it is NotAllied (0x10),
            // never Revoked (0x11): otherwise whoever holds a revoked
            // operator key could mint a NodeCert for a fresh key and learn,
            // from 0x11, which node is at an address and that it holds the
            // revocation (design §8.3, open item of v1.4).
            return NodeStatus::NotAllied(if self.operator_revocations(&operator).is_empty() {
                "operator chain forked"
            } else {
                "NodeCert outside its revoked operator's last_good"
            });
        }
        let renews_held = self.renews_held(n);
        // Endorsements that count, by distinct operator.
        let mut root_e: Option<Oid> = None;
        let mut by_op: BTreeMap<Kid, Voucher> = BTreeMap::new();
        for e in self.view.endorsements(&s.oid()) {
            let Body::Endorsement(en) = &e.body else {
                continue;
            };
            if en.subject_node != *node {
                continue;
            }
            // A renewal that renews no held NodeCert of the same key counts
            // as an admission, under the quota (§6.6 rule 3).
            let as_admit = match en.kind {
                endorse_kind::ADMIT => true,
                endorse_kind::RENEW => !renews_held,
                _ => continue,
            };
            if self.root.keys.contains_key(&e.header.signer) {
                if self.root_counts(e) {
                    root_e = Some(e.oid());
                }
                continue;
            }
            if !self.in_time(e) || !self.op_counts(e) {
                continue;
            }
            let Some((oc_s, oc)) =
                self.certified(&e.header.signer, e.header.hlc_ms(), rights::ENDORSE)
            else {
                continue;
            };
            if as_admit && !self.within_endorse_quota(e) {
                continue;
            }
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
