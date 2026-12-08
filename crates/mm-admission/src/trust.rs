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
use std::rc::Rc;
use std::sync::Arc;

use crate::error::{Error, Result};
use crate::ids::{Kid, MeshId, NodeId, Oid};
use crate::object::{
    Body, Charter, NodeCert, NodeKeys, ObjectType, OperatorCert, PeerRecord, SignedObject,
    Statement, endorse_kind, revoke, rights,
};
use crate::params::{MAX_CHAIN_RUN_BYTES, MAX_QUOTA_WINDOW, Params, SUSPEND_QUOTA_WINDOW};
use crate::sig::PublicKey;

/// Most objects held as pending (signer not known yet) that came from a
/// kit or the node itself, revocations and suspension votes apart. Older
/// ones are dropped first; they are fetched again by id when needed (§9.1).
/// What peers send is bounded per peer instead
/// ([`MAX_PENDING_PER_PEER`]).
pub const MAX_PENDING: usize = 1024;

/// Most pending objects, revocations and suspension votes apart, that one
/// peer may have sent (`peer_pending_max`, §9.1 "Intake", design v1.4 row
/// 35 (f)); past it, or past [`MAX_PENDING_BYTES_PER_PEER`], that peer's
/// own oldest is dropped first, so one peer never crowds out another.
pub const MAX_PENDING_PER_PEER: usize = 256;

/// Most bytes of pending objects one peer may have sent (row 35 (f)).
pub const MAX_PENDING_BYTES_PER_PEER: usize = 512 * 1024;

/// Most revocations and suspension votes waiting for their signer that one
/// peer may have sent (§6.6 "Revocations waiting for their signer"). They
/// only ever remove trust, so none is ever evicted: a peer past its bound
/// has its new ones refused, and nothing can flush one already waiting.
/// Those from a kit or the node itself are not bounded.
pub const MAX_PENDING_REVOCATIONS_PER_PEER: usize = 4096;

/// Most bytes of waiting revocations and votes one peer may have sent
/// (§6.6, design v1.4 row 35 (f)).
pub const MAX_PENDING_REVOCATION_BYTES_PER_PEER: usize = 1024 * 1024;

/// How many subjects of the Endorsements one peer sent this set remembers,
/// newest kept, so a NodeCert of which the peer sent an Endorsement is not
/// charged as junk when it is dropped (§9.4, design v1.4 row 35 (f)). Only
/// an Endorsement whose signature verified counts as sent.
pub const MAX_ENDORSED_SUBJECTS_PER_PEER: usize = 4096;

/// How many drops one peer's own pending overflow made whose charge waits
/// on an Endorsement's signer this set remembers (row 35 (f)): the
/// Endorsements dropped while their signer could not sign one here, and
/// the NodeCerts they named. Past it the oldest is charged unless its
/// signer may sign Endorsements by then, so an honest peer whose
/// Endorsement outran its endorser's OperatorCert is not charged, and a
/// peer that signs Endorsements under made-up keys, or keys that may not
/// endorse, is, after this many.
pub const MAX_UNVOUCHED_PER_PEER: usize = 256;

/// How many NodeCerts this set remembers, newest first kept, that an
/// Endorsement it never stored vouched for (row 35 (f)): one a peer's
/// overflow dropped, once its signer may sign Endorsements and its
/// signature verified under that key. A NodeCert dropped beside it is then
/// not charged, though that Endorsement is gone. Shared by all peers: only a
/// signature that verified under a key that may endorse puts a NodeCert
/// here, and one already here is not added again.
pub const MAX_CLEARED_SUBJECTS: usize = 4096;

/// What a waiting revocation or vote needs before it can be verified: the
/// certificate that names its signer (§6.6 "indexed by `subject` and
/// `signer`"). Only an object that names this key is checked against it, so
/// junk waiting for keys nobody certifies costs nothing. Entries that name
/// a real key are checked when that key's certificate is first stored, or
/// presented in a mode-4 bundle. A key id is the hash of its key, so an
/// entry that fails to verify under the key its signer names never will:
/// it is dropped when that certificate is stored, and a mode-4 bundle that
/// names the key reports it for dropping ([`Overlay::discard`]). Without
/// that, an allied peer could plant entries keyed to a stranger's NodeCert
/// and make each of that stranger's attempts verify them all again
/// (finding M2 of the review of pull request #13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum WaitKey {
    /// A NodeCert of this node, by any operator: the node's own revocation.
    Node(NodeId),
    /// A NodeCert of this node signed by this operator key: that
    /// operator's revocation of the node.
    NodeBy(NodeId, Kid),
    /// An OperatorCert of this key, or a NodeCert it signed: the
    /// operator's own revocation.
    Operator(Kid),
    /// An OperatorCert of this key: its suspension vote, which only a
    /// certified operator may cast. Kept apart from [`Self::Operator`] so
    /// a NodeCert by an uncertified key never retries its waiting votes
    /// (finding M3 of the review of pull request #13).
    Voter(Kid),
    /// A Charter that makes this key a root key.
    Root(Kid),
    /// This statement, the `last_good` of a key's Revocation of itself,
    /// which waits until it is held (§6.6, design v1.4 row 35 (d)).
    Link(Oid),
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
            Body::SuspensionVote(_) => Self::Voter(signer),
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
        // Every statement resolves a key's Revocation of itself that waits
        // for it as its `last_good` (row 35 (d)).
        let link = WaitKey::Link(s.oid());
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
                        link,
                    ],
                    // NodeKeys and PeerRecords signed by the node, and what
                    // the operator key it names signs (row 35 (a): a key
                    // gets standing once an Endorsement anchors it).
                    signers: vec![node, op],
                }
            }
            Body::OperatorCert(o) => {
                let op = crate::ids::kid(crate::ids::KeyAlg::Ed25519, &o.op_pk);
                Self::Some {
                    keys: vec![WaitKey::Operator(op), WaitKey::Voter(op), link],
                    // Endorsements, votes and PendingAdmissions signed by
                    // the operator.
                    signers: vec![op],
                }
            }
            // The NodeCert it names, waiting for an anchor (row 35 (a)):
            // pending under its own oid as its "signer".
            Body::Endorsement(e) => Self::Some {
                keys: vec![link],
                signers: vec![Kid(e.subject.0)],
            },
            _ => Self::Some {
                keys: vec![link],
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

/// Where an object came from, for the intake rules and the per-peer
/// bounds (design v1.4 row 35).
///
/// The intake rules that read the clock or what the node holds (the
/// anchor, the NodeKeys and Revocation bounds, liveness) apply to what a
/// peer sends of its own accord; what the node asked for by `oid` is
/// stored as a link (row 35 (a)); what the node itself or a kit brings is
/// exempt from both, so a node that reloads its own log keeps what it
/// stored. Bounds on content apply to every source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    /// The node itself (its operator's tools, its own state).
    Local,
    /// A join kit.
    Kit,
    /// An allied peer, by node id, sending of its own accord (sync, push).
    Peer(NodeId),
    /// An allied peer, by node id, answering a GetObjects this node sent for
    /// that `oid`: a chain link (row 23), or the subject of a stored
    /// Endorsement (row 35 (a)).
    Asked(NodeId),
}

impl Source {
    /// The peer that sent it, for the per-peer bounds.
    pub fn peer(&self) -> Option<NodeId> {
        match self {
            Self::Peer(p) | Self::Asked(p) => Some(*p),
            Self::Local | Self::Kit => None,
        }
    }

    /// Whether `other` is the same sender: the same peer, asked or not, or
    /// the same of the node itself and a kit.
    fn same_sender(&self, other: &Source) -> bool {
        match (self.peer(), other.peer()) {
            (Some(a), Some(b)) => a == b,
            (None, None) => self == other,
            _ => false,
        }
    }
}

/// What a peer's own pending overflow dropped whose charge waits on an
/// Endorsement's signer (row 35 (f)): for an Endorsement, whether by the
/// time the entry is pushed out its signer may sign Endorsements and its
/// signature verifies under that key; for a NodeCert, whether by then a
/// stored Endorsement names it, or an Endorsement of it among any peer's
/// waiting charges is such a one, or was ([`MAX_CLEARED_SUBJECTS`]). One
/// still waiting for its signer is stored once that signer may, and then
/// names it. Those Endorsements are looked up when the charge comes due,
/// not copied into the entry: a copy in each entry would let colluding
/// peers that drop the same NodeCert again and again grow the node's
/// memory without bound, and keeping only one of them would let a rogue's
/// Endorsement under a made-up key, waiting ahead of a real one, get an
/// honest sender charged. Signatures are checked, as the signer was not
/// known when the Endorsement was held: one that fails is charged at once.
#[derive(Clone, Debug)]
struct Unvouched {
    /// The Endorsement dropped and its signer; `None` when the drop was the
    /// NodeCert, which a stored Endorsement of it, by any key, forgives too.
    endorsement: Option<(Kid, SignedObject)>,
    /// The NodeCert dropped, or the one the Endorsement dropped named.
    subject: Oid,
    bytes: u64,
}

/// A revocation or suspension vote waiting for its signer.
#[derive(Clone, Debug)]
struct Waiting {
    obj: SignedObject,
    key: WaitKey,
    senders: Vec<Source>,
    /// Its encoded length, for the per-peer bound in bytes.
    bytes: usize,
}

/// What [`TrustSet::admit`] did with one object.
enum Admit {
    Done(Inserted),
    /// Its signer is not known yet: the signer's key id, and what it waits
    /// for.
    Unresolved(Kid, WaitKey),
}

/// A pending object (not a revocation or vote) with the key it waits for
/// and who sent it.
#[derive(Clone, Debug)]
struct Held {
    signer: Kid,
    /// For an Endorsement, the NodeCert it names and the key that signed
    /// it, read once when it is held.
    endorses: Option<(Oid, Kid)>,
    obj: SignedObject,
    from: Source,
    bytes: usize,
}

/// The mesh time and clock state that intake tests read (design v1.4 row
/// 35): set by the node with [`TrustSet::set_now`].
#[derive(Clone, Copy, Debug)]
struct Now {
    tau: u64,
    clock: ClockState,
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
    /// Each NodeCert's node key, parsed once when it is added, by the
    /// NodeCert's oid: every NodeKeys, PeerRecord and Revocation a node
    /// signs is checked under it, and parsing a key costs a point
    /// decompression. NodeCerts never leave an index.
    node_pks: HashMap<Oid, PublicKey>,
    /// Each Charter's root key and each OperatorCert's operator key, parsed
    /// once when it is added, by its oid, for the same reason: every
    /// statement's signer is looked up under them. Neither kind leaves an
    /// index.
    named_pks: HashMap<Oid, PublicKey>,
    /// Kit key 9 (design v1.4 row 33 (c)): subjects whose Revocations the
    /// kit left out, held back until the first trust sync.
    withheld: BTreeSet<Kid>,
    /// Row 40 (d): of the held Revocations of an operator key by itself,
    /// what this set has seen of their own branch ([`branch_of`]): whole,
    /// with none of the key's others below, or holding one of them below.
    /// Each is a fact of their content, so it is recorded once seen and
    /// kept while they are held, whatever link comes or goes later.
    branch: HashMap<Oid, Branch>,
    /// Row 40 (d): where chained Revocations by operator keys that this set
    /// deleted or refused sat in their key's chain ([`Ghost`]), at most
    /// [`MAX_GHOSTS`], the oldest forgotten first (`ghost_order`): a walk
    /// down a key's branch goes on through them, as through a held link.
    ghosts: HashMap<Oid, Ghost>,
    ghost_order: VecDeque<Oid>,
    /// Row 40 (c), for the sweep ([`sweep`]): the held Revocations that
    /// name each oid as `last_good`.
    lg_refs: HashMap<Oid, HashSet<Oid>>,
    /// What changed since the last sweep ([`sweep::Dirt`]).
    dirt: sweep::Dirt,
}

/// Row 40 (d): of a chained Revocation by an operator key that a node
/// deleted or refused, what a walk down its key's branch needs.
#[derive(Clone, Copy, Debug)]
struct Ghost {
    signer: Kid,
    cseq: u64,
    cprev: Option<Oid>,
    /// A Revocation of its key by itself.
    own: bool,
}

/// Row 40 (d): how many deleted or refused chained Revocations a node
/// remembers the place of, so one above them on their branch is still
/// seen whole or above another; past that, such a one stays open.
pub const MAX_GHOSTS: usize = 4096;

/// Row 40 (d): what a node has seen of the branch below a Revocation of an
/// operator key by itself, down its own `cprev` links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Branch {
    /// Held whole, to where no later link moves it, with none of the key's
    /// other Revocations of itself on it: no server, whatever it holds,
    /// finds it above another (row 40 (b)), so it may take another's place.
    Whole,
    /// Another of the key's Revocations of itself lies below it: an honest
    /// tool signs one, so it is a thief's, and decides nothing (row 40 (b)).
    Above,
}

impl Index {
    fn add(&mut self, s: Statement) -> Oid {
        let oid = s.oid();
        let h = &s.header;
        if h.chain.is_some() {
            self.chains.entry(h.signer).or_default().push(oid);
        }
        match &s.body {
            Body::Charter(c) => {
                if let Ok(pk) = PublicKey::from_bytes(&c.root_pk) {
                    self.named_pks.insert(oid, pk);
                }
                self.charters.push(oid)
            }
            Body::OperatorCert(o) => {
                if let Ok(pk) = PublicKey::from_bytes(&o.op_pk) {
                    self.named_pks.insert(oid, pk);
                }
                self.op_certs
                    .entry(crate::ids::kid(crate::ids::KeyAlg::Ed25519, &o.op_pk))
                    .or_default()
                    .push(oid)
            }
            Body::NodeCert(n) => {
                if let Ok(pk) = PublicKey::from_bytes(&n.node_pk) {
                    self.node_pks.insert(oid, pk);
                }
                self.node_certs.entry(n.node_id()).or_default().push(oid);
            }
            Body::Endorsement(e) => self.endorsements.entry(e.subject).or_default().push(oid),
            Body::Revocation(r) => self.revocations.entry(r.subject).or_default().push(oid),
            Body::SuspensionVote(v) => self.votes.entry(v.subject).or_default().push(oid),
            Body::SuspensionLift(l) => self.lifts.entry(l.subject).or_default().push(oid),
            Body::NodeKeys(_) => self.node_keys.entry(h.signer).or_default().push(oid),
            // A link of its sponsor's chain only (design v1.4 row 28).
            Body::PendingAdmission(_) => {}
            Body::PeerRecord(_) => {
                if let Some(old) = self.peer_records.insert(h.signer, oid) {
                    self.note_removed(&old);
                    self.stmts.remove(&old);
                    self.order.retain(|o| *o != old);
                }
            }
        }
        self.order.push(oid);
        self.stmts.insert(oid, Arc::new(s));
        self.note_added(&oid);
        oid
    }

    /// Row 40 (d): remembers where `s`, a chained Revocation by an operator
    /// key that this set deleted or refused, sat ([`Index::ghosts`]).
    fn note_ghost(&mut self, s: &Statement) {
        let (Some(pos), Body::Revocation(r)) = (s.header.chain, &s.body) else {
            return;
        };
        let oid = s.oid();
        let g = Ghost {
            signer: s.header.signer,
            cseq: pos.cseq,
            cprev: pos.cprev,
            own: r.subject_kind == revoke::OPERATOR && r.subject == s.header.signer,
        };
        if self.ghosts.insert(oid, g).is_none() {
            self.ghost_order.push_back(oid);
            if self.ghost_order.len() > MAX_GHOSTS
                && let Some(old) = self.ghost_order.pop_front()
            {
                self.ghosts.remove(&old);
            }
        }
    }

    /// Deletes a Revocation that row 35 (d) displaced: one outside any
    /// chain, or, since row 40 (c), a chain statement that nothing kept
    /// rests on ([`free_revocations`]).
    fn remove_revocation(&mut self, oid: &Oid) {
        let Some(s) = self.stmts.get(oid) else { return };
        let Body::Revocation(_) = &s.body else { return };
        self.note_removed(oid);
        let Some(s) = self.stmts.get(oid) else { return };
        let Body::Revocation(r) = &s.body else { return };
        if s.header.chain.is_some() {
            let signer = s.header.signer;
            if let Some(v) = self.chains.get_mut(&signer) {
                v.retain(|o| o != oid);
                if v.is_empty() {
                    self.chains.remove(&signer);
                }
            }
        }
        if let Some(v) = self.revocations.get_mut(&r.subject) {
            v.retain(|o| o != oid);
            if v.is_empty() {
                self.revocations.remove(&r.subject);
            }
        }
        self.branch.remove(oid);
        if let Some(s) = self.stmts.remove(oid) {
            self.note_ghost(&s);
        }
        self.order.retain(|o| o != oid);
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
        // One index lists an oid once: every caller of `Index::add` (intake,
        // the genesis Charter, an overlay's bundle) first checks that the
        // index does not hold it, and a list keeps an oid only while its
        // statement is held or replaced for good. A new caller must check
        // too. So only a second layer can repeat
        // what the first lists, and only then is a seen-set needed (it is
        // the hot path of every judgement: no hashing on a lone index).
        let picks: Vec<&'a Vec<Oid>> = self.layers().filter_map(&pick).collect();
        let mut out = Vec::with_capacity(picks.iter().map(|v| v.len()).sum());
        match picks.as_slice() {
            [] => {}
            [only] => out.extend(only.iter().filter_map(|oid| self.get(oid))),
            [first, rest @ ..] => {
                let mut seen: HashSet<Oid> = first.iter().copied().collect();
                out.extend(first.iter().filter_map(|oid| self.get(oid)));
                for v in rest {
                    for oid in v.iter() {
                        if seen.insert(*oid)
                            && let Some(s) = self.get(oid)
                        {
                            out.push(s);
                        }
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

    /// What [`Index::branch`] records of `oid` in a layer.
    fn branch(&self, oid: &Oid) -> Option<Branch> {
        self.layers().find_map(|l| l.branch.get(oid).copied())
    }

    /// Where a layer remembers `oid` sat, deleted or refused
    /// ([`Index::ghosts`]).
    fn ghost(&self, oid: &Oid) -> Option<Ghost> {
        self.layers().find_map(|l| l.ghosts.get(oid).copied())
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

    /// Whether a join kit's key 9 named `subject` and no trust sync has
    /// ended that yet (design v1.4 row 33 (c)).
    fn withheld(&self, subject: &Kid) -> bool {
        self.layers().any(|l| l.withheld.contains(subject))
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
        self.renewal_part_beyond(cert, &mut HashSet::new())
    }

    /// [`Self::renewal_part`] of `cert`, less what an earlier call with the
    /// same `walked` gave: the walk back along `renews` stops at a NodeCert
    /// it walked back from before, since what lies below it was given
    /// then. So the parts of every NodeCert on one long chain of renewals
    /// cost the chain once, not its square.
    fn renewal_part_beyond(
        &self,
        cert: &'a Statement,
        walked: &mut HashSet<Oid>,
    ) -> Vec<&'a Statement> {
        let mut out = Vec::new();
        let mut seen: HashSet<Oid> = HashSet::new();
        let mut cur = cert;
        while let Body::NodeCert(n) = &cur.body {
            if !walked.insert(cur.oid()) {
                break;
            }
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
        // The kid first: a hash, where parsing a key costs a scalar
        // multiplication, and this is asked of every statement.
        self.charters().into_iter().find_map(|c| match &c.body {
            Body::Charter(ch)
                if crate::ids::kid(crate::ids::KeyAlg::Ed25519, &ch.root_pk) == *kid =>
            {
                self.named_pk(c)
            }
            _ => None,
        })
    }

    /// The key a Charter or OperatorCert names, as parsed when it was
    /// added ([`Index::named_pks`]); `None` if it did not parse.
    fn named_pk(&self, s: &Statement) -> Option<PublicKey> {
        let oid = s.oid();
        self.layers().find_map(|l| l.named_pks.get(&oid).copied())
    }

    /// An operator key known from an OperatorCert.
    fn certified_operator_key(&self, kid: &Kid) -> Option<PublicKey> {
        self.op_certs(kid).into_iter().find_map(|s| match &s.body {
            Body::OperatorCert(_) => self.named_pk(s),
            _ => None,
        })
    }

    /// Whether a stored Endorsement names NodeCert `cert` (design v1.4 row
    /// 35 (a)). Only root keys and keys with an OperatorCert have their
    /// Endorsements stored, so an anchored NodeCert is one that a key with
    /// standing vouched for, whether or not it counts.
    fn anchored(&self, cert: &Oid) -> bool {
        self.layers()
            .any(|l| l.endorsements.get(cert).is_some_and(|v| !v.is_empty()))
    }

    /// An operator key known from an OperatorCert or an anchored NodeCert it
    /// signed (row 35 (a): a NodeCert under a fresh key gives that key no
    /// standing).
    fn any_operator_key(&self, kid: &Kid) -> Option<PublicKey> {
        self.certified_operator_key(kid).or_else(|| {
            self.chain(kid).into_iter().find_map(|s| match &s.body {
                Body::NodeCert(n) if self.anchored(&s.oid()) => {
                    PublicKey::from_bytes(&n.op_pk).ok()
                }
                _ => None,
            })
        })
    }

    /// The key a node's or an operator's certificate names for `kid`.
    fn named_key(&self, kid: &Kid) -> Option<PublicKey> {
        self.node_key(kid)
            .or_else(|| self.any_operator_key(kid))
            .filter(|k| k.kid() == *kid)
    }

    /// A node's key, from an anchored NodeCert of it (row 35 (a)).
    fn node_key(&self, node: &NodeId) -> Option<PublicKey> {
        self.node_certs(node)
            .into_iter()
            .find_map(|s| match &s.body {
                Body::NodeCert(n) if self.anchored(&s.oid()) => self
                    .layers()
                    .find_map(|l| l.node_pks.get(&s.oid()).copied())
                    .or_else(|| PublicKey::from_bytes(&n.node_pk).ok()),
                _ => None,
            })
    }

    /// The root keys of the Charters held.
    fn root_kids(&self) -> Vec<Kid> {
        self.charters()
            .into_iter()
            .filter_map(|c| match &c.body {
                Body::Charter(_) => self.named_pk(c).map(|pk| pk.kid()),
                _ => None,
            })
            .collect()
    }

    /// Whether `kid` may sign an Endorsement here: a root key or a key with
    /// an OperatorCert (§6.5), as [`Self::signer_key`] requires.
    fn can_endorse(&self, kid: &Kid) -> bool {
        self.root_key(kid).is_some() || self.certified_operator_key(kid).is_some()
    }

    /// The keys with standing that vouch for `key` (design v1.4 row 35
    /// (e)), `roots` being [`Self::root_kids`]: `key` itself when it is a
    /// root key or holds an OperatorCert; otherwise, of each anchored
    /// NodeCert of `key`, its signer when that is such a key and the
    /// signers of its stored Endorsements, and of each anchored NodeCert
    /// that `key` signed (an operator key known from one), the signers of
    /// its stored Endorsements. Only root keys and keys with an
    /// OperatorCert have their Endorsements stored, and only the root signs
    /// OperatorCerts, so whatever a thief of one operator key mints, node
    /// keys or operator keys, is vouched for by that key alone. Sorted,
    /// without repeats; [`NO_VOUCHER`] if none is held, so keys that nobody
    /// with standing vouches for share one group.
    fn vouchers(&self, key: &Kid, roots: &[Kid]) -> Vec<Kid> {
        let standing = |k: &Kid| roots.contains(k) || !self.op_certs(k).is_empty();
        if standing(key) {
            return vec![*key];
        }
        let mut out = Vec::new();
        let mut vouch = |cert: &Statement, its_signer: bool| {
            if its_signer && standing(&cert.header.signer) {
                out.push(cert.header.signer);
            }
            out.extend(
                self.endorsements(&cert.oid())
                    .into_iter()
                    .map(|e| e.header.signer),
            );
        };
        for c in self.node_certs(key) {
            if self.anchored(&c.oid()) {
                vouch(c, true);
            }
        }
        for c in self.chain(key) {
            if matches!(c.body, Body::NodeCert(_)) && c.header.signer == *key {
                vouch(c, false);
            }
        }
        out.sort();
        out.dedup();
        if out.is_empty() {
            out.push(NO_VOUCHER);
        }
        out
    }

    /// Whether `kid` is a key this set knows, from anything but a pending
    /// NodeCert it signed, as one that signs NodeCerts: a root key, an
    /// OperatorCert, an anchored NodeCert it signed, or a held Revocation
    /// that names it as an operator key (row 35 (f): an honest peer
    /// forwards chain links signed by a revoked key, which the node knows
    /// from its Revocation). A node key is none.
    fn knows_cert_signer(&self, kid: &Kid) -> bool {
        self.root_key(kid).is_some()
            || self.any_operator_key(kid).is_some()
            || self.revocations(kid).iter().any(
                |r| matches!(&r.body, Body::Revocation(rv) if rv.subject_kind == revoke::OPERATOR),
            )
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
            // Verified under its sponsor's operator key and kept as a link
            // of that key's chain, whatever the key's rights: the walk down
            // from a `last_good` needs it (design v1.4 row 28).
            Body::PendingAdmission(_) => self.any_operator_key(&h.signer),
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
    /// Pending objects, each with its signer's key id and its sender.
    pending: VecDeque<Held>,
    /// Revocations and suspension votes waiting for their signer: never
    /// evicted.
    pending_revocations: BTreeMap<Oid, Waiting>,
    /// The same, by what each waits for, so a new certificate is checked
    /// only against the entries it can resolve.
    waiting_by_key: HashMap<WaitKey, BTreeSet<Oid>>,
    /// How many waiting entries each peer sent, and their bytes.
    waiting_per_peer: HashMap<NodeId, (usize, usize)>,
    /// The subjects of the Endorsements each peer sent whose signature
    /// verified, stored or refused by a rule that reads this set: at most
    /// [`MAX_ENDORSED_SUBJECTS_PER_PEER`] each, newest kept.
    endorsed_by: HashMap<NodeId, VecDeque<Oid>>,
    /// Per peer, drops whose charge waits on an Endorsement's signer: at
    /// most [`MAX_UNVOUCHED_PER_PEER`] each, oldest charged first.
    unvouched: HashMap<NodeId, VecDeque<Unvouched>>,
    /// The NodeCerts that an Endorsement this set never stored vouched for,
    /// oldest first: at most [`MAX_CLEARED_SUBJECTS`], with the same in
    /// `cleared_set` for lookups.
    cleared: VecDeque<Oid>,
    cleared_set: HashSet<Oid>,
    /// The mesh time intake tests read; `None` until the node sets it, and
    /// then no test reads τ (as an unsynced node).
    now: Option<Now>,
    /// Bytes each peer sent that count against its `peer_junk_budget`
    /// and that this set found (row 35 (f)), until the node takes them.
    junk: Vec<(NodeId, u64)>,
    /// Revocations row 35 (d) displaced, deleted from this set, until the
    /// node takes them ([`Self::take_displaced`]).
    displaced: Vec<Oid>,
    /// What the sweep worked out last time, kept in step ([`sweep`]).
    swept: sweep::Cache,
}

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
            pending_revocations: BTreeMap::new(),
            waiting_by_key: HashMap::new(),
            waiting_per_peer: HashMap::new(),
            endorsed_by: HashMap::new(),
            unvouched: HashMap::new(),
            cleared: VecDeque::new(),
            cleared_set: HashSet::new(),
            now: None,
            junk: Vec::new(),
            displaced: Vec::new(),
            swept: sweep::Cache::default(),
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

    /// Revocations and suspension votes waiting here.
    pub fn waiting_len(&self) -> usize {
        self.pending_revocations.len()
    }

    /// Objects held as pending, revocations and suspension votes included.
    pub fn pending_len(&self) -> usize {
        self.pending.len() + self.pending_revocations.len()
    }

    /// Whether `oid` is held as pending (waiting for its signer, its
    /// `last_good` or an anchor), so a store that keeps the waiting objects
    /// on disk drops what the per-peer bounds dropped here (row 35 (f)).
    pub fn is_pending(&self, oid: &Oid) -> bool {
        self.pending_revocations.contains_key(oid)
            || self.pending.iter().any(|h| h.obj.oid() == *oid)
    }

    /// The oids of every object waiting here, as [`Self::is_pending`]
    /// finds them, at once.
    pub fn pending_oids(&self) -> HashSet<Oid> {
        self.pending_revocations
            .keys()
            .copied()
            .chain(self.pending.iter().map(|h| h.obj.oid()))
            .collect()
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
        match self.admit(obj.clone(), from)? {
            Admit::Done(Inserted::Stored { oid, t, .. }) => {
                let (also, retried) = self.retry_after(oid);
                // Row 40 (c): what a peer's Revocation waited for is kept no
                // longer once that one is stored or refused, so the sweep
                // runs again (one refused as above another, (b), leaves
                // nothing behind).
                if retried {
                    self.sweep();
                }
                Ok(Inserted::Stored { oid, t, also })
            }
            Admit::Done(r) => Ok(r),
            Admit::Unresolved(signer, key) => {
                self.hold(obj, signer, key, from)?;
                Ok(Inserted::Pending)
            }
        }
    }

    /// Sets the mesh time and clock state that the intake tests of design
    /// v1.4 row 35 read (§8.2 NodeKeys, §9.1 "A node stores only what is
    /// live at τ"). Until it is set no test reads τ; every test that does
    /// uses the clock state's tolerance, and an unsynced node refuses
    /// nothing as expired (§13.3).
    pub fn set_now(&mut self, tau_ms: u64, clock: ClockState) {
        self.now = Some(Now { tau: tau_ms, clock });
    }

    /// Takes the junk this set found since the last call: for each entry,
    /// a peer and the bytes it sent that count against its
    /// `peer_junk_budget` (§9.4 "Junk budget", design v1.4 row 35 (f)).
    /// Here that is what its own pending overflow dropped that nobody
    /// vouched for: NodeCerts unanchored, signed by no key this set knows as
    /// one that signs NodeCerts, of which the peer sent no Endorsement that
    /// verified, and Endorsements whose signer may not sign one here; a
    /// charge that waits on an Endorsement's signer is made once newer ones
    /// push it out ([`MAX_UNVOUCHED_PER_PEER`]). The node adds the
    /// refusals that [`Error::counts_as_junk`] marks and its own count of
    /// the peer's PeerRecords beyond `peer_record_pace`.
    pub fn take_junk(&mut self) -> Vec<(NodeId, u64)> {
        std::mem::take(&mut self.junk)
    }

    /// Takes the Revocations this set deleted since the last call because
    /// a better one of the same signer and subject displaced them (row 35
    /// (d): "one it displaces is deleted"), so a store that keeps them on
    /// disk deletes them too. An operator's chained ones go only when
    /// nothing kept rests on them (row 40 (c)); the rest stay as links of
    /// its chain (row 23).
    pub fn take_displaced(&mut self) -> Vec<Oid> {
        std::mem::take(&mut self.displaced)
    }

    /// Row 40 (c): deletes every held Revocation by a key other than a root
    /// key that the keep rule frees ([`free_revocations`]), as the keep
    /// plan judges them, so no free one stays held to keep what it names.
    /// Worked out from what changed since the last sweep
    /// ([`Self::sweep_gone`]), so a peer's Revocations cost in step with
    /// what they change, not with all that is held.
    fn sweep(&mut self) {
        #[cfg(any(test, feature = "plan-check"))]
        let whole = self.sweep_reference();
        let gone = self.sweep_gone();
        #[cfg(any(test, feature = "plan-check"))]
        assert_eq!(gone, whole, "the sweep differs from the whole sweep");
        for o in gone {
            self.index.remove_revocation(&o);
            self.displaced.push(o);
        }
    }

    /// Row 40 (d): records, for each held Revocation of operator key `key`
    /// by itself not recorded yet, what this set now sees of its own branch
    /// ([`branch_of`]); whether any was new.
    fn note_branches(&mut self, key: &Kid) -> bool {
        let view = self.view();
        // The set's own index alone, as `view.revocations(key)` lists it,
        // skipping those already recorded before fetching each: this runs
        // on every chained statement a key signs.
        let new: Vec<(Oid, Branch)> = self
            .index
            .revocations
            .get(key)
            .into_iter()
            .flatten()
            .filter(|oid| !self.index.branch.contains_key(oid))
            .filter_map(|oid| view.get(oid))
            .filter(|r| {
                r.header.signer == *key
                    && r.header.chain.is_some()
                    && matches!(&r.body, Body::Revocation(rv) if rv.subject_kind == revoke::OPERATOR)
            })
            .filter_map(|r| branch_of(&view, r).map(|b| (r.oid(), b)))
            .collect();
        let grew = !new.is_empty();
        self.index.branch.extend(new);
        if grew {
            self.index.note_branch(key);
        }
        grew
    }

    /// Row 40 (c): how far down a key's own walk a kept Revocation keeps
    /// links: the largest `max_chain_run` of any held Charter, so that no
    /// Charter in force at any τ has a node fetch a link (row 35 (e)) that
    /// a sweep then deletes.
    fn longest_chain_run(&self) -> u64 {
        self.view()
            .charters()
            .into_iter()
            .filter_map(|s| match &s.body {
                Body::Charter(c) => Some(Params::from_charter(&c.params).max_chain_run),
                _ => None,
            })
            .max()
            .unwrap_or_else(|| Params::default().max_chain_run)
    }

    /// Every `last_good` that a waiting Revocation names: row 40 (c)
    /// deletes none of them.
    fn waiting_last_goods(&self) -> HashSet<Oid> {
        self.waiting_by_key
            .keys()
            .filter_map(|k| match k {
                WaitKey::Link(o) => Some(*o),
                _ => None,
            })
            .collect()
    }

    /// Whether this set wants `s` as a link, the only answers to a
    /// GetObjects stored without the intake rules (row 35 (a)): a NodeCert
    /// a stored Endorsement names; a statement its own key's held chain
    /// statement names as `cprev` (row 23); the `last_good` a waiting
    /// Revocation of its own signer by itself names; or (row 40 (c)) the
    /// `last_good` that a held Revocation of its signer names, signed by a
    /// root key or deciding (row 35 (d)), so what row 40 (c) deleted comes
    /// back when such a one names it.
    fn wanted_as_link(&self, s: &Statement) -> bool {
        let oid = s.oid();
        let signer = s.header.signer;
        let view = self.view();
        if matches!(s.body, Body::NodeCert(_)) && view.anchored(&oid) {
            return true;
        }
        if s.header.chain.is_some()
            && view
                .chain(&signer)
                .iter()
                .any(|x| x.header.chain.and_then(|c| c.cprev) == Some(oid))
        {
            return true;
        }
        if view.revocations(&signer).into_iter().any(|r| {
            matches!(&r.body, Body::Revocation(rv)
                if rv.subject_kind == revoke::OPERATOR && rv.last_good == Some(oid))
                && (view.root_key(&r.header.signer).is_some() || revocation_decides(&view, r))
        }) {
            return true;
        }
        self.waiting_by_key
            .get(&WaitKey::Link(oid))
            .into_iter()
            .flatten()
            .filter_map(|w| self.pending_revocations.get(w))
            .any(|w| self.waiting_signer(w) == Some(signer))
    }

    /// The signer of a waiting entry.
    fn waiting_signer(&self, w: &Waiting) -> Option<Kid> {
        Statement::parse(w.obj.clone(), Some(&self.mesh))
            .ok()
            .map(|s| s.header.signer)
    }

    /// Drops the waiting Revocations of a key by itself whose `last_good`
    /// is `s` while `s` is not that key's: a `last_good` is a statement of
    /// the revoked key (§6.6), so they can never place anything.
    fn drop_mislinked(&mut self, s: &Statement) {
        let Some(ws) = self.waiting_by_key.get(&WaitKey::Link(s.oid())) else {
            return;
        };
        let gone: Vec<Oid> = ws
            .iter()
            .filter(|w| {
                self.pending_revocations
                    .get(w)
                    .is_some_and(|w| self.waiting_signer(w) != Some(s.header.signer))
            })
            .copied()
            .collect();
        for o in gone {
            self.take_waiting(&o);
        }
    }

    /// Remembers the subject of an Endorsement a peer sent (row 35 (f)).
    fn note_endorsement(&mut self, s: &Statement, from: Source) {
        let (Body::Endorsement(e), Some(peer)) = (&s.body, from.peer()) else {
            return;
        };
        let q = self.endorsed_by.entry(peer).or_default();
        q.push_back(e.subject);
        while q.len() > MAX_ENDORSED_SUBJECTS_PER_PEER {
            q.pop_front();
        }
    }

    fn admit(&mut self, obj: SignedObject, from: Source) -> Result<Admit> {
        if self.index.stmts.contains_key(&obj.oid()) {
            return Ok(Admit::Done(Inserted::Duplicate));
        }
        let params = self.params_now();
        let limit = params.max_object_bytes as usize;
        if obj.body().len() > limit {
            return Err(Error::TooLarge {
                len: obj.body().len(),
                limit,
            });
        }
        let s = Statement::parse(obj, Some(&self.mesh))?;
        check_content(&s, &params)?;
        if let Body::PeerRecord(p) = &s.body
            && let Some(old) = self.index.peer_records.get(&s.header.signer)
            && let Some(Body::PeerRecord(o)) = self.get(old).map(|s| &s.body)
            && o.seq >= p.seq
        {
            return Ok(Admit::Done(Inserted::Stale));
        }
        // A key's Revocation of itself that waits for this as its
        // `last_good`, signed by another key, can never place anything.
        self.drop_mislinked(&s);
        match self.view().signer_key(&s, &self.mesh)? {
            // Not noted: anyone can name a made-up signer (row 35 (f)).
            None => Ok(Admit::Unresolved(s.header.signer, WaitKey::of(&s))),
            Some(key) => {
                s.obj.verify(&key)?;
                self.note_endorsement(&s, from);
                let verdict = self.intake(&s, from, &params);
                // A chained Revocation that intake refuses still sits where
                // it sits in its key's chain: a walk down a branch above it
                // goes on through it (row 40 (d)).
                if verdict.is_err() && self.view().root_key(&s.header.signer).is_none() {
                    self.index.note_ghost(&s);
                }
                if let Some((signer, wait)) = verdict? {
                    return Ok(Admit::Unresolved(signer, wait));
                }
                let t = s.obj.object_type();
                let chained = s.header.chain.is_some().then_some(s.header.signer);
                let oid = self.index.add(s);
                let grew = chained.is_some_and(|k| self.note_branches(&k));
                // Row 35 (d): after a Revocation from a peer, or a link that
                // lets one take another's place (row 40 (d)), the
                // Revocations that no longer decide and (row 40 (c)) that
                // nothing kept rests on go. What the node itself or a kit
                // brings is stored as it is.
                if from.peer().is_some() && (t == ObjectType::Revocation || grew) {
                    self.sweep();
                }
                Ok(Admit::Done(Inserted::Stored {
                    oid,
                    t,
                    also: Vec::new(),
                }))
            }
        }
    }

    /// The tolerance of the clock state `clock` (§13.3).
    fn tol(clock: ClockState, p: &Params) -> u64 {
        match clock {
            ClockState::Synced | ClockState::Unsynced => p.cert_skew_tolerance,
            ClockState::Loose { half_width_ms } => {
                p.cert_skew_tolerance.saturating_add(half_width_ms)
            }
        }
    }

    /// The intake rules of design v1.4 row 35 that read the clock or what
    /// this set holds, for a statement whose signature verified. `Ok(None)`
    /// stores it; `Ok(Some(..))` holds it, waiting for that key; an error
    /// refuses it. Such a refusal never counts as junk
    /// ([`Error::counts_as_junk`]): another node, or this one later, may
    /// judge it otherwise.
    ///
    /// What a peer sends of its own accord meets every rule. What this
    /// node asked for by `oid`, and wants as a link
    /// ([`Self::wanted_as_link`]), is stored as a link: no anchor, no keep
    /// rule for Revocations, no standing asked of a PendingAdmission's
    /// signer.
    /// What the node itself or a kit brings meets none of them.
    fn intake(&self, s: &Statement, from: Source, p: &Params) -> Result<Option<(Kid, WaitKey)>> {
        // An answer to a GetObjects is a link only if this set wants it as
        // one; anything else meets every rule, as if sent.
        let sent = match from {
            Source::Peer(_) => true,
            Source::Asked(_) => !self.wanted_as_link(s),
            Source::Local | Source::Kit => false,
        };
        if from.peer().is_none() {
            return Ok(None);
        }
        let view = self.view();
        let signer = s.header.signer;
        // τ and the tolerance, when a test may refuse as expired.
        let expiry = self
            .now
            .filter(|n| n.clock != ClockState::Unsynced)
            .map(|n| (n.tau, Self::tol(n.clock, p)));
        const D: u64 = 86_400_000;
        match &s.body {
            // (a) The anchor: a NodeCert waits until a stored Endorsement
            // names it, keyed by its own oid, which storing such an
            // Endorsement retries. It is stored, and lives, only while
            // anchored, so a fresh key gets no standing from it.
            Body::NodeCert(n) if sent => {
                let oid = s.oid();
                if let Some((tau, tol)) = expiry {
                    let end = n
                        .not_after
                        .min(n.not_before.saturating_add(p.node_cert_max_life))
                        .saturating_add(365 * D);
                    if tau > end.saturating_add(tol) {
                        return Err(Error::Invalid("NodeCert not live (§9.1)"));
                    }
                }
                if !view.anchored(&oid) {
                    let a = Kid(oid.0);
                    return Ok(Some((a, WaitKey::Root(a))));
                }
            }
            // A PendingAdmission has standing only from a key with right 4;
            // until such an OperatorCert is held it waits for one.
            Body::PendingAdmission(pa) if sent => {
                if let Some((tau, tol)) = expiry {
                    let end = pa.expires.min(
                        s.header
                            .hlc_ms()
                            .saturating_add(crate::object::PENDING_ADMISSION_MAX_LIFE),
                    );
                    if tau > end.saturating_add(tol) {
                        return Err(Error::Invalid("PendingAdmission not live (§9.1)"));
                    }
                }
                let sponsor = view.op_certs(&signer).into_iter().any(
                    |c| matches!(&c.body, Body::OperatorCert(o) if o.rights & rights::SPONSOR != 0),
                );
                if !sponsor {
                    return Ok(Some((signer, WaitKey::Root(signer))));
                }
            }
            // (b) NodeKeys (§8.2).
            Body::NodeKeys(k) => self.node_keys_intake(&signer, k, p)?,
            // (d) Revocations by a key other than a root key.
            Body::Revocation(r) if view.root_key(&signer).is_none() => {
                if let Some(lg) = r.last_good {
                    match view.get(&lg) {
                        // So the highest cannot climb on the key's own
                        // Revocations of itself (row 35 (d)), nor, from what
                        // a peer sends of its own accord, a chain of them run
                        // across keys, each kept as the one above it's
                        // `last_good` (row 40 (c)).
                        Some(g)
                            if matches!(&g.body, Body::Revocation(gr)
                                if gr.subject_kind == revoke::OPERATOR
                                    && gr.subject == g.header.signer)
                                && (sent || g.header.signer == signer) =>
                        {
                            return Err(Error::Invalid(
                                "last_good names a Revocation of a key by itself (rows 35 (d), 40 (c))",
                            ));
                        }
                        // A key's Revocation of itself waits for its
                        // `last_good`, which the node fetches as a link.
                        None if r.subject == signer => {
                            return Ok(Some((signer, WaitKey::Link(lg))));
                        }
                        _ => {}
                    }
                }
                if sent && lies_above_another(&view, s) {
                    return Err(Error::Invalid(
                        "a Revocation above another of its key's of the same subject on its own branch (row 40 (b))",
                    ));
                }
                if sent && !revocation_decides(&view, s) {
                    return Err(Error::Invalid(
                        "a Revocation that decides nothing the kept ones do not (row 35 (d))",
                    ));
                }
            }
            _ => {}
        }
        // (e) Nothing above the highest `last_good` of its key's counting
        // root Revocations: it plays no part (row 33 (g)).
        if sent && self.above_root_last_good(s) {
            return Err(Error::Invalid(
                "statement above its key's last_good in a root Revocation (row 35 (e))",
            ));
        }
        Ok(None)
    }

    /// Row 35 (b), the rules that read τ or what is held (§8.2): `not_after`
    /// ≥ τ − `tol` (skipped unsynced), `not_before` ≤ τ +
    /// `node_kem_rotation` + `tol`, a life of at most 2 ×
    /// `node_kem_rotation`, and no held NodeKeys of the node with its epoch,
    /// a `not_before` within `node_kem_rotation`/8 of its own, or an epoch
    /// order unlike the `not_before` order; with `node_keys_max` live ones
    /// held, one whose epoch is below all of them is refused.
    fn node_keys_intake(&self, node: &NodeId, k: &NodeKeys, p: &Params) -> Result<()> {
        let rot = p.node_kem_rotation;
        if let Some(now) = self.now {
            let tol = Self::tol(now.clock, p);
            if now.clock != ClockState::Unsynced && k.not_after < now.tau.saturating_sub(tol) {
                return Err(Error::Invalid("NodeKeys expired (§8.2)"));
            }
            if k.not_before > now.tau.saturating_add(rot).saturating_add(tol) {
                return Err(Error::Invalid("NodeKeys more than a rotation ahead (§8.2)"));
            }
        }
        if k.not_after < k.not_before || k.not_after - k.not_before > rot.saturating_mul(2) {
            return Err(Error::Invalid(
                "NodeKeys life over 2 × node_kem_rotation (§8.2)",
            ));
        }
        let held: Vec<NodeKeys> = self
            .view()
            .list(|l| l.node_keys.get(node))
            .into_iter()
            .filter_map(|s| match &s.body {
                Body::NodeKeys(h) => Some(h.clone()),
                _ => None,
            })
            .collect();
        for h in &held {
            if h.epoch == k.epoch {
                return Err(Error::Invalid("a second NodeKeys of one epoch (§8.2)"));
            }
            if h.not_before.abs_diff(k.not_before) < rot / 8 {
                return Err(Error::Invalid(
                    "NodeKeys within node_kem_rotation/8 of another (§8.2)",
                ));
            }
            if (h.epoch < k.epoch) != (h.not_before < k.not_before) {
                return Err(Error::Invalid(
                    "NodeKeys epochs out of not_before order (§8.2)",
                ));
            }
        }
        let live: Vec<&NodeKeys> = held
            .iter()
            .filter(|h| {
                self.now
                    .is_none_or(|n| n.tau <= h.not_after.saturating_add(p.node_kem_overlap))
            })
            .collect();
        if live.len() as u64 >= p.node_keys_max && live.iter().all(|h| h.epoch > k.epoch) {
            return Err(Error::Invalid(
                "NodeKeys below node_keys_max live ones (§8.2)",
            ));
        }
        Ok(())
    }

    /// Row 35 (e): whether chain statement `s` of an operator key sits above
    /// the highest `last_good` of that key's counting root Revocations.
    /// False while one of them has a `last_good` not held here (its place
    /// is not known).
    fn above_root_last_good(&self, s: &Statement) -> bool {
        let Some(pos) = s.header.chain else {
            return false;
        };
        let view = self.view();
        let key = s.header.signer;
        if view.root_key(&key).is_some()
            || !view
                .revocations(&key)
                .iter()
                .any(|r| view.root_key(&r.header.signer).is_some())
        {
            return false;
        }
        // Which root Revocations count reads no τ (row 33).
        let j = Judge::new(view, self.mesh, u64::MAX, ClockState::Synced);
        let (revs, by_root) = j.deciding(&key);
        if !by_root {
            return false;
        }
        let mut high = 0;
        for r in revs {
            let Body::Revocation(rv) = &r.body else {
                return false;
            };
            match rv.last_good.and_then(|lg| view.get(&lg)) {
                Some(g) if g.header.signer == key => match g.header.chain {
                    Some(c) => high = high.max(c.cseq),
                    None => return false,
                },
                _ => return false,
            }
        }
        pos.cseq > high
    }

    /// Holds an object whose signer is not known yet.
    fn hold(&mut self, obj: SignedObject, signer: Kid, key: WaitKey, from: Source) -> Result<()> {
        let oid = obj.oid();
        let bytes = obj.encode().len();
        if removes_trust(obj.object_type()) {
            // Already waiting: nothing more to hold or to check later, but
            // a new sender is noted, within its bound, so the fetch order's
            // turns by sender (row 35 (e)) count it: a thief that sends an
            // honest Revocation first does not take its turns from the
            // honest peers that send it too.
            if let Some(w) = self.pending_revocations.get(&oid) {
                if w.senders.iter().any(|s| s.same_sender(&from)) {
                    return Ok(());
                }
                if let Some(peer) = from.peer()
                    && !self.charge_waiting(peer, bytes)
                {
                    return Ok(());
                }
                if let Some(w) = self.pending_revocations.get_mut(&oid) {
                    w.senders.push(from);
                }
                return Ok(());
            }
            if let Some(peer) = from.peer()
                && !self.charge_waiting(peer, bytes)
            {
                return Err(Error::Invalid(
                    "peer is past its bound of waiting revocations",
                ));
            }
            self.index.note_wait(&key);
            self.waiting_by_key.entry(key).or_default().insert(oid);
            self.pending_revocations.insert(
                oid,
                Waiting {
                    obj,
                    key,
                    senders: vec![from],
                    bytes,
                },
            );
            return Ok(());
        }
        // A plain loop: this runs on every object held, over every peer's
        // entries.
        for h in &self.pending {
            if h.obj.oid() == oid {
                return Ok(());
            }
        }
        let endorses = (obj.object_type() == ObjectType::Endorsement)
            .then(|| Statement::parse(obj.clone(), Some(&self.mesh)).ok())
            .flatten()
            .and_then(|e| match &e.body {
                Body::Endorsement(en) => Some((en.subject, e.header.signer)),
                _ => None,
            });
        self.pending.push_back(Held {
            signer,
            endorses,
            obj,
            from,
            bytes,
        });
        // Row 35 (f): per sending peer, its own oldest first; what came
        // from no peer is bounded as one.
        let peer = from.peer();
        let (mut count, mut total, mut oldest) = self.pending_of(peer);
        loop {
            let over = match peer {
                Some(_) => count > MAX_PENDING_PER_PEER || total > MAX_PENDING_BYTES_PER_PEER,
                None => count > MAX_PENDING,
            };
            match oldest {
                Some(i) if over => {
                    // `drop_pending` removes entry `i`, the sender's oldest,
                    // and nothing else of `pending`: the sender's next one
                    // is the first of its entries from `i` on.
                    let bytes = self.pending[i].bytes;
                    self.drop_pending(i);
                    count -= 1;
                    total -= bytes;
                    oldest = self
                        .pending
                        .iter()
                        .skip(i)
                        .position(|h| h.from.peer() == peer)
                        .map(|p| p + i);
                }
                _ => break,
            }
        }
        Ok(())
    }

    /// How many pending entries came from `peer` (`None`: from no peer),
    /// their bytes, and the index of the oldest. One plain pass: this runs
    /// on every object held, over every peer's entries.
    fn pending_of(&self, peer: Option<NodeId>) -> (usize, usize, Option<usize>) {
        let (mut count, mut total, mut oldest) = (0, 0, None);
        for (i, h) in self.pending.iter().enumerate() {
            if h.from.peer() == peer {
                count += 1;
                total += h.bytes;
                oldest.get_or_insert(i);
            }
        }
        (count, total, oldest)
    }

    /// The signers of the pending Endorsements that name NodeCert `cert`,
    /// whoever sent them.
    fn waiting_endorsers<'a>(&'a self, cert: &'a Oid) -> impl Iterator<Item = Kid> + 'a {
        self.pending
            .iter()
            .filter_map(move |p| p.endorses.filter(|(c, _)| c == cert).map(|(_, k)| k))
    }

    /// Drops the pending entry at `i`, which its sender's own overflow
    /// pushed out, and counts it against that sender as row 35 (f) says.
    ///
    /// - A NodeCert that no stored Endorsement names, signed by no key this
    ///   set knows as one that signs NodeCerts, and of which the sender
    ///   sent no Endorsement that verified, is junk: an honest peer sends an
    ///   Endorsement before the NodeCert it anchors, and forwards only chain
    ///   links signed by keys the node knows. If Endorsements of it wait
    ///   for their signers, or some peer's overflow dropped them so, the
    ///   charge waits on those signers ([`Unvouched`]), whoever sent each.
    /// - An Endorsement still waiting never verified, as its signer may not
    ///   sign one here (yet): its charge waits on that signer too.
    ///
    /// A charge that waits is made once [`MAX_UNVOUCHED_PER_PEER`] newer
    /// ones of the same peer push it out, unless its signer, or for a
    /// NodeCert any of those signers the set still holds or remembers, may
    /// sign Endorsements by then, or, for a NodeCert, a stored Endorsement
    /// names it by then: an honest Endorsement that outran its endorser's
    /// OperatorCert costs its sender nothing, and one under a made-up key,
    /// or a key that may not endorse, is charged.
    fn drop_pending(&mut self, i: usize) {
        let Some(h) = self.pending.remove(i) else {
            return;
        };
        let Some(peer) = h.from.peer() else { return };
        let Ok(s) = Statement::parse(h.obj, Some(&self.mesh)) else {
            return;
        };
        let bytes = h.bytes as u64;
        let oid = s.oid();
        let signer = s.header.signer;
        let view = self.view();
        let wait = match &s.body {
            Body::Endorsement(en) if !view.can_endorse(&signer) => Unvouched {
                endorsement: Some((signer, s.obj.clone())),
                subject: en.subject,
                bytes,
            },
            Body::NodeCert(_)
                if !view.anchored(&oid)
                    && !view.knows_cert_signer(&signer)
                    && !self
                        .endorsed_by
                        .get(&peer)
                        .is_some_and(|q| q.contains(&oid)) =>
            {
                let endorsed = self.waiting_endorsers(&oid).next().is_some()
                    || self.unvouched.values().any(|q| {
                        q.iter()
                            .any(|u| u.subject == oid && u.endorsement.is_some())
                    })
                    || self.cleared_set.contains(&oid);
                if !endorsed {
                    self.junk.push((peer, bytes));
                    return;
                }
                Unvouched {
                    endorsement: None,
                    subject: oid,
                    bytes,
                }
            }
            _ => return,
        };
        self.unvouched.entry(peer).or_default().push_back(wait);
        self.settle_unvouched(peer);
    }

    /// Keeps `peer`'s newest [`MAX_UNVOUCHED_PER_PEER`] waiting charges and
    /// makes those pushed out that no Endorsement they wait on vouches for
    /// yet; the NodeCert of an Endorsement forgiven is remembered as
    /// cleared.
    fn settle_unvouched(&mut self, peer: NodeId) {
        let Some(q) = self.unvouched.get_mut(&peer) else {
            return;
        };
        let over = q.len().saturating_sub(MAX_UNVOUCHED_PER_PEER);
        let out: Vec<Unvouched> = q.drain(..over).collect();
        let roots = self.view().root_kids();
        for u in out {
            let forgiven = match &u.endorsement {
                Some((k, obj)) => self.vouches(&roots, k, obj),
                None => {
                    self.view().anchored(&u.subject)
                        || self.cleared_set.contains(&u.subject)
                        || self.held_endorsement_vouches(&roots, &u.subject)
                }
            };
            if !forgiven {
                self.junk.push((peer, u.bytes));
            } else if u.endorsement.is_some() {
                self.clear(u.subject);
            }
        }
    }

    /// Whether `obj`, an Endorsement that waited for its signer `k`, now
    /// vouches for its NodeCert: `k` may sign Endorsements (a root key, as
    /// `roots` lists, or a certified operator key) and the signature
    /// verifies under it.
    fn vouches(&self, roots: &[Kid], k: &Kid, obj: &SignedObject) -> bool {
        let view = self.view();
        if !roots.contains(k) && view.certified_operator_key(k).is_none() {
            return false;
        }
        let Ok(s) = Statement::parse(obj.clone(), Some(&self.mesh)) else {
            return false;
        };
        matches!(view.signer_key(&s, &self.mesh), Ok(Some(pk)) if s.obj.verify(&pk).is_ok())
    }

    /// Whether an Endorsement of NodeCert `cert` among any peer's waiting
    /// charges vouches for it now. One whose signer may endorse but whose
    /// signature fails is a forgery: it is charged to its sender at once
    /// and taken out, so each is checked once. One that vouches clears
    /// `cert`.
    fn held_endorsement_vouches(&mut self, roots: &[Kid], cert: &Oid) -> bool {
        loop {
            let view = self.view();
            let may = |k: &Kid| roots.contains(k) || view.certified_operator_key(k).is_some();
            let found = self.unvouched.iter().find_map(|(p, q)| {
                q.iter()
                    .enumerate()
                    .find_map(|(i, u)| match &u.endorsement {
                        Some((k, _)) if u.subject == *cert && may(k) => Some((*p, i)),
                        _ => None,
                    })
            });
            let Some((p, i)) = found else { return false };
            let Some(Unvouched {
                endorsement: Some((k, obj)),
                bytes,
                ..
            }) = self.unvouched.get(&p).and_then(|q| q.get(i)).cloned()
            else {
                return false;
            };
            if self.vouches(roots, &k, &obj) {
                self.clear(*cert);
                return true;
            }
            if let Some(q) = self.unvouched.get_mut(&p) {
                q.remove(i);
            }
            self.junk.push((p, bytes));
        }
    }

    /// Remembers that an Endorsement this set never stored vouched for
    /// NodeCert `cert` ([`MAX_CLEARED_SUBJECTS`]).
    fn clear(&mut self, cert: Oid) {
        if !self.cleared_set.insert(cert) {
            return;
        }
        self.cleared.push_back(cert);
        while self.cleared.len() > MAX_CLEARED_SUBJECTS {
            if let Some(o) = self.cleared.pop_front() {
                self.cleared_set.remove(&o);
            }
        }
    }

    /// Takes over what `old` remembered of what each peer sent (row 35
    /// (f)): the subjects of the Endorsements that verified, the charges
    /// that wait on an Endorsement's signer, and the NodeCerts that an
    /// Endorsement it never stored vouched for, ahead of what this set noted
    /// itself, within the same bounds. The node calls it when the pruner
    /// builds its set again from the store, so a prune forgives no peer's
    /// waiting charges. A restart forgets them, as it forgets the junk
    /// counts.
    pub fn carry_peer_notes(&mut self, old: &mut TrustSet) {
        for (peer, mut q) in old.endorsed_by.drain() {
            q.extend(self.endorsed_by.remove(&peer).unwrap_or_default());
            while q.len() > MAX_ENDORSED_SUBJECTS_PER_PEER {
                q.pop_front();
            }
            self.endorsed_by.insert(peer, q);
        }
        let mine = std::mem::take(&mut self.cleared);
        self.cleared_set.clear();
        for o in std::mem::take(&mut old.cleared).into_iter().chain(mine) {
            self.clear(o);
        }
        // Every queue first, so a charge that comes due sees all of them.
        let peers: Vec<NodeId> = old.unvouched.keys().copied().collect();
        for (peer, mut q) in old.unvouched.drain() {
            q.extend(self.unvouched.remove(&peer).unwrap_or_default());
            self.unvouched.insert(peer, q);
        }
        for peer in peers {
            self.settle_unvouched(peer);
        }
    }

    /// Counts one more waiting revocation or vote of `bytes` against
    /// `peer`, unless that takes it past its bound (§6.6, row 35 (f)).
    fn charge_waiting(&mut self, peer: NodeId, bytes: usize) -> bool {
        let (n, b) = self.waiting_per_peer.get(&peer).copied().unwrap_or((0, 0));
        if n >= MAX_PENDING_REVOCATIONS_PER_PEER
            || b.saturating_add(bytes) > MAX_PENDING_REVOCATION_BYTES_PER_PEER
        {
            return false;
        }
        self.waiting_per_peer.insert(peer, (n + 1, b + bytes));
        true
    }

    /// Who sent the waiting revocation or vote `oid`, first sender first;
    /// empty when nothing by that `oid` waits. A store that keeps the
    /// waiting objects on disk keeps every sender, so a restart counts the
    /// same turns (row 35 (e)) and bounds (row 35 (f)).
    pub fn waiting_senders(&self, oid: &Oid) -> Vec<Source> {
        self.pending_revocations
            .get(oid)
            .map(|w| w.senders.clone())
            .unwrap_or_default()
    }

    /// Takes a waiting revocation or vote out of the waiting store, with its
    /// index entries and its senders' counts.
    fn take_waiting(&mut self, oid: &Oid) -> Option<Waiting> {
        let w = self.pending_revocations.remove(oid)?;
        self.index.note_wait(&w.key);
        if let Some(set) = self.waiting_by_key.get_mut(&w.key) {
            set.remove(oid);
            if set.is_empty() {
                self.waiting_by_key.remove(&w.key);
            }
        }
        for s in &w.senders {
            if let Some(peer) = s.peer()
                && let Some((n, b)) = self.waiting_per_peer.get_mut(&peer)
            {
                *n = n.saturating_sub(1);
                *b = b.saturating_sub(w.bytes);
                if *n == 0 {
                    self.waiting_per_peer.remove(&peer);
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
            if let Some(peer) = s.peer() {
                let e = self.waiting_per_peer.entry(peer).or_default();
                e.0 += 1;
                e.1 += w.bytes;
            }
        }
        self.index.note_wait(&w.key);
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
    /// An Endorsement that anchors a held NodeCert (row 35 (a)) also checks
    /// again what waits for that NodeCert's node and operator key. Returns
    /// what it stored, and whether it tried again a peer's Revocation that
    /// waited for a link, for row 40 (c)'s sweep.
    fn retry_after(&mut self, first: Oid) -> (Vec<Oid>, bool) {
        let mut unlocked = Vec::new();
        // Whether a peer's Revocation that waited for a link was tried
        // again: row 40 (c) then sweeps again.
        let mut retried = false;
        let mut queue = VecDeque::from([first]);
        let mut anchored: HashSet<Oid> = HashSet::new();
        while let Some(oid) = queue.pop_front() {
            let Some(s) = self.index.stmts.get(&oid).cloned() else {
                continue;
            };
            if let Body::Endorsement(e) = &s.body
                && self.index.stmts.contains_key(&e.subject)
                && anchored.insert(e.subject)
            {
                queue.push_back(e.subject);
            }
            let r = Resolves::of(&s);
            for w_oid in self.waiting_for(&r) {
                let Some(w) = self.take_waiting(&w_oid) else {
                    continue;
                };
                // The node itself or a kit, if either sent it, so a thief
                // that sent it first does not put it through the intake
                // rules that a later own copy is exempt from.
                let from = w
                    .senders
                    .iter()
                    .find(|s| s.peer().is_none())
                    .or(w.senders.first())
                    .copied()
                    .unwrap_or(Source::Local);
                if matches!(w.key, WaitKey::Link(_)) && from.peer().is_some() {
                    retried = true;
                }
                match self.admit(w.obj.clone(), from) {
                    Ok(Admit::Done(Inserted::Stored { oid, .. })) => {
                        unlocked.push(oid);
                        queue.push_back(oid);
                    }
                    Ok(Admit::Unresolved(_, key)) => {
                        // It may wait for something else now (a key's own
                        // Revocation, for its `last_good`).
                        let mut w = w;
                        w.key = key;
                        self.put_back(w);
                    }
                    // Duplicates and objects that turned out invalid go.
                    Ok(Admit::Done(_)) | Err(_) => {}
                }
            }
            let names_signer = |k: &Kid| match &r {
                Resolves::All => true,
                Resolves::Some { signers, .. } => signers.contains(k),
            };
            if !self.pending.iter().any(|h| names_signer(&h.signer)) {
                continue;
            }
            let (try_now, keep): (VecDeque<_>, VecDeque<_>) = std::mem::take(&mut self.pending)
                .into_iter()
                .partition(|h| names_signer(&h.signer));
            self.pending = keep;
            for h in try_now {
                match self.admit(h.obj.clone(), h.from) {
                    Ok(Admit::Done(Inserted::Stored { oid, .. })) => {
                        unlocked.push(oid);
                        queue.push_back(oid);
                    }
                    Ok(Admit::Unresolved(signer, _)) => {
                        self.pending.push_back(Held { signer, ..h });
                    }
                    Ok(Admit::Done(_)) | Err(_) => {}
                }
            }
        }
        (unlocked, retried)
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

    /// Every stored object in the order this set stored it, the genesis
    /// Charter first. Each object's signer was known from those before it
    /// (an object stored late, when its signer arrived, comes after that
    /// signer), so a new set that inserts them in this order stores each
    /// at once. A node writes its local log (§9.2) in this order: a peer
    /// that pulls it in log order, or the node that reloads it, then never
    /// meets an object before what it rests on, such as a root key's
    /// Revocation of an operator before the Charter that names that key,
    /// which would be refused outright rather than held as pending.
    pub fn stored_objects(&self) -> Vec<&SignedObject> {
        self.index
            .order
            .iter()
            .filter_map(|o| self.index.stmts.get(o))
            .map(|s| &s.obj)
            .collect()
    }

    /// The parameters of the newest Charter held (row 35's intake bounds
    /// and paces read them).
    pub fn params(&self) -> Params {
        self.params_now()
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

    /// Row 40 (a): the signer and subject of held Revocation `oid` when a
    /// key other than a root key signed it, the group a node paces when it
    /// sends such Revocations on.
    pub fn paced_revocation(&self, oid: &Oid) -> Option<(Kid, Kid)> {
        let s = self.index.stmts.get(oid)?;
        let Body::Revocation(r) = &s.body else {
            return None;
        };
        if self.view().root_key(&s.header.signer).is_some() {
            return None;
        }
        Some((s.header.signer, r.subject))
    }

    /// Row 40 (a): of the held Revocations that `signer`, a key other than
    /// a root key, signed of `subject`, those that decide (row 35 (d)), in
    /// `oid` order: what a node sends on once the pace holds the rest back.
    pub fn deciding_revocations(&self, signer: &Kid, subject: &Kid) -> Vec<Oid> {
        let (mut all, open) = self.deciding_and_open(signer, subject);
        all.extend(open);
        all.sort();
        all
    }

    /// Row 40 (a, d): [`Self::deciding_revocations`], split into those a
    /// node sends a peer at each turn of the group, at most five, and those
    /// that are open (an operator key's Revocations of itself whose place
    /// or join is not known yet), which are not bounded in number and go to
    /// each peer once; each in `oid` order.
    pub fn deciding_and_open(&self, signer: &Kid, subject: &Kid) -> (Vec<Oid>, Vec<Oid>) {
        let view = self.view();
        if view.root_key(signer).is_some() {
            return (Vec::new(), Vec::new());
        }
        let mut groups: BTreeMap<u64, Vec<&Statement>> = BTreeMap::new();
        for x in view.revocations(subject) {
            if x.header.signer == *signer
                && let Body::Revocation(r) = &x.body
            {
                groups.entry(r.subject_kind).or_default().push(x);
            }
        }
        let mut each: Vec<Oid> = Vec::new();
        let mut open: Vec<Oid> = Vec::new();
        for g in groups.values() {
            let (keep, o) = deciding_and_open(&view, g);
            each.extend(keep.difference(&o));
            open.extend(o);
        }
        each.sort();
        open.sort();
        (each, open)
    }

    /// Row 40 (e): whether held Revocation `oid`, by `signer` of `subject`,
    /// decides now and is placed (kept, not open, row 40 (d)).
    pub fn decides_placed(&self, signer: &Kid, subject: &Kid, oid: &Oid) -> bool {
        self.deciding_and_open(signer, subject).0.contains(oid)
    }

    /// Whether `rev` is an operator key's Revocation of itself, by a key
    /// other than a root key: the kind a node keeps aside when its own
    /// operator's tool signed it (row 40 (e)), so it is never lost.
    pub fn is_own_revocation_kind(&self, rev: &SignedObject) -> bool {
        let Ok(s) = Statement::parse(rev.clone(), Some(&self.mesh)) else {
            return false;
        };
        matches!(&s.body, Body::Revocation(r)
            if r.subject_kind == revoke::OPERATOR && r.subject == s.header.signer)
            && self.view().root_key(&s.header.signer).is_none()
    }

    /// Row 40 (e): whether `rev`, an operator key's Revocation of itself
    /// that its own tool signed and that this set does not hold now (a
    /// sweep deleted it, row 40 (c); one that waits counts as not held),
    /// would be stored from a peer and decide now, placed: its signature
    /// verifies, its `last_good` is held and is no key's Revocation of
    /// itself, it lies above no other of the key's on its branch (b), row
    /// 35 (d) keeps it among the key's Revocations of itself and it is not
    /// open (d), and it sits below the highest `last_good` of the root's
    /// Revocations of the key. `last_good`, the tool's own statement that
    /// `rev` names, is taken as held when this set no longer holds it (the
    /// tool stores it again with `rev`). False while the root's
    /// Revocations of the key decide which of its statements count (row
    /// 33): the key's own then play no part, and need not go again.
    ///
    /// One that would be kept only as open is not: it is open when its own
    /// walk, or the lowest one's, stops at a link this set does not hold,
    /// which a prune that dropped those links makes so (they come back as
    /// links it fetches, and cut it again), not a later Revocation. It
    /// reads only what this set holds, as a peer's intake does, so what it
    /// says matches what a sweep makes of `rev` once stored: one placed
    /// here is not freed by the next sweep unless a later Revocation
    /// changes what is kept.
    pub fn would_decide_again(&self, rev: &SignedObject, last_good: Option<&SignedObject>) -> bool {
        let oid = rev.oid();
        if self.contains(&oid) {
            return false;
        }
        if rev.body().len() > self.params_now().max_object_bytes as usize {
            return false;
        }
        let Ok(s) = Statement::parse(rev.clone(), Some(&self.mesh)) else {
            return false;
        };
        let Body::Revocation(r) = &s.body else {
            return false;
        };
        let key = s.header.signer;
        if r.subject_kind != revoke::OPERATOR || r.subject != key {
            return false;
        }
        let base = self.view();
        if base.root_key(&key).is_some() {
            return false;
        }
        // The tool's own statement that `rev` names, when this set no
        // longer holds it: verified under the key, as intake would.
        let mut extra = Index::default();
        if let (Some(lg), Some(g)) = (r.last_good, last_good)
            && g.oid() == lg
            && !self.contains(&lg)
            && let Ok(gs) = Statement::parse(g.clone(), Some(&self.mesh))
            && gs.header.signer == key
            && let Ok(Some(k)) = base.signer_key(&gs, &self.mesh)
            && gs.obj.verify(&k).is_ok()
        {
            extra.add(gs);
        }
        let view = View {
            layers: [Some(&self.index), Some(&extra)],
        };
        match view.signer_key(&s, &self.mesh) {
            Ok(Some(k)) if s.obj.verify(&k).is_ok() => {}
            _ => return false,
        }
        if let Some(lg) = r.last_good {
            match view.get(&lg) {
                // A peer would hold it waiting for its `last_good`.
                None => return false,
                Some(g)
                    if matches!(&g.body, Body::Revocation(gr)
                        if gr.subject_kind == revoke::OPERATOR && gr.subject == g.header.signer) =>
                {
                    return false;
                }
                Some(_) => {}
            }
        }
        if lies_above_another(&view, &s) || !revocation_placed(&view, &s) {
            return false;
        }
        if self.above_root_last_good(&s) {
            return false;
        }
        if view
            .revocations(&key)
            .iter()
            .any(|x| view.root_key(&x.header.signer).is_some())
        {
            let j = Judge::new(view, self.mesh, u64::MAX, ClockState::Synced);
            if j.deciding(&key).1 {
                return false;
            }
        }
        true
    }

    /// The `oid` of the newest PeerRecord of `node`.
    pub fn peer_record_oid(&self, node: &NodeId) -> Option<Oid> {
        self.index.peer_records.get(node).copied()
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

    /// Kit key 9 (§6.7, design v1.4 row 33 (c)): the subjects whose
    /// Revocations the kit's key 7 left out. Until its first trust sync
    /// the joiner holds back every node named here and takes every
    /// statement of an operator key named here as undecided. A kit's
    /// [`crate::kit::JoinKit::trust_set`] calls it.
    pub fn hold_withheld(&mut self, subjects: &[Kid]) {
        self.index.withheld.extend(subjects.iter().copied());
    }

    /// Ends key 9's hold, once the first trust sync has brought what the
    /// kit left out.
    pub fn end_withheld(&mut self) {
        self.index.withheld.clear();
    }

    /// The subjects held back under a kit's key 9, sorted.
    pub fn withheld(&self) -> Vec<Kid> {
        self.index.withheld.iter().copied().collect()
    }

    /// Kit keys 7 and 9 for a kit that carries nothing else of the subjects
    /// revoked here: [`Self::revocation_set_for`] with nothing carried,
    /// which never fails (nothing it holds is required).
    pub fn revocation_set(&self) -> RevocationSet {
        self.revocation_set_carrying(&[])
            .expect("with nothing carried, every group can be left out")
    }

    /// [`Self::revocation_set_carrying`] for a kit whose other keys carry
    /// `carried`, by oid. Only the objects held here are known: an oid of
    /// one not held (a NodeCert the maker has not stored, its endorsements)
    /// adds nothing to what the kit relies on, nor to where its runs start.
    /// A kit's maker should call [`Self::revocation_set_carrying`] with the
    /// objects themselves, as [`crate::kit::JoinKit::fill_revocations`]
    /// does.
    pub fn revocation_set_for(&self, carried: &[Oid]) -> Result<RevocationSet> {
        let view = self.view();
        let held: Vec<&Statement> = carried.iter().filter_map(|o| view.get(o)).collect();
        self.revocation_set_of(&held)
    }

    /// Kit keys 7 and 9 for a kit whose other keys carry `carried`, held
    /// here or not (design v1.4 row 33 (c), as mended by the smaller
    /// findings of the look at pull request #25): what the kit relies on,
    /// and where each run starts, is read from the objects the kit carries,
    /// not from what the maker holds. An object that does not parse as a
    /// statement of this mesh is skipped.
    pub fn revocation_set_carrying(&self, carried: &[SignedObject]) -> Result<RevocationSet> {
        let view = self.view();
        let parsed: Vec<Statement> = carried
            .iter()
            .filter(|o| view.get(&o.oid()).is_none())
            .filter_map(|o| Statement::parse(o.clone(), Some(&self.mesh)).ok())
            .collect();
        let stmts: Vec<&Statement> = carried
            .iter()
            .filter_map(|o| view.get(&o.oid()))
            .chain(parsed.iter())
            .collect();
        self.revocation_set_of(&stmts)
    }

    /// Kit keys 7 and 9 (§6.7): every stored node Revocation, each operator
    /// key's Revocations that decide, and every SuspensionVote and
    /// SuspensionLift, each one not signed by the root preceded by the
    /// NodeCert or OperatorCert that names its signer, so the joiner can
    /// check every one at once. An operator's revocation of a node brings
    /// every NodeCert of the node that operator signed, with the
    /// endorsements that let the joiner see whether a quorum vouched for it
    /// and their endorsers' OperatorCerts, so the joiner judges it as the
    /// rest of the mesh does (§6.8). `carried` is the oids of the kit's
    /// other keys.
    ///
    /// An operator key's Revocations travel only when they decide (§6.8:
    /// the root's when one counts, else every one of the key's own; design
    /// v1.4 row 33 (c)), and none that the root's walks exclude (row 33
    /// (g)). Each comes after that key's OperatorCerts and its chain run,
    /// from its `last_good` down, in `cseq` order, along links signed by
    /// that key only (rows 23 and 26 (d)), and only down to the lowest
    /// statement of the key that the kit carries elsewhere (`carried`) or
    /// here; a key the kit carries nothing else of gets no run (row 27
    /// (g)). A node Revocation on a run brings a NodeCert of its node by
    /// that key ahead of the run, so the link verifies even when its own
    /// group is left out.
    ///
    /// Key 7 is grouped by subject: one key's or node's Revocations, votes
    /// and lifts, with their resolvers and runs. It holds at most
    /// [`KIT_REVOCATIONS_MAX_BYTES`]: past that whole groups are left out,
    /// largest first, never one that the kit's own NodeCert, its
    /// endorsements or a contact's provenance relies on, and key 9 names
    /// each subject left out. Required are the nodes of the NodeCerts in
    /// `carried` and the signer of every statement there that the root did
    /// not sign; then, until nothing more is added, the signer of every
    /// statement in a required group that the root did not sign (a vote's,
    /// an operator's node Revocation's, and the endorsers of that
    /// operator's NodeCerts): whether those count decides how the joiner
    /// judges the required subject. The bound covers key 7 as encoded, its
    /// array's own head included. Fails with [`Error::KitTooLarge`], naming
    /// the largest, when the required groups alone pass the bound.
    fn revocation_set_of(&self, carried: &[&Statement]) -> Result<RevocationSet> {
        let view = self.view();
        // Which of an operator key's Revocations decide reads no τ: the
        // whole held Charter chain.
        let j = Judge::new(view, self.mesh, u64::MAX, ClockState::Synced);
        enum Item<'x> {
            Obj(&'x Statement),
            Run(usize),
        }
        // Each item with its group's subject.
        let mut items: Vec<(Kid, Item<'_>)> = Vec::new();
        // Each run: the revoked key and its `last_good`.
        let mut runs: Vec<(Kid, Oid)> = Vec::new();
        // What the kit carries of each operator key, worked out once per
        // key: each of its Revocations asks.
        let mut carried_of: HashMap<Kid, HashSet<Oid>> = HashMap::new();
        // By node, the NodeCerts whose renewal part its group holds, with
        // all below them ([`View::renewal_part_beyond`]).
        let mut walked_of: HashMap<Kid, HashSet<Oid>> = HashMap::new();
        for oid in &self.index.order {
            let Some(s) = self.index.stmts.get(oid) else {
                continue;
            };
            let s: &Statement = s;
            let signer = s.header.signer;
            let subject = match &s.body {
                Body::Revocation(r) => {
                    if r.subject_kind == revoke::OPERATOR
                        && !carried_of
                            .entry(r.subject)
                            .or_insert_with(|| {
                                j.carried(&r.subject).iter().map(|d| d.oid()).collect()
                            })
                            .contains(oid)
                    {
                        continue;
                    }
                    if j.released_by_root(s) {
                        continue;
                    }
                    r.subject
                }
                Body::SuspensionVote(v) => v.subject,
                Body::SuspensionLift(l) => l.subject,
                _ => continue,
            };
            let op_cert = || view.op_certs(&signer).into_iter().next();
            let resolvers: Vec<&Statement> = match &s.body {
                _ if view.root_key(&signer).is_some() => Vec::new(),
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
                    // A renewal part that the node's group holds already
                    // adds nothing to it: each group is kept or left out
                    // whole, and holds each object once.
                    let walked = walked_of.entry(r.subject).or_default();
                    for c in view
                        .node_certs(&r.subject)
                        .into_iter()
                        .filter(|c| c.header.signer == signer)
                    {
                        v.push(c);
                        v.extend(view.endorsements_with_signers(&c.oid()));
                        v.extend(view.renewal_part_beyond(c, walked));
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
                _ => Vec::new(),
            };
            items.extend(resolvers.into_iter().map(|r| (subject, Item::Obj(r))));
            if let Body::Revocation(r) = &s.body
                && r.subject_kind == revoke::OPERATOR
                && let Some(lg) = r.last_good
            {
                items.extend(
                    view.op_certs(&r.subject)
                        .into_iter()
                        .map(|c| (subject, Item::Obj(c))),
                );
                items.push((subject, Item::Run(runs.len())));
                runs.push((r.subject, lg));
            }
            items.push((subject, Item::Obj(s)));
        }
        // What the kit's own provenance relies on (row 33 (c)): the nodes
        // of the NodeCerts it carries and the signers of what it carries,
        // then, closed, the signers of what a required group holds.
        let mut required: BTreeSet<Kid> = BTreeSet::new();
        for s in carried {
            if let Body::NodeCert(n) = &s.body {
                required.insert(n.node_id());
            }
            if view.root_key(&s.header.signer).is_none() {
                required.insert(s.header.signer);
            }
        }
        loop {
            let more: Vec<Kid> = items
                .iter()
                .filter(|(k, _)| required.contains(k))
                .filter_map(|(_, i)| match i {
                    Item::Obj(s) => Some(s.header.signer),
                    Item::Run(_) => None,
                })
                .filter(|k| !required.contains(k) && view.root_key(k).is_none())
                .collect();
            if more.is_empty() {
                break;
            }
            required.extend(more);
        }
        let size = |s: &Statement| crate::cbor::encode(&s.obj.embed()).len();
        let mut left_out: BTreeSet<Kid> = BTreeSet::new();
        let run_objs = loop {
            // The lowest statement of each key that the kit carries
            // elsewhere or in the groups it keeps, apart from the runs.
            let base: Vec<&Statement> = items
                .iter()
                .filter(|(k, _)| !left_out.contains(k))
                .filter_map(|(_, i)| match i {
                    Item::Obj(s) => Some(*s),
                    Item::Run(_) => None,
                })
                .collect();
            let mut low: HashMap<Kid, u64> = HashMap::new();
            for s in base.iter().chain(carried.iter()).copied() {
                if let Some(p) = s.header.chain
                    && view.root_key(&s.header.signer).is_none()
                {
                    let l = low.entry(s.header.signer).or_insert(p.cseq);
                    *l = (*l).min(p.cseq);
                }
            }
            // Nothing the kit carries elsewhere travels again in a run.
            let in_base: HashSet<Oid> =
                base.iter().chain(carried.iter()).map(|s| s.oid()).collect();
            // A node Revocation on a run verifies only under a NodeCert
            // of its node signed by the run's key, so that NodeCert
            // travels with the run, ahead of it, whether or not the
            // Revocation's own group does.
            let run_objs: Vec<Vec<&Statement>> = runs
                .iter()
                .map(|(key, lg)| match low.get(key) {
                    None => Vec::new(),
                    Some(l) => {
                        let run = chain_run(&view, key, lg, *l);
                        let resolvers: Vec<&Statement> = run
                            .iter()
                            .filter_map(|s| match &s.body {
                                Body::Revocation(r)
                                    if r.subject_kind == revoke::NODE && r.subject != *key =>
                                {
                                    view.node_certs(&r.subject)
                                        .into_iter()
                                        .find(|c| c.header.signer == *key)
                                }
                                _ => None,
                            })
                            .collect();
                        resolvers
                            .into_iter()
                            .chain(run)
                            .filter(|s| !in_base.contains(&s.oid()))
                            .collect()
                    }
                })
                .collect();
            // Each kept group's objects, and all of them together.
            let mut groups: BTreeMap<Kid, HashMap<Oid, usize>> = BTreeMap::new();
            let mut all: HashMap<Oid, usize> = HashMap::new();
            for (k, i) in &items {
                if left_out.contains(k) {
                    continue;
                }
                let objs: Vec<&Statement> = match i {
                    Item::Obj(s) => vec![*s],
                    Item::Run(r) => run_objs[*r].clone(),
                };
                let g = groups.entry(*k).or_default();
                for s in objs {
                    let n = *all.entry(s.oid()).or_insert_with(|| size(s));
                    g.insert(s.oid(), n);
                }
            }
            // Key 7 as encoded: its items and its array's own head.
            let total: usize =
                all.values().sum::<usize>() + crate::cbor::head_len(all.len() as u64);
            if total <= KIT_REVOCATIONS_MAX_BYTES {
                break run_objs;
            }
            let bytes = |k: &Kid| groups.get(k).map_or(0, |g| g.values().sum::<usize>());
            let largest = |req: bool| {
                groups
                    .keys()
                    .filter(|k| required.contains(*k) == req)
                    .max_by_key(|k| (bytes(k), std::cmp::Reverse(**k)))
                    .copied()
            };
            match largest(false) {
                Some(k) => {
                    left_out.insert(k);
                }
                None => {
                    return Err(Error::KitTooLarge {
                        subject: largest(true).unwrap_or_default(),
                        len: total,
                        limit: KIT_REVOCATIONS_MAX_BYTES,
                    });
                }
            }
        };
        let mut objects: Vec<SignedObject> = Vec::new();
        let mut seen: HashSet<Oid> = HashSet::new();
        for (k, i) in items {
            if left_out.contains(&k) {
                continue;
            }
            let objs: Vec<&Statement> = match i {
                Item::Obj(s) => vec![s],
                Item::Run(r) => run_objs[r].clone(),
            };
            for s in objs {
                if seen.insert(s.oid()) {
                    objects.push(s.obj.clone());
                }
            }
        }
        // Key 9 also names what the maker itself still holds back from its
        // own kit's key 9 (row 33 (c)): a kit made before the maker's first
        // trust sync ends passes the hold on, so the next joiner does not
        // admit what the maker would not.
        left_out.extend(view.layers().flat_map(|l| l.withheld.iter().copied()));
        Ok(RevocationSet {
            objects,
            withheld: left_out.into_iter().collect(),
        })
    }

    /// The links to fetch by `oid` at mesh time `tau_ms` (GetObjects, op 4,
    /// unsalted; §6.8 "Chain links", design v1.4 rows 23 and 27 (c)): for
    /// each revoked operator key, where the walk down from the `last_good`
    /// of a Revocation that decides breaks, or that `last_good` when it is
    /// not held, and only while the keep rule of §9.1 keeps that link (a
    /// held statement below it keeps the run above it): a link that rule
    /// released is gone everywhere, and is neither asked for nor alerted
    /// on. A link signed by another key is never asked for (row 26 (d);
    /// see [`Self::chain_alerts`]). The node asks its Ready peers for them
    /// after each trust sync and whenever it stores an operator Revocation,
    /// and alerts operators when none holds one. Only the first missing link
    /// of each walk is known (the one below it is named by the link itself),
    /// so the node asks again at once after storing a fetched link, until
    /// this is empty or a round brings nothing new. Sorted, without repeats.
    pub fn missing_links(&self, tau_ms: u64) -> Vec<Oid> {
        let mut out: Vec<Oid> = self
            .missing_link_details(tau_ms)
            .iter()
            .map(|m| m.oid)
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// [`Self::missing_links`] with what an alert to operators shows as
    /// evidence (§6.8 "Chain links"): for each link, the revoked key, the
    /// `last_good` whose walk breaks there, and the key's held statements
    /// the gap leaves undecided. One entry per (key, `last_good`).
    ///
    /// A key's held chain is listed once, and its links share it
    /// ([`Undecided`]): what this takes is bounded by what the node holds
    /// plus what waits, not by the two multiplied. A thief of an operator
    /// key can grow its chain and send thousands of Revocations of the key
    /// that wait for made-up `last_good`s; with a copy of the chain for
    /// each, 3744 of them and a chain of 8194 statements took 1.8 GB and
    /// 68 s a fetch round (a debug build).
    pub fn missing_link_details(&self, tau_ms: u64) -> Vec<MissingLink> {
        let view = self.view();
        let j = self.judge(tau_ms, ClockState::Synced);
        let plan = self.plan_with(&j, tau_ms);
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut chains = HeldChains::default();
        for key in revoked_operator_keys(&view) {
            let (revs, _) = j.deciding(&key);
            for r in revs {
                let Body::Revocation(rv) = &r.body else {
                    continue;
                };
                let Some(lg) = rv.last_good else { continue };
                if !seen.insert((key, lg)) {
                    continue;
                }
                let w = j.walk(&key, &lg);
                let (oid, below) = match w.end {
                    // Row 35 (e): past `max_chain_run`, the next link is
                    // taken as one no peer holds (alerted on instead).
                    WalkEnd::Missing(m, oid)
                        if plan.keeps_position(&key, m) && !run_too_long(&view, &w, &j.params) =>
                    {
                        (oid, m)
                    }
                    WalkEnd::NoHead(oid) if plan.fetches_head(&key, r) => (oid, u64::MAX),
                    _ => continue,
                };
                let undecided = chains.at_or_below(&view, &key, below);
                if !undecided.is_empty() {
                    out.push(MissingLink {
                        oid,
                        key,
                        last_good: lg,
                        undecided,
                        kind: LinkKind::Walk,
                        senders: Vec::new(),
                        vouchers: Vec::new(),
                    });
                }
            }
        }
        // Row 35 (d): a key's Revocation of itself waits for its
        // `last_good`, which the node fetches as a link, with the senders
        // of every such Revocation that names it (row 35 (e)).
        let mut at: HashMap<(Kid, Oid), usize> = HashMap::new();
        for w in self.pending_revocations.values() {
            let WaitKey::Link(lg) = w.key else { continue };
            let Ok(st) = Statement::parse(w.obj.clone(), Some(&self.mesh)) else {
                continue;
            };
            let signer = st.header.signer;
            let i = if let Some(&i) = at.get(&(signer, lg)) {
                i
            } else if seen.insert((signer, lg)) {
                out.push(MissingLink {
                    oid: lg,
                    key: signer,
                    last_good: lg,
                    undecided: chains.at_or_below(&view, &signer, u64::MAX),
                    kind: LinkKind::LastGood,
                    senders: Vec::new(),
                    vouchers: Vec::new(),
                });
                at.insert((signer, lg), out.len() - 1);
                out.len() - 1
            } else {
                continue;
            };
            out[i]
                .senders
                .extend(w.senders.iter().map(|s| Sender::of(&view, &signer, s)));
        }
        // Row 35 (e): the turns go by the keys with standing that vouch
        // for each link's key.
        let roots = view.root_kids();
        let mut vouchers: HashMap<Kid, Vec<Kid>> = HashMap::new();
        for m in &mut out {
            m.senders.sort();
            m.senders.dedup();
            m.vouchers = vouchers
                .entry(m.key)
                .or_insert_with(|| view.vouchers(&m.key, &roots))
                .clone();
        }
        out.sort_by_key(|m| (m.oid, m.key, m.last_good, m.kind));
        out
    }

    /// The NodeCerts to fetch by `oid` at `tau_ms` (GetObjects, op 4,
    /// unsalted; design v1.4 row 35 (a)): the subject of each stored
    /// Endorsement of a node that is not held, while that Endorsement
    /// lives (7 days from its `hlc`, §9.1). The node stores what comes back
    /// as asked for ([`Source::Asked`]). Sorted, without repeats.
    pub fn missing_subjects(&self, tau_ms: u64) -> Vec<Oid> {
        const D: u64 = 86_400_000;
        let mut out: Vec<Oid> = self
            .index
            .endorsements
            .iter()
            .filter(|(subject, _)| !self.contains(subject))
            .filter(|(_, es)| {
                es.iter().filter_map(|e| self.get(e)).any(|e| {
                    matches!(&e.body, Body::Endorsement(en)
                        if en.kind != endorse_kind::SUCCESSION
                            && tau_ms <= e.header.hlc_ms().saturating_add(7 * D))
                })
            })
            .map(|(subject, _)| *subject)
            .collect();
        out.sort();
        out
    }

    /// What to alert operators about at mesh time `tau_ms`, besides
    /// [`Self::missing_link_details`] (§6.8 "A revoked operator key's own
    /// word", design v1.4 rows 26 and 33 (d)): every revoked key whose
    /// deciding Revocations leave a held statement undecided that no link
    /// the node asks for would settle, wherever those Revocations sit in
    /// the chain. A dispute (own Revocations that put one statement on and
    /// another off; the evidence is those Revocations; only a root
    /// Revocation of the key settles it), and a walk that ends where no
    /// fetch is due: at a link signed by another key, at a `last_good` not
    /// held where no fetch is due, or at one signed by another key (the
    /// evidence is the Revocation and where its walk ended). Each with the
    /// key's held statements it leaves undecided. A statement the keep
    /// rule of §9.1 does not keep raises none: nothing below a link that
    /// rule released is alerted on (row 27).
    pub fn chain_alerts(&self, tau_ms: u64) -> Vec<ChainAlert> {
        let view = self.view();
        let j = self.judge(tau_ms, ClockState::Synced);
        let plan = self.plan_with(&j, tau_ms);
        let mut out = Vec::new();
        for key in revoked_operator_keys(&view) {
            let (revs, by_root) = j.deciding(&key);
            // Each walk, where it ended, and what its unknown part asks
            // for: a fetch (no alert yet), an alert, or nothing (below a
            // link the keep rule released, row 27).
            let walks: Vec<(&Statement, Arc<Walk>, Oid, Unknown)> = revs
                .iter()
                .filter_map(|r| match &r.body {
                    Body::Revocation(rv) => rv.last_good.map(|lg| {
                        let w = j.walk(&key, &lg);
                        let (at, unknown) = match w.end {
                            WalkEnd::Complete => (lg, Unknown::Fetch),
                            // Row 35 (e): past `max_chain_run` no fetch
                            // is due.
                            WalkEnd::Missing(_, oid) if run_too_long(&view, &w, &j.params) => {
                                (oid, Unknown::Alert)
                            }
                            WalkEnd::Missing(m, oid) if plan.keeps_position(&key, m) => {
                                (oid, Unknown::Fetch)
                            }
                            WalkEnd::Missing(_, oid) => (oid, Unknown::Released),
                            WalkEnd::NoHead(oid) if plan.fetches_head(&key, r) => {
                                (oid, Unknown::Fetch)
                            }
                            WalkEnd::NoHead(oid) => (oid, Unknown::Alert),
                            // No fetch settles a link signed by another
                            // key: alert while the key's statement that
                            // names it, at `m` + 1, is kept, also as the
                            // one the run is kept from.
                            WalkEnd::Foreign(m, oid) if plan.keeps_from(&key, m + 1) => {
                                (oid, Unknown::Alert)
                            }
                            WalkEnd::Foreign(_, oid) => (oid, Unknown::Released),
                            WalkEnd::ForeignHead(oid) => (oid, Unknown::Alert),
                        };
                        (*r, w, at, unknown)
                    }),
                    _ => None,
                })
                .collect();
            let mut disputed: Vec<Oid> = Vec::new();
            let mut stuck: Vec<Vec<Oid>> = vec![Vec::new(); walks.len()];
            for s in view.chain(&key) {
                let Some(p) = s.header.chain else { continue };
                if s.header.signer != key
                    || !plan.live.contains(&s.oid())
                    || j.op_chain(s) != ChainVerdict::Undecided
                {
                    continue;
                }
                let places: Vec<Place> =
                    walks.iter().map(|(_, w, ..)| place(w, s, p.cseq)).collect();
                // Row 40 (d): with the heads full, one every kept walk
                // leaves out is in the dispute too.
                let all_off =
                    places.iter().all(|x| *x == Place::Off) && j.own_heads_full(&key, &revs);
                if !by_root
                    && places.contains(&Place::Off)
                    && (places.contains(&Place::On) || all_off)
                {
                    disputed.push(s.oid());
                }
                for (i, (.., unknown)) in walks.iter().enumerate() {
                    if places[i] == Place::Unknown && *unknown == Unknown::Alert {
                        stuck[i].push(s.oid());
                    }
                }
            }
            if !disputed.is_empty() {
                let mut evidence: Vec<Oid> = walks.iter().map(|(r, ..)| r.oid()).collect();
                evidence.sort();
                disputed.sort();
                out.push(ChainAlert {
                    key,
                    evidence,
                    undecided: disputed,
                });
            }
            for ((r, _, at, _), mut undecided) in walks.iter().zip(stuck) {
                if !undecided.is_empty() {
                    undecided.sort();
                    out.push(ChainAlert {
                        key,
                        evidence: vec![r.oid(), *at],
                        undecided,
                    });
                }
            }
        }
        out
    }

    /// Whether the §9.1 pruner keeps trust statement `oid` at mesh time
    /// `tau_ms` (design v1.4 rows 22, 23, 25 (a), 27, 28 and 33): by its
    /// own row, or by a rule that reads other objects, all answered in one
    /// place (rows 27 (h) and 33, Q5). True for:
    /// - every statement signed by a root key, and every Revocation but
    ///   one of an operator key that the root's walks exclude once a root
    ///   Revocation of the key counts (row 33 (g));
    /// - a NodeCert within a year of its `not_after`; one that a live
    ///   NodeCert of the same key renews; one a live kind-2 Endorsement
    ///   endorses (row 27 (f)); and, while its node is not also revoked by
    ///   its own key or a root key, one that gives a node Revocation by an
    ///   operator that counts, or would but for a missing link or a dispute,
    ///   rule K's power, with that Revocation and the NodeCert's counting
    ///   endorsements and renewal part (rows 22 and 27 (a)); and one its
    ///   signer signed of a node that a node Revocation of that signer
    ///   names, while that Revocation is kept as a link of a kept run, so
    ///   every node can verify that link (row 33 (f));
    /// - an Endorsement of a live NodeCert, or one held before its NodeCert,
    ///   for 7 days; also, as a link, while a later Endorsement of the same
    ///   signer, signed within 90 days after it (the most `quota_window`
    ///   may be, [`MAX_QUOTA_WINDOW`]), is live, so pruning never changes
    ///   the endorsement quota, whatever Charter arrives later (row 33 (e));
    /// - a SuspensionVote within `suspension_period` + 30 days of its `hlc`,
    ///   or while a later vote of its signer cast within 30 days after it is
    ///   live (row 27 (f));
    /// - a PendingAdmission while τ ≤ `expires` and τ ≤ its `hlc` + 14 d
    ///   (row 33, Q4);
    /// - the two statements of a fork of a key with no counting Revocation,
    ///   while the key keeps a statement at or above the fork point;
    /// - a link of an operator chain: a statement above one of the same key
    ///   that keeps the run above it (one pinned above, or one live whose
    ///   `hlc` is within `node_cert_max_life` + 365 d of τ), for a revoked
    ///   key only up to the highest `last_good` of the Revocations that
    ///   decide, an unheld one at its Revocation's own `cseq` − 1 (rows 23,
    ///   26 and 27 (b)).
    ///
    /// The pruner deletes a trust statement exactly when this is false;
    /// NodeKeys and PeerRecords follow their own rows. Each call works out
    /// the whole keep plan again, so it is for single questions and tests:
    /// the node's pruner asks [`Self::kept_links`] once per pass.
    pub fn kept_as_link(&self, oid: &Oid, tau_ms: u64) -> bool {
        self.contains(oid) && self.keep_plan(tau_ms).live.contains(oid)
    }

    /// Every held statement [`Self::kept_as_link`] keeps at `tau_ms`,
    /// sorted: what the node's pruner asks, once per pass.
    pub fn kept_links(&self, tau_ms: u64) -> Vec<Oid> {
        let mut out: Vec<Oid> = self.keep_plan(tau_ms).live.into_iter().collect();
        out.sort();
        out
    }

    /// Every held object the §9.1 pruner keeps at `tau_ms`, of every class,
    /// sorted (design v1.4 row 35): the trust statements
    /// [`Self::kept_links`] names; each node's NodeKeys live at τ (to
    /// `not_after` plus `node_kem_overlap`), the `node_keys_max` of them
    /// with the highest epochs; and the PeerRecord of each node with a NodeCert kept here.
    /// The node's pruner deletes what this leaves out, once per pass.
    pub fn kept_objects(&self, tau_ms: u64) -> Vec<Oid> {
        let plan = self.keep_plan(tau_ms);
        let p = self.params_now();
        let mut out: Vec<Oid> = plan.live.iter().copied().collect();
        let mut live_nodes: HashSet<NodeId> = HashSet::new();
        for o in &plan.live {
            if let Some(Body::NodeCert(n)) = self.get(o).map(|s| &s.body) {
                live_nodes.insert(n.node_id());
            }
        }
        for oids in self.index.node_keys.values() {
            let mut keys: Vec<(u64, Oid)> = oids
                .iter()
                .filter_map(|o| self.get(o))
                .filter_map(|s| match &s.body {
                    Body::NodeKeys(k)
                        if tau_ms <= k.not_after.saturating_add(p.node_kem_overlap) =>
                    {
                        Some((k.epoch, s.oid()))
                    }
                    _ => None,
                })
                .collect();
            keys.sort_by_key(|(e, o)| (std::cmp::Reverse(*e), *o));
            out.extend(
                keys.into_iter()
                    .take(p.node_keys_max as usize)
                    .map(|(_, o)| o),
            );
        }
        for (node, oid) in &self.index.peer_records {
            if live_nodes.contains(node) {
                out.push(*oid);
            }
        }
        out.sort();
        out.dedup();
        out
    }

    fn keep_plan(&self, tau_ms: u64) -> KeepPlan {
        let j = self.judge(tau_ms, ClockState::Synced);
        self.plan_with(&j, tau_ms)
    }

    fn plan_with<'j>(&'j self, j: &'j Judge<'j>, tau_ms: u64) -> KeepPlan {
        const D: u64 = 86_400_000;
        let view = self.view();
        let l = j.lenient().unwrap_or(j);
        let p = &j.params;
        let is_root = |k: &Kid| view.root_key(k).is_some();
        // Row 35 (d): of one key's Revocations of one subject (a key other
        // than a root key), those that decide.
        let deciding = deciding_revocations(&view);
        // Row 40 (c): those that decide nothing and that nothing kept rests
        // on are kept at no position.
        let free = free_revocations(
            &view,
            &deciding,
            &self.waiting_last_goods(),
            self.longest_chain_run(),
        );
        // Rows 22 and 27 (a): what each node Revocation by an operator that
        // counts, or would but for a missing link or a dispute, relies on.
        let mut pinned: HashSet<Oid> = HashSet::new();
        // The NodeCerts whose renewal part is pinned already, with all
        // below them: each NodeCert of a node may be vouched for by many
        // Revocations, and a node renewed many times has a long part.
        let mut walked: HashSet<Oid> = HashSet::new();
        for r in view.all_revocations() {
            let Body::Revocation(rv) = &r.body else {
                continue;
            };
            if free.contains(&r.oid()) {
                continue;
            }
            if rv.subject_kind != revoke::NODE
                || r.header.signer == rv.subject
                || is_root(&r.header.signer)
                || !l.op_relied(r)
                || j.node_revoked(&rv.subject)
            {
                continue;
            }
            // Only a Revocation with rule K's power pins: one whose signer's
            // NodeCert of the node, earlier in its chain, a quorum vouched
            // for at its date. One that strikes only its signer's own
            // NodeCerts needs no older links: if they go, the hold-back
            // keeps those NodeCerts out.
            let mut vouched = false;
            for c in view
                .node_certs(&rv.subject)
                .into_iter()
                .filter(|c| c.header.signer == r.header.signer)
            {
                if !l.vouches(&rv.subject, c, r) {
                    continue;
                }
                vouched = true;
                pinned.insert(c.oid());
                pinned.extend(l.vouchers_for(&rv.subject, c, r));
                pinned.extend(
                    view.renewal_part_beyond(c, &mut walked)
                        .into_iter()
                        .filter(|x| x.header.chain.is_some())
                        .map(Statement::oid),
                );
            }
            if vouched {
                pinned.insert(r.oid());
            }
        }
        // Row 27 (b): for a revoked key, the run is kept only up to the
        // highest `last_good` of the Revocations that decide; one not held
        // (or not the key's own statement) caps at its Revocation's own
        // `cseq` − 1, or not at all for the root's.
        let mut cap: HashMap<Kid, u64> = HashMap::new();
        for key in revoked_operator_keys(&view) {
            let (revs, _) = j.deciding(&key);
            let c = revs
                .iter()
                .filter_map(|r| match &r.body {
                    Body::Revocation(rv) => Some(match rv.last_good.and_then(|lg| view.get(&lg)) {
                        Some(g) if g.header.signer == key && g.header.chain.is_some() => {
                            g.header.chain.map_or(0, |c| c.cseq)
                        }
                        _ if r.header.signer == key => {
                            r.header.chain.map_or(0, |c| c.cseq.saturating_sub(1))
                        }
                        _ => u64::MAX,
                    }),
                    _ => None,
                })
                .max();
            if let Some(c) = c {
                cap.insert(key, c);
            }
        }
        // Each operator key's statements by `cseq`, and its votes.
        let mut by_key: HashMap<Kid, Vec<(u64, Oid)>> = HashMap::new();
        for s in self.index.stmts.values() {
            if let Some(pos) = s.header.chain
                && !is_root(&s.header.signer)
            {
                by_key
                    .entry(s.header.signer)
                    .or_default()
                    .push((pos.cseq, s.oid()));
            }
        }
        for v in by_key.values_mut() {
            v.sort();
        }
        // Row 27 (f): the fork evidence of each key with no counting
        // Revocation, by fork point.
        let mut forks: HashMap<Kid, Vec<(u64, Vec<Oid>)>> = HashMap::new();
        for (key, stmts) in &by_key {
            if !j.operator_revocations(key).is_empty() {
                continue;
            }
            let mut f: Vec<(u64, Vec<Oid>)> = Vec::new();
            for w in stmts.chunk_by(|a, b| a.0 == b.0) {
                if w.len() > 1 {
                    f.push((w[0].0, w.iter().map(|x| x.1).collect()));
                }
            }
            for (cseq, oid) in stmts {
                if let Some(s) = view.get(oid)
                    && let Some(prev) = s.header.chain.and_then(|c| c.cprev)
                    && let Some(ps) = view.get(&prev)
                    && ps.header.signer == *key
                    && ps.header.hlc > s.header.hlc
                {
                    f.push((*cseq, vec![*oid, prev]));
                }
            }
            if !f.is_empty() {
                // By fork point, so each fork is taken once, when the
                // first statement at or above it is kept (`forks_taken`).
                f.sort_by_key(|x| x.0);
                forks.insert(*key, f);
            }
        }
        let mut forks_taken: HashMap<Kid, usize> = HashMap::new();
        // Row 33 (e), settled: the keep rule honours the most any Charter's
        // `quota_window` may be, a fixed 90 days that reads no Charter. A
        // node that keeps by the windows of the Charters it holds would
        // prune links that a Charter reaching it later, dated before the
        // endorsements it judges, still needs.
        let quota_window = MAX_QUOTA_WINDOW;
        // Row 33 (e): each operator key's endorsements, by `cseq`, each
        // with the end of the quota window that its `hlc` opens; and row
        // 27 (f): each key's votes the same way. A live one keeps those of
        // its signer below it whose window it falls in, and each is taken
        // out once kept ([`QuotaRun`]), so a key's chain costs its length
        // times a logarithm, not its square: a thief of an operator key
        // can grow it without end.
        let mut endorsements_by: HashMap<Kid, QuotaRun> = HashMap::new();
        let mut votes_by: HashMap<Kid, QuotaRun> = HashMap::new();
        for s in self.index.stmts.values() {
            let Some(pos) = s.header.chain else { continue };
            let h = s.header.hlc_ms();
            match &s.body {
                Body::Endorsement(_) if !is_root(&s.header.signer) => endorsements_by
                    .entry(s.header.signer)
                    .or_default()
                    .push(pos.cseq, h.saturating_add(quota_window), s.oid()),
                Body::SuspensionVote(_) => votes_by.entry(s.header.signer).or_default().push(
                    pos.cseq,
                    h.saturating_add(SUSPEND_QUOTA_WINDOW),
                    s.oid(),
                ),
                _ => {}
            }
        }
        for q in endorsements_by.values_mut().chain(votes_by.values_mut()) {
            q.seal();
        }
        let window = p.node_cert_max_life.saturating_add(365 * D);
        // Row 35 (a): a PendingAdmission lives in its own right only when
        // its signer holds an OperatorCert with right 4.
        let sponsor = |k: &Kid| {
            view.op_certs(k).into_iter().any(
                |c| matches!(&c.body, Body::OperatorCert(o) if o.rights & rights::SPONSOR != 0),
            )
        };
        let mut live: HashSet<Oid> = HashSet::new();
        let mut queue: VecDeque<Oid> = VecDeque::new();
        let add = |o: Oid, live: &mut HashSet<Oid>, queue: &mut VecDeque<Oid>| {
            if live.insert(o) {
                queue.push_back(o);
            }
        };
        // Live in their own right.
        for s in self.index.stmts.values() {
            let h = s.header.hlc_ms();
            let own = match &s.body {
                _ if s.header.chain.is_some() && is_root(&s.header.signer) => true,
                // Row 33 (g): except one the root's walks exclude, once a
                // root Revocation of its signer counts; row 35 (d): of a key
                // other than a root key, only one that decides.
                Body::Revocation(_) => {
                    !j.released_by_root(s)
                        && (is_root(&s.header.signer) || deciding.contains(&s.oid()))
                }
                // Row 35 (a): only while anchored, and to the end of the
                // life it may claim.
                Body::NodeCert(n) => {
                    view.anchored(&s.oid())
                        && tau_ms
                            <= n.not_after
                                .min(n.not_before.saturating_add(p.node_cert_max_life))
                                .saturating_add(365 * D)
                }
                Body::Endorsement(e) => match view.get(&e.subject).map(|c| &c.body) {
                    // Live with its NodeCert, below.
                    Some(Body::NodeCert(_)) => false,
                    // A succession endorsement, while its proposal is held.
                    Some(_) => true,
                    // Stored as a link before its NodeCert: 7 days (from its
                    // `hlc`; the store does not know when it arrived, and
                    // the node's own 7-day timer may run later).
                    None => tau_ms <= h.saturating_add(7 * D),
                },
                Body::SuspensionVote(_) => {
                    tau_ms <= h.saturating_add(p.suspension_period).saturating_add(30 * D)
                }
                Body::PendingAdmission(pa) => {
                    sponsor(&s.header.signer)
                        && tau_ms
                            <= pa
                                .expires
                                .min(h.saturating_add(crate::object::PENDING_ADMISSION_MAX_LIFE))
                }
                _ => false,
            };
            if own || pinned.contains(&s.oid()) {
                add(s.oid(), &mut live, &mut queue);
            }
        }
        // Row 33 (f): each node Revocation by an operator key, by key and
        // `cseq`; not one every root walk proves off, which is no link (g).
        // Highest first: the run rule only ever lowers a key's `from`, so
        // each comes into the run once, and is taken then
        // (`node_revs_taken`).
        let mut operator_node_revs: BTreeMap<Kid, Vec<(u64, Kid)>> = BTreeMap::new();
        for r in view.all_revocations() {
            match (&r.body, r.header.chain) {
                (Body::Revocation(rv), Some(pos))
                    if rv.subject_kind == revoke::NODE
                        && r.header.signer != rv.subject
                        && !is_root(&r.header.signer)
                        && !free.contains(&r.oid())
                        && !j.off_every_root_walk(r) =>
                {
                    operator_node_revs
                        .entry(r.header.signer)
                        .or_default()
                        .push((pos.cseq, rv.subject));
                }
                _ => {}
            }
        }
        for v in operator_node_revs.values_mut() {
            v.sort_by(|a, b| b.cmp(a));
        }
        let mut node_revs_taken: HashMap<Kid, usize> = HashMap::new();
        // Keys whose `from` fell since the last pass over them: only they
        // can bring another node Revocation into the run.
        let mut lowered: BTreeSet<Kid> = BTreeSet::new();
        // One resolver for each key and node, worked out once.
        let mut resolvers: HashMap<(Kid, Kid), Option<Oid>> = HashMap::new();
        let mut from: HashMap<Kid, u64> = HashMap::new();
        loop {
            while let Some(oid) = queue.pop_front() {
                let Some(s) = view.get(&oid) else { continue };
                match &s.body {
                    Body::NodeCert(n) => {
                        // Its endorsements live with it.
                        for e in view.endorsements(&oid) {
                            add(e.oid(), &mut live, &mut queue);
                        }
                        // Row 25 (a): the NodeCert it renews.
                        if let Some(prev) = n.renews
                            && matches!(view.get(&prev).map(|x| &x.body),
                            Some(Body::NodeCert(o)) if o.node_pk == n.node_pk)
                        {
                            add(prev, &mut live, &mut queue);
                        }
                    }
                    Body::Endorsement(e) => {
                        // Row 27 (f): a kind-2 endorsement keeps its NodeCert,
                        // so it is never listed again for the quota.
                        if e.kind == endorse_kind::RENEW
                            && matches!(
                                view.get(&e.subject).map(|x| &x.body),
                                Some(Body::NodeCert(_))
                            )
                        {
                            add(e.subject, &mut live, &mut queue);
                        }
                        // Row 33 (e): the earlier endorsements of its signer
                        // that its quota counts stay, as links, so pruning
                        // never changes the endorsement quota.
                        if let Some(pos) = s.header.chain
                            && let Some(earlier) = endorsements_by.get_mut(&s.header.signer)
                        {
                            earlier.take_below(pos.cseq, s.header.hlc_ms(), |o| {
                                add(o, &mut live, &mut queue)
                            });
                        }
                    }
                    // Row 35 (d): a live Revocation of an operator key keeps
                    // its `last_good`, so what decides stays decided when
                    // the keep rule drops a Revocation that `last_good`
                    // names among those that decide nothing.
                    Body::Revocation(rv) if rv.subject_kind == revoke::OPERATOR => {
                        if let Some(lg) = rv.last_good
                            && view.get(&lg).is_some()
                        {
                            add(lg, &mut live, &mut queue);
                        }
                    }
                    // Row 27 (f): earlier votes of its signer that its quota
                    // counts.
                    Body::SuspensionVote(_) => {
                        if let Some(pos) = s.header.chain
                            && let Some(earlier) = votes_by.get_mut(&s.header.signer)
                        {
                            earlier.take_below(pos.cseq, s.header.hlc_ms(), |o| {
                                add(o, &mut live, &mut queue)
                            });
                        }
                    }
                    _ => {}
                }
                let Some(pos) = s.header.chain else { continue };
                let key = s.header.signer;
                if is_root(&key) {
                    continue;
                }
                // Row 27 (f): a fork's evidence while the key keeps a statement
                // at or above the fork point.
                if let Some(f) = forks.get(&key) {
                    let taken = forks_taken.entry(key).or_default();
                    for (at, members) in &f[*taken..] {
                        if pos.cseq < *at {
                            break;
                        }
                        *taken += 1;
                        for m in members.iter().filter(|m| !free.contains(*m)) {
                            add(*m, &mut live, &mut queue);
                        }
                    }
                }
                // The run above a statement that keeps it (row 23).
                let keeps_run =
                    pinned.contains(&oid) || tau_ms <= s.header.hlc_ms().saturating_add(window);
                let old = from.get(&key).copied().unwrap_or(u64::MAX);
                if keeps_run && pos.cseq < old {
                    from.insert(key, pos.cseq);
                    lowered.insert(key);
                    let top = old.min(cap.get(&key).copied().unwrap_or(u64::MAX));
                    if let Some(stmts) = by_key.get(&key) {
                        let first = stmts.partition_point(|(c, _)| *c <= pos.cseq);
                        for (c, o) in &stmts[first..] {
                            if *c > top {
                                break;
                            }
                            // Row 33 (g): a Revocation that every root walk
                            // proves off is not live, not even as a link of
                            // the run, though it sits at a kept position (a
                            // thief's fork below the root's `last_good`).
                            // One on any root walk stays: that walk needs it.
                            if view.get(o).is_some_and(|x| j.off_every_root_walk(x)) {
                                continue;
                            }
                            // Row 40 (c): nor one that decides nothing and
                            // that nothing kept rests on.
                            if free.contains(o) {
                                continue;
                            }
                            add(*o, &mut live, &mut queue);
                        }
                    }
                }
            }
            // Row 33 (f): a node Revocation by an operator that is kept as a
            // link of a kept run keeps a NodeCert of its node that its
            // signer signed, so that every node can verify that link. One
            // is enough (any such NodeCert resolves the signer): the one
            // its signer's chain does not exclude, lowest in that chain,
            // so a thief of a retired key cannot make nodes keep every
            // NodeCert it signs naming such a node.
            for key in std::mem::take(&mut lowered) {
                let Some(revs) = operator_node_revs.get(&key) else {
                    continue;
                };
                let key = &key;
                let Some(&f) = from.get(key) else { continue };
                let top = cap.get(key).copied().unwrap_or(u64::MAX);
                let taken = node_revs_taken.entry(*key).or_default();
                for (cseq, node) in &revs[*taken..] {
                    // Above the cap it never comes into the run; at or
                    // below `from` not yet.
                    if *cseq <= f {
                        break;
                    }
                    *taken += 1;
                    if *cseq > top {
                        continue;
                    }
                    let resolver = *resolvers.entry((*key, *node)).or_insert_with(|| {
                        view.node_certs(node)
                            .into_iter()
                            .filter(|c| c.header.signer == *key)
                            .min_by_key(|c| {
                                (
                                    j.op_chain(c) == ChainVerdict::Excluded,
                                    c.header.chain.map_or(u64::MAX, |p| p.cseq),
                                    c.oid(),
                                )
                            })
                            .map(Statement::oid)
                    });
                    if let Some(c) = resolver {
                        add(c, &mut live, &mut queue);
                    }
                }
            }
            if queue.is_empty() {
                break;
            }
        }
        let plan = KeepPlan { live, from, cap };
        // Every keep plan checked against the one worked out the old way,
        // in every suite: `--features mm-admission/plan-check`.
        #[cfg(feature = "plan-check")]
        assert!(
            plan == self.plan_reference(j, tau_ms),
            "the keep plan differs from its reference at {tau_ms}"
        );
        // And against the reference on a judge built the way judges were
        // before they shared what the view decides.
        // Every caller judges at `tau_ms`, synced.
        #[cfg(feature = "plan-check")]
        if !j.reference {
            let r = Judge::reference_judge(view, self.mesh, tau_ms, ClockState::Synced);
            assert!(
                plan == self.plan_reference(&r, tau_ms),
                "the keep plan on a reference judge differs at {tau_ms}"
            );
        }
        plan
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
        // names are checked. An allied peer can plant entries keyed to a
        // stranger's key whose signatures never verify; each is checked
        // once and reported for dropping ([`Overlay::discard`]), so they
        // cost the stranger's next attempt nothing (finding M2 of the
        // review of pull request #13).
        let mut candidates: BTreeSet<Oid> = BTreeSet::new();
        for st in extra.stmts.values() {
            candidates.extend(self.waiting_for(&Resolves::of(st)));
        }
        let mut resolved = Vec::new();
        let mut discard = Vec::new();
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
            match view.signer_key(&s, &self.mesh) {
                Ok(Some(key)) => {
                    if s.obj.verify(&key).is_ok() {
                        resolved.push((extra.add(s), w.key));
                    } else {
                        discard.push(NeverVerifies {
                            oid,
                            key,
                            why: Never::Signature,
                        });
                    }
                }
                // Its signer resolves, but its sequence fields do not fit
                // that signer: it never will (the M2 residual of the review
                // of pull request #20).
                Err(_) if sequence_misfit(&s) => {
                    if let Some(key) = view.named_key(&s.header.signer) {
                        discard.push(NeverVerifies {
                            oid,
                            key,
                            why: Never::Signer,
                        });
                    }
                }
                Ok(None) | Err(_) => {}
            }
        }
        Overlay {
            base: self,
            extra,
            resolved,
            discard,
        }
    }

    /// Drops waiting revocations and votes that an [`Overlay`] found can
    /// never verify. Each is checked again here: dropped only while it
    /// still waits, its signer is the reported key, and either its
    /// signature fails under that key (a key id is the hash of its key, so
    /// it never will verify) or its sequence fields do not fit a signer
    /// that is not a root key (so resolving its signer always fails).
    /// Returns how many were dropped.
    pub fn discard_waiting(&mut self, list: &[NeverVerifies]) -> usize {
        let mut n = 0;
        for d in list {
            let Some(w) = self.pending_revocations.get(&d.oid) else {
                continue;
            };
            let never = Statement::parse(w.obj.clone(), Some(&self.mesh)).is_ok_and(|s| {
                s.header.signer == d.key.kid()
                    && match d.why {
                        Never::Signature => s.obj.verify(&d.key).is_err(),
                        Never::Signer => {
                            self.view().root_key(&s.header.signer).is_none() && sequence_misfit(&s)
                        }
                    }
            });
            if never && self.take_waiting(&d.oid).is_some() {
                n += 1;
            }
        }
        n
    }

    /// Stores the objects an [`Overlay`] verified for a joiner it judged
    /// allied: the bundle whole (design v1.4 row 35 (a)), with any
    /// revocations it resolved and their resolvers. Each is stored only if
    /// it verifies now; nothing is held as pending from here, so a joiner's
    /// bundle never adds to the waiting store. For a refused joiner, see
    /// [`Self::absorb_resolved`].
    pub fn absorb(&mut self, overlay_objects: Vec<SignedObject>) -> Vec<Oid> {
        self.absorb_with(overlay_objects, false)
    }

    /// Stores what a refused joiner's bundle resolved: the revocations it
    /// resolved and their resolvers, a NodeCert only with an Endorsement
    /// that names it, among these objects or held (design v1.4 row 35 (a):
    /// a resolver only with its Endorsements). As [`Self::absorb`]
    /// otherwise.
    pub fn absorb_resolved(&mut self, overlay_objects: Vec<SignedObject>) -> Vec<Oid> {
        self.absorb_with(overlay_objects, true)
    }

    fn absorb_with(&mut self, overlay_objects: Vec<SignedObject>, anchored_only: bool) -> Vec<Oid> {
        let named: HashSet<Oid> = overlay_objects
            .iter()
            .filter(|o| o.object_type() == ObjectType::Endorsement)
            .filter_map(|o| Statement::parse(o.clone(), Some(&self.mesh)).ok())
            .filter_map(|s| match s.body {
                Body::Endorsement(e) => Some(e.subject),
                _ => None,
            })
            .collect();
        // What waits here, the resolvers below retry.
        let was_waiting: HashSet<Oid> = overlay_objects
            .iter()
            .map(SignedObject::oid)
            .filter(|o| self.pending_revocations.contains_key(o))
            .collect();
        let mut stored = Vec::new();
        for o in overlay_objects {
            if anchored_only
                && o.object_type() == ObjectType::NodeCert
                && !named.contains(&o.oid())
                && !self.view().anchored(&o.oid())
            {
                continue;
            }
            // A waiting revocation the bundle resolved is tried when its
            // resolver is stored, from the peer that sent it, and meets the
            // rules a peer's do (row 35 (d)); never here, as the node's own.
            if was_waiting.contains(&o.oid()) {
                continue;
            }
            if let Ok(Admit::Done(Inserted::Stored { oid, .. })) = self.admit(o, Source::Local) {
                stored.push(oid);
                let (also, retried) = self.retry_after(oid);
                stored.extend(also);
                if retried {
                    self.sweep();
                }
            }
        }
        stored
    }
}

/// The most bytes kit key 7 holds (§6.7, design v1.4 rows 27 (g) and 33
/// (c)): past that the sender leaves out whole groups, largest first, and
/// names their subjects in key 9.
pub const KIT_REVOCATIONS_MAX_BYTES: usize = 512 * 1024;

/// Kit keys 7 and 9 (§6.7), from [`TrustSet::revocation_set_for`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevocationSet {
    /// Key 7: the Revocations, votes and lifts with their resolvers and
    /// runs, in an order that lets each resolve its signer.
    pub objects: Vec<SignedObject>,
    /// Key 9: the subjects whose groups key 7 left out, sorted.
    pub withheld: Vec<Kid>,
}

/// Row 35 (b) and (c): the bounds an object's own content breaks, so every
/// node refuses it alike and a peer that sends it is charged for it
/// ([`Error::counts_as_junk`]). For every source: origination keeps within
/// them.
fn check_content(s: &Statement, p: &Params) -> Result<()> {
    use crate::object::{PEER_RECORD_MAX_ADDRS, PEER_RECORD_MAX_LINKS, PEER_RECORD_MAX_SW};
    match &s.body {
        Body::PeerRecord(r) => {
            if r.addrs.len() > PEER_RECORD_MAX_ADDRS
                || r.links.len() > PEER_RECORD_MAX_LINKS
                || r.sw.len() > PEER_RECORD_MAX_SW
            {
                return Err(Error::OverBound(
                    "PeerRecord over 16 addresses, 32 links or a 64-byte sw (§7.1)",
                ));
            }
            if s.obj.encode().len() as u64 > p.peer_record_max_bytes {
                return Err(Error::OverBound(
                    "PeerRecord over peer_record_max_bytes (§7.1)",
                ));
            }
        }
        Body::NodeKeys(k) => {
            let len = match k.suite {
                1 => 32,
                2 => 1216,
                _ => return Err(Error::Unsupported("a NodeKeys suite other than 1 and 2")),
            };
            if [&k.handshake_pk, &k.release_pk, &k.bundle_pk]
                .iter()
                .any(|pk| pk.len() != len)
            {
                return Err(Error::OverBound(
                    "NodeKeys key of the wrong length for its suite (§8.2)",
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

/// Row 35 (d): whether Revocation `s`, signed by a key other than a root
/// key, is among those a node keeps of its signer's Revocations of its
/// subject, with the ones held here.
fn revocation_decides(view: &View<'_>, s: &Statement) -> bool {
    let Body::Revocation(r) = &s.body else {
        return true;
    };
    let signer = s.header.signer;
    let mut group: Vec<&Statement> = view
        .revocations(&r.subject)
        .into_iter()
        .filter(|x| {
            x.header.signer == signer
                && x.oid() != s.oid()
                && matches!(&x.body, Body::Revocation(xr) if xr.subject_kind == r.subject_kind)
        })
        .collect();
    group.push(s);
    deciding_of_group(view, &group).contains(&s.oid())
}

/// Row 40 (e): as [`revocation_decides`], and not open (row 40 (d)).
fn revocation_placed(view: &View<'_>, s: &Statement) -> bool {
    let Body::Revocation(r) = &s.body else {
        return false;
    };
    let signer = s.header.signer;
    let mut group: Vec<&Statement> = view
        .revocations(&r.subject)
        .into_iter()
        .filter(|x| {
            x.header.signer == signer
                && x.oid() != s.oid()
                && matches!(&x.body, Body::Revocation(xr) if xr.subject_kind == r.subject_kind)
        })
        .collect();
    group.push(s);
    let (keep, open) = deciding_and_open(view, &group);
    keep.contains(&s.oid()) && !open.contains(&s.oid())
}

/// Row 35 (d): of one key's Revocations of one subject (`group`, that key
/// not a root key), those a node keeps, chosen by content, never by
/// arrival, so whoever sends first crowds out nothing:
/// - of an operator key's Revocations of itself, the one whose `last_good`
///   is lowest in its chain and, for each `last_good` that no other one's
///   walk passes through (the highest on each branch), one with it (lowest
///   `oid`). With them every statement of the key counts, is undecided or
///   is excluded as with all of them. One whose `last_good` is not held
///   here is kept: its place is unknown. Of those whose `last_good` is
///   held but no chain statement of the key, which place nothing, one
///   (lowest `oid`);
/// - of any other, the one lowest in the signer's chain, if it has one, and
///   the one with the earliest day of `effective`, a day before the
///   subject's first held certificate counting as that day (ties: lowest
///   `oid`).
///
/// Row 40 (b): one that lies above another on its own branch is refused
/// at intake ([`lies_above_another`]), but once held it is judged here like
/// any other, by content, so a link that comes later never takes one out
/// of those that decide (and with it what it put out). Row 40 (d): of an
/// operator key's Revocations of itself, one at a `cseq` not above its
/// `last_good`'s decides nothing (an honest tool's sits on its
/// `last_good`); of the highest ones on a branch, those whose walks show
/// where they join the lowest one's walk, at most
/// [`MAX_OWN_REVOCATION_HEADS`] are kept beside the lowest, those that join
/// it lowest; one whose walk does not show it yet is kept, uncut.
fn deciding_of_group(view: &View<'_>, group: &[&Statement]) -> HashSet<Oid> {
    deciding_and_open(view, group).0
}

/// [`deciding_of_group`], with those of them that are open: an operator
/// key's Revocations of itself kept with no place known yet, their
/// `last_good` not held, or heads whose walks do not show yet where they
/// join the lowest one's (row 40 (d)). These are not bounded in number, so
/// a node sends each of them a peer once, the rest at each turn (row 40
/// (a)).
fn deciding_and_open(view: &View<'_>, group: &[&Statement]) -> (HashSet<Oid>, HashSet<Oid>) {
    let (keep, open, _) = deciding_open_walks(view, group);
    (keep, open)
}

/// [`deciding_and_open`], with the walks it read: for an operator key's
/// Revocations of itself, one from each `last_good` that places one,
/// whatever it decided; none for any other group.
fn deciding_open_walks(
    view: &View<'_>,
    group: &[&Statement],
) -> (HashSet<Oid>, HashSet<Oid>, HashMap<Oid, Walk>) {
    const D: u64 = 86_400_000;
    let mut keep = HashSet::new();
    let mut open = HashSet::new();
    let Some(first) = group.first() else {
        return (keep, open, HashMap::new());
    };
    let Body::Revocation(r0) = &first.body else {
        return (keep, open, HashMap::new());
    };
    let signer = first.header.signer;
    if r0.subject_kind == revoke::OPERATOR && r0.subject == signer {
        // (cseq of `last_good`, `last_good`, whether it does not sit on its
        // `last_good`, the Revocation). Of those with one `last_good`, which
        // all place the key alike, one is kept: one that sits on it (its
        // `cprev`), as an honest tool's does, before any other, then the
        // lowest `oid`, so a thief's that names the same `last_good` from
        // elsewhere never takes an honest one's place.
        let mut placed: Vec<(u64, Oid, bool, Oid)> = Vec::new();
        let mut foreign: Option<Oid> = None;
        // What is recorded of each one's branch; a newcomer not held yet,
        // as it stands.
        let branch = |s: &Statement| {
            view.branch(&s.oid()).or_else(|| {
                view.get(&s.oid())
                    .is_none()
                    .then(|| branch_of(view, s))
                    .flatten()
            })
        };
        for s in group {
            let Body::Revocation(r) = &s.body else {
                continue;
            };
            let at = r
                .last_good
                .and_then(|lg| view.get(&lg))
                .filter(|g| g.header.signer == signer)
                .and_then(|g| g.header.chain.map(|c| (c.cseq, g.oid())));
            match at {
                // Row 40 (d): one at a `cseq` not above its `last_good`'s
                // decides nothing and places nothing. An honest tool's sits
                // on its `last_good`, one above it; this one is a thief's
                // whatever arrives later, so judging it so never changes.
                // Every one that lies on the lowest one's walk is such a one
                // (its `cseq` is at most the lowest `last_good`'s, which is
                // at most its own `last_good`'s), so whether its own walk is
                // held never moves it: else, cut, it would lose that walk's
                // free links, be kept again, its join not known, have them
                // fetched, and be cut again, without end.
                Some((c, _)) if s.header.chain.is_some_and(|p| p.cseq <= c) => {}
                // One seen above another of the key's on its own branch is
                // a thief's (b): it decides nothing, once seen, whatever
                // link goes later.
                Some(_) if branch(s) == Some(Branch::Above) => {}
                // Only one whose own branch this set has held whole, with
                // none of the key's below it, takes part in choosing which
                // are kept: no server refuses it for lying above another
                // (b), so no server is left behind one that refused it
                // with an honest one deleted on its strength. Any other is
                // kept, uncut, and open, and cuts nothing: whether a server
                // refuses it turns on what that server holds.
                Some(_) if branch(s) != Some(Branch::Whole) => {
                    keep.insert(s.oid());
                    open.insert(s.oid());
                }
                Some((c, lg)) => {
                    let off = s.header.chain.and_then(|p| p.cprev) != Some(lg);
                    placed.push((c, lg, off, s.oid()));
                }
                // A `last_good` held but not a chain statement of the key
                // places nothing: of those, one (lowest `oid`), so they
                // cannot grow without bound.
                None if r.last_good.is_some_and(|lg| view.get(&lg).is_some()) => {
                    foreign = Some(foreign.map_or(s.oid(), |f| f.min(s.oid())));
                }
                // Not held here: its place is unknown.
                None => {
                    keep.insert(s.oid());
                    open.insert(s.oid());
                }
            }
        }
        if let Some(f) = foreign {
            keep.insert(f);
        }
        let Some(low) = placed.iter().min().copied() else {
            return (keep, open, HashMap::new());
        };
        keep.insert(low.3);
        let lgs: BTreeSet<Oid> = placed.iter().map(|x| x.1).collect();
        let walks: HashMap<Oid, Walk> = lgs
            .iter()
            .map(|lg| (*lg, walk(view, &signer, lg)))
            .collect();
        let low_walk = &walks[&low.1];
        // A walk that ends where nothing that comes later moves it: whole,
        // or at a link of another key or a jump in `cseq`.
        let settled = |w: &Walk| matches!(w.end, WalkEnd::Complete | WalkEnd::Foreign(..));
        // The highest on each branch, with where its walk joins the lowest
        // one's (row 40 (d)). Only a join that no later link can move is
        // ranked: one at a statement both walks hold, or none, where both
        // walks are settled and share nothing (`None`, ranked first). Where
        // a walk stops at a link not held before they meet, where they join
        // is not known yet, and the head is kept, uncut, and open:
        // were it cut, the link could show it joins lower than those kept,
        // when it was already gone.
        let mut ranked: Vec<(Option<u64>, u64, Oid, Oid)> = Vec::new();
        for lg in &lgs {
            if *lg == low.1 {
                continue;
            }
            let below_another = lgs.iter().any(|m| m != lg && walks[m].run.contains(lg));
            if below_another {
                continue;
            }
            let Some(x) = placed
                .iter()
                .filter(|x| x.1 == *lg)
                .min_by_key(|x| (x.2, x.3))
            else {
                continue;
            };
            match joins_at(view, &walks[lg], low_walk) {
                Some(j) => ranked.push((Some(j), x.0, x.1, x.3)),
                None if settled(&walks[lg]) && settled(low_walk) => {
                    ranked.push((None, x.0, x.1, x.3));
                }
                None => {
                    keep.insert(x.3);
                    open.insert(x.3);
                }
            }
        }
        ranked.sort();
        for h in ranked.iter().take(MAX_OWN_REVOCATION_HEADS) {
            keep.insert(h.3);
        }
        return (keep, open, walks);
    } else {
        if let Some((_, low)) = group
            .iter()
            .filter_map(|s| s.header.chain.map(|c| (c.cseq, s.oid())))
            .min()
        {
            keep.insert(low);
        }
        let first_nb = view
            .node_certs(&r0.subject)
            .into_iter()
            .filter_map(|c| match &c.body {
                Body::NodeCert(n) => Some(n.not_before),
                _ => None,
            })
            .min()
            .unwrap_or(0);
        if let Some((_, early)) = group
            .iter()
            .filter_map(|s| match &s.body {
                Body::Revocation(r) => Some((r.effective.max(first_nb) / D, s.oid())),
                _ => None,
            })
            .min()
        {
            keep.insert(early);
        }
    }
    (keep, open, HashMap::new())
}

/// Row 35 (d): every held Revocation by a key other than a root key that
/// decides in its group (one key's Revocations of one subject).
fn deciding_revocations(view: &View<'_>) -> HashSet<Oid> {
    let mut groups: BTreeMap<(Kid, Kid, u64), Vec<&Statement>> = BTreeMap::new();
    for r in view.all_revocations() {
        if let Body::Revocation(rv) = &r.body
            && view.root_key(&r.header.signer).is_none()
        {
            groups
                .entry((r.header.signer, rv.subject, rv.subject_kind))
                .or_default()
                .push(r);
        }
    }
    groups
        .values()
        .flat_map(|g| deciding_of_group(view, g))
        .collect()
}

/// Row 40 (d): of an operator key's own Revocations of itself, how many
/// highest ones on a branch a node keeps beside the lowest. With this many
/// held the key is in dispute throughout: a statement every kept walk
/// leaves out is undecided, not excluded ([`own_heads_full`]).
pub const MAX_OWN_REVOCATION_HEADS: usize = 3;

/// Row 40 (b): how far down its own branch a newcomer's walk looks for
/// another of its group: 4096 steps, the default `max_chain_run` (row 35
/// (e)), fixed so that every node judges alike.
const SURVIVOR_WALK_STEPS: u64 = 4096;

/// Row 40 (b): whether Revocation `s`, by a key other than a root key,
/// lies above another held one of its key of the same subject (and kind)
/// on its own branch: the held walk down its `cprev` links meets it. An
/// honest tool signs one Revocation of each subject and chains only on its
/// own statements, so such a one is a thief's, and intake refuses it. Only
/// a held walk shows it: one whose walk down breaks first (a link not held,
/// a link of another key, a jump in `cseq`, past 4096 steps) is taken, so
/// an honest one that comes before its links is never refused for a
/// thief's lower one on another branch. It is judged only at intake, on
/// the newcomer, and turns on what this set holds: another server, holding
/// other links, may take what this one refuses. So no server relies on it
/// to delete another: of an operator key's Revocations of itself, only one
/// whose branch is whole ([`branch_of`]) cuts or displaces another, and of
/// any other group, once held, a Revocation is judged by content alone
/// (row 35 (d)), so a link that comes later, or one that goes, never takes
/// it out of those that decide, nor puts back what it had put out.
fn lies_above_another(view: &View<'_>, s: &Statement) -> bool {
    let Body::Revocation(r) = &s.body else {
        return false;
    };
    if s.header.chain.is_none() {
        return false;
    }
    let signer = s.header.signer;
    let others: Vec<&Statement> = view
        .revocations(&r.subject)
        .into_iter()
        .filter(|x| {
            x.header.signer == signer
                && x.oid() != s.oid()
                && x.header.chain.is_some()
                && matches!(&x.body, Body::Revocation(xr) if xr.subject_kind == r.subject_kind)
        })
        .collect();
    // The lowest `cseq` of the others: no walk need look below it.
    let Some(floor) = others
        .iter()
        .filter_map(|y| y.header.chain.map(|c| c.cseq))
        .min()
    else {
        return false;
    };
    let members: HashSet<Oid> = others.iter().map(|x| x.oid()).collect();
    above_on_branch(view, s, &members, floor)
}

/// Whether the held walk down from chained statement `s` meets one of
/// `members` before it passes `cseq` `floor` or breaks.
fn above_on_branch(view: &View<'_>, s: &Statement, members: &HashSet<Oid>, floor: u64) -> bool {
    let signer = s.header.signer;
    let mut cur = s;
    for _ in 0..SURVIVOR_WALK_STEPS {
        let Some(pos) = cur.header.chain else {
            return false;
        };
        let Some(prev) = pos.cprev else {
            return false;
        };
        let Some(p) = view.get(&prev) else {
            return false;
        };
        if p.header.signer != signer {
            return false;
        }
        let Some(pc) = p.header.chain else {
            return false;
        };
        // A jump in `cseq` breaks the walk, before it meets anything.
        if pc.cseq.saturating_add(1) != pos.cseq {
            return false;
        }
        if members.contains(&p.oid()) {
            return true;
        }
        if pc.cseq <= floor {
            return false;
        }
        cur = p;
    }
    false
}

/// Row 40 (d): what this set holds of the branch below Revocation `s`, of
/// an operator key by itself, down its own `cprev` links ([`walk`]), going
/// on through the links it deleted or refused where it remembers them
/// ([`Ghost`]): another of the key's Revocations of itself on it, held or
/// remembered, makes it [`Branch::Above`]; else, if the walk ends where no
/// later link moves it (the start of the chain, a link of another key, a
/// jump in `cseq`), [`Branch::Whole`]: then no server, whatever it holds,
/// finds `s` above another (b), so a node may cut or delete another on its
/// strength. Else nothing is known yet.
fn branch_of(view: &View<'_>, s: &Statement) -> Option<Branch> {
    let key = s.header.signer;
    let pos = s.header.chain?;
    let is_own = |b: &Body| matches!(b, Body::Revocation(r) if r.subject_kind == revoke::OPERATOR && r.subject == key);
    // From `s`'s own link down, so that a newcomer not held yet is judged
    // as it will be once held; through a link this set deleted or refused
    // as through a held one ([`Index::ghosts`]).
    let mut seen = HashSet::new();
    let mut next = pos.cprev;
    let mut want = pos.cseq.saturating_sub(1);
    let settled = loop {
        let Some(o) = next else { break true };
        if !seen.insert(o) {
            break true;
        }
        let (signer, cseq, cprev, own) = match view.get(&o) {
            Some(p) => match p.header.chain {
                Some(c) => (p.header.signer, c.cseq, c.cprev, is_own(&p.body)),
                // A link of another kind ends the walk as another key's.
                None => break true,
            },
            None => match view.ghost(&o) {
                Some(g) => (g.signer, g.cseq, g.cprev, g.own),
                None => break false,
            },
        };
        // A link of another key, or a jump in `cseq`, ends it where no
        // later link moves it.
        if signer != key || cseq != want {
            break true;
        }
        if own {
            return Some(Branch::Above);
        }
        next = cprev;
        want = cseq.saturating_sub(1);
    };
    settled.then_some(Branch::Whole)
}

/// Row 40 (d): the `cseq` at which walk `w` joins walk `low` (its highest
/// statement on `low`'s run), if `w` shows it.
fn joins_at(view: &View<'_>, w: &Walk, low: &Walk) -> Option<u64> {
    w.run
        .iter()
        .filter(|o| low.run.contains(*o))
        .filter_map(|o| view.get(o).and_then(|s| s.header.chain.map(|c| c.cseq)))
        .max()
}

/// Row 40 (d): whether operator key `op`'s own Revocations of itself
/// (`own`) have, beside the lowest one, [`MAX_OWN_REVOCATION_HEADS`] or
/// more highest ones on a branch: a node may then have let a further one
/// go, so the key is in dispute throughout.
fn own_heads_full(view: &View<'_>, op: &Kid, own: &[&Statement]) -> bool {
    let placed: BTreeSet<(u64, Oid)> = own
        .iter()
        .filter_map(|r| match &r.body {
            Body::Revocation(rv) => rv.last_good,
            _ => None,
        })
        .filter_map(|lg| view.get(&lg))
        .filter(|g| g.header.signer == *op)
        .filter_map(|g| g.header.chain.map(|c| (c.cseq, g.oid())))
        .collect();
    let Some(&(_, low)) = placed.first() else {
        return false;
    };
    let lgs: BTreeSet<Oid> = placed.iter().map(|x| x.1).collect();
    if lgs.len() <= MAX_OWN_REVOCATION_HEADS {
        return false;
    }
    let runs: HashMap<Oid, HashSet<Oid>> =
        lgs.iter().map(|lg| (*lg, walk(view, op, lg).run)).collect();
    let heads = lgs
        .iter()
        .filter(|lg| **lg != low && !lgs.iter().any(|m| m != *lg && runs[m].contains(*lg)))
        .count();
    heads >= MAX_OWN_REVOCATION_HEADS
}

/// Row 40 (c): the held Revocations by keys other than root keys that row
/// 35 (d) keeps in no group (`deciding`) and that nothing kept rests on. A
/// Revocation rests on what it names as `last_good` and, if it revokes an
/// operator key, on the walk
/// down from there (rows 23 and 26): a root key's on all of that walk, one
/// of the key's own on its first `max_run` statements (at most
/// [`MAX_CHAIN_RUN_BYTES`]), as far as a node fetches (row 35 (e)). So one
/// is kept only as the `last_good` of a Revocation that decides, that a
/// root key signed, or that waits for it (`waiting`), or as a link of such
/// a walk of a Revocation that decides or that a root key signed, or as
/// the `last_good` of a key's Revocation of itself kept, until nothing
/// more is: a held one whose `last_good` went would decide again (its
/// place unknown) and have it fetched, and deleted, without end. Intake
/// refuses, from what a peer sends of its own accord, a `last_good` that
/// is a key's Revocation of itself, so such a chain runs on only through
/// links (row 35 (a)) and what a node's own tools or a kit bring. A
/// statement that names one as `cprev` keeps none, so a thief's Revocations that each rest on the one before cannot
/// keep each other. A node deletes the rest, and the keep rule keeps them
/// at no position: not in a run (row 23), not pinned (row 27 (a)), not as
/// fork evidence (row 27 (f)).
fn free_revocations(
    view: &View<'_>,
    deciding: &HashSet<Oid>,
    waiting: &HashSet<Oid>,
    max_run: u64,
) -> HashSet<Oid> {
    let candidates: Vec<Oid> = view
        .all_revocations()
        .into_iter()
        .filter(|r| view.root_key(&r.header.signer).is_none() && !deciding.contains(&r.oid()))
        .map(Statement::oid)
        .collect();
    if candidates.is_empty() {
        return HashSet::new();
    }
    let mut kept: HashSet<Oid> = waiting.clone();
    for r in view.all_revocations() {
        let Body::Revocation(rv) = &r.body else {
            continue;
        };
        let by_root = view.root_key(&r.header.signer).is_some();
        if !by_root && !deciding.contains(&r.oid()) {
            continue;
        }
        let Some(lg) = rv.last_good else { continue };
        kept.insert(lg);
        // A walk passes only statements of the revoked key.
        if rv.subject_kind == revoke::OPERATOR {
            let limit = (!by_root).then_some(max_run);
            kept.extend(walk_down(view, &rv.subject, &lg, limit));
        }
    }
    let candidate: HashSet<Oid> = candidates.iter().copied().collect();
    let own: Vec<(Oid, Oid)> = view
        .all_revocations()
        .into_iter()
        .filter_map(|r| match &r.body {
            Body::Revocation(rv)
                if rv.subject_kind == revoke::OPERATOR && rv.subject == r.header.signer =>
            {
                rv.last_good.map(|lg| (r.oid(), lg))
            }
            _ => None,
        })
        .collect();
    loop {
        let mut grew = false;
        for (o, lg) in &own {
            if (!candidate.contains(o) || kept.contains(o)) && kept.insert(*lg) {
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    candidates
        .into_iter()
        .filter(|o| !kept.contains(o))
        .collect()
}

/// The held statements of `key` on the walk down from `from` (as
/// [`walk`]), at most `limit` of them and [`MAX_CHAIN_RUN_BYTES`] when a
/// limit is given (row 35 (e)).
fn walk_down(view: &View<'_>, key: &Kid, from: &Oid, limit: Option<u64>) -> Vec<Oid> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut bytes = 0u64;
    let mut next = Some(*from);
    let mut want: Option<u64> = None;
    while let Some(o) = next {
        let Some(cur) = view.get(&o) else { break };
        if cur.header.signer != *key || !seen.insert(o) {
            break;
        }
        let Some(pos) = cur.header.chain else { break };
        // A jump in `cseq` ends it, as it ends [`walk`].
        if want.is_some_and(|w| w != pos.cseq) {
            break;
        }
        want = Some(pos.cseq.saturating_sub(1));
        if let Some(n) = limit
            && (out.len() as u64 >= n || bytes >= MAX_CHAIN_RUN_BYTES)
        {
            break;
        }
        out.push(o);
        bytes = bytes.saturating_add(cur.obj.body().len() as u64);
        next = pos.cprev;
    }
    out
}

/// Row 35 (e): whether a walk down from a `last_good` already holds
/// `max_chain_run` statements of its key, or [`MAX_CHAIN_RUN_BYTES`]: the
/// node fetches no more of it, and treats the next link as one no peer
/// holds.
fn run_too_long(view: &View<'_>, w: &Walk, p: &Params) -> bool {
    if w.run.len() as u64 >= p.max_chain_run {
        return true;
    }
    let bytes: u64 = w
        .run
        .iter()
        .filter_map(|o| view.get(o))
        .map(|s| s.obj.body().len() as u64)
        .sum();
    bytes >= MAX_CHAIN_RUN_BYTES
}

/// Every operator key some held Revocation names, sorted.
fn revoked_operator_keys(view: &View<'_>) -> Vec<Kid> {
    let mut keys: Vec<Kid> = view
        .all_revocations()
        .into_iter()
        .filter_map(|r| match &r.body {
            Body::Revocation(rv) if rv.subject_kind == revoke::OPERATOR => Some(rv.subject),
            _ => None,
        })
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

/// Each key's held chain statements, listed once and shared by every
/// [`Undecided`] of the key.
#[derive(Default)]
struct HeldChains(HashMap<Kid, Arc<[(u64, Oid)]>>);

impl HeldChains {
    /// The held chain statements of `key` at or below `cseq`.
    fn at_or_below(&mut self, view: &View<'_>, key: &Kid, cseq: u64) -> Undecided {
        let chain = self
            .0
            .entry(*key)
            .or_insert_with(|| {
                let mut v: Vec<(u64, Oid)> = view
                    .chain(key)
                    .into_iter()
                    .filter(|s| s.header.signer == *key)
                    .filter_map(|s| s.header.chain.map(|p| (p.cseq, s.oid())))
                    .collect();
                v.sort();
                v.dedup();
                v.into()
            })
            .clone();
        let len = chain.partition_point(|(c, _)| *c <= cseq);
        Undecided { chain, len }
    }
}

/// A revoked key's held statements that a missing link leaves undecided
/// (§6.8 "Chain links"): those of its chain at or below a position, in
/// chain order (`cseq`, then `oid`). Every link of one key shares one list
/// of the key's chain, so thousands of links of a long chain take the
/// chain once, not once each.
#[derive(Clone, Default)]
pub struct Undecided {
    /// The key's held chain statements, by `cseq` then `oid`.
    chain: Arc<[(u64, Oid)]>,
    /// How many of them, from the lowest, are undecided.
    len: usize,
}

impl Undecided {
    /// How many statements are undecided.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether none is.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The undecided statements, in chain order.
    pub fn iter(&self) -> impl Iterator<Item = &Oid> {
        self.chain[..self.len].iter().map(|(_, o)| o)
    }

    /// Whether `oid` is among them.
    pub fn contains(&self, oid: &Oid) -> bool {
        self.iter().any(|o| o == oid)
    }

    /// The undecided statements, sorted by `oid`.
    pub fn to_sorted_vec(&self) -> Vec<Oid> {
        let mut v: Vec<Oid> = self.iter().copied().collect();
        v.sort();
        v
    }

    /// Whether both list the same statements. Each pair of shared chains
    /// is compared once, however many links share them: `common` keeps,
    /// for each pair already compared, how many statements they agree on
    /// from the lowest.
    fn same_as(&self, other: &Self, common: &mut HashMap<(usize, usize), usize>) -> bool {
        if self.len != other.len {
            return false;
        }
        if Arc::ptr_eq(&self.chain, &other.chain) {
            return true;
        }
        let pair = (
            Arc::as_ptr(&self.chain).cast::<()>() as usize,
            Arc::as_ptr(&other.chain).cast::<()>() as usize,
        );
        let agree = *common.entry(pair).or_insert_with(|| {
            self.chain
                .iter()
                .zip(other.chain.iter())
                .take_while(|(a, b)| a == b)
                .count()
        });
        self.len <= agree
    }
}

impl PartialEq for Undecided {
    fn eq(&self, other: &Self) -> bool {
        self.same_as(other, &mut HashMap::new())
    }
}

impl Eq for Undecided {}

impl std::fmt::Debug for Undecided {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// What a walk's unknown part asks of the node (§6.8, design v1.4 rows 27
/// and 33 (d)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unknown {
    /// A link to fetch: an alert only if no Ready peer holds it.
    Fetch,
    /// No fetch would settle it: alert operators.
    Alert,
    /// Below a link the keep rule released: gone everywhere, and neither
    /// asked for nor alerted on.
    Released,
}

/// Something about a revoked operator key's chain to alert operators about
/// (§6.8, design v1.4 row 26), besides a missing link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainAlert {
    /// The revoked operator key.
    pub key: Kid,
    /// For a dispute, the key's own Revocations that disagree; for a walk
    /// that ends at a link signed by another key, the Revocation and that
    /// link.
    pub evidence: Vec<Oid>,
    /// The key's held statements it leaves undecided.
    pub undecided: Vec<Oid>,
}

/// Who sent a key's waiting Revocation of itself, as the fetch order
/// takes turns by it within the key (design v1.4 row 35 (e)). In each turn
/// the node itself and a kit come first, then the other peers, then the
/// key's own: the key itself and the nodes holding a NodeCert it signed,
/// which a thief of an operator key can mint at will. Each kind in node id
/// order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Sender {
    /// The node itself (its operator's tools) or a join kit.
    Own,
    /// An allied peer that is neither the key nor certified by it.
    Other(NodeId),
    /// The key itself, or a node with a NodeCert the key signed.
    Under(NodeId),
}

impl Sender {
    /// `from`, a sender of a Revocation of `key` by itself, as `view`
    /// sees it.
    fn of(view: &View<'_>, key: &Kid, from: &Source) -> Self {
        let Some(p) = from.peer() else {
            return Self::Own;
        };
        if p == *key || view.node_certs(&p).iter().any(|c| c.header.signer == *key) {
            Self::Under(p)
        } else {
            Self::Other(p)
        }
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
    /// The key's held statements left undecided until it arrives, shared
    /// with the key's other links.
    pub undecided: Undecided,
    /// What names it: a walk down a revoked key's chain, or a key's
    /// Revocation of itself that waits for it.
    pub kind: LinkKind,
    /// For a [`LinkKind::LastGood`], who sent the key's Revocations of
    /// itself that wait for it, sorted, without repeats; for a walk link,
    /// none. Sets the order within the key ([`MissingLink::fetch_order`]),
    /// and is no evidence: an alert leaves it out.
    pub senders: Vec<Sender>,
    /// The keys with standing that vouch for `key`: `key` itself when it
    /// is a root key or holds an OperatorCert, otherwise the operators and
    /// endorsers of the anchored NodeCerts that make it known (design v1.4
    /// row 35 (e)); sorted, without repeats; [`NO_VOUCHER`] when none is
    /// held. Sets the groups that take turns ([`MissingLink::fetch_order`]);
    /// empty, as in a link built by hand, counts as `key` itself. No
    /// evidence: an alert leaves it out.
    pub vouchers: Vec<Kid>,
}

/// The group, in [`MissingLink::vouchers`], of the keys that no key with
/// standing vouches for (design v1.4 row 35 (e)), such as an operator key
/// known only from a root key's Revocation of it, or a key whose anchors
/// are gone. They share its turns, so such keys take one place of each
/// kind a turn between them, after every other group. No key's id is all
/// ones but by a hash preimage.
pub const NO_VOUCHER: Kid = Kid([0xff; 32]);

/// What names a [`MissingLink`], which sets the order it is asked for in
/// ([`MissingLink::fetch_order`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinkKind {
    /// A walk down a revoked operator key's chain, from the `last_good` of
    /// a Revocation that decides, breaks at it (row 23).
    Walk,
    /// It is the `last_good` that a key's Revocation of itself waits for
    /// (row 35 (d)). Any certified key can name any bytes here, so in each
    /// turn these are asked for after the walk links.
    LastGood,
}

impl MissingLink {
    /// How many statement ids `links` keep in memory as evidence: each
    /// chain that links share once, and one place a link. Bounded by the
    /// chains the node holds plus the links, however many links share a
    /// chain.
    pub fn held_size(links: &[MissingLink]) -> usize {
        let mut chains = HashSet::new();
        links.len()
            + links
                .iter()
                .filter(|m| chains.insert(Arc::as_ptr(&m.undecided.chain).cast::<()>() as usize))
                .map(|m| m.undecided.chain.len())
                .sum::<usize>()
    }

    /// Whether `a` and `b` are equal, as `a == b` is, in time bounded by
    /// their lengths plus the chains they share, however many links share
    /// each chain: a node compares its alert with the new one each round
    /// with this. `a == b` compares each link's statements afresh, so on
    /// lists built in different rounds it takes links times chain.
    pub fn same_lists(a: &[MissingLink], b: &[MissingLink]) -> bool {
        let mut common = HashMap::new();
        a.len() == b.len()
            && a.iter().zip(b).all(|(x, y)| {
                x.oid == y.oid
                    && x.key == y.key
                    && x.last_good == y.last_good
                    && x.kind == y.kind
                    && x.senders == y.senders
                    && x.vouchers == y.vouchers
                    && x.undecided.same_as(&y.undecided, &mut common)
            })
    }

    /// The order to ask for `links` in, without repeats (design v1.4 row
    /// 35 (e)): in turns by the keys with standing that vouch for each
    /// link's key (its [`MissingLink::vouchers`]), each turn the next walk
    /// link of each such key's group, then the next `last_good` of each
    /// such key's group that a Revocation of a key by itself waits for
    /// (groups in id order, so [`NO_VOUCHER`] last). A link is in the group
    /// of each key that
    /// vouches for its key, and each turn of a list takes its next `oid`
    /// not already taken, so each `oid` comes once, at its first place.
    /// Within a group the group's own key's links take every other place,
    /// its first place first, and the other keys' links go in turns by key,
    /// in id order, in the places between (a key's walk links in `oid`
    /// order). A key's `last_good`s go in turns of their own, by the
    /// [`Sender`]s of the Revocations that wait for them: each of the key's
    /// turns takes the next of each sender's (senders in [`Sender`] order,
    /// a sender's own in `oid` order).
    ///
    /// So a group takes at most one place of each kind in a turn, however
    /// many keys vouched for by it name links and wherever their `oid`s
    /// sort: a thief of one operator key who mints thousands of node keys
    /// or operator keys, each naming made-up `last_good`s or breaking its
    /// own chain on purpose, fills only that key's group, and pushes no
    /// other group's first link of either kind past the first turn. A key
    /// it adds itself to as a voucher, by endorsing it, gains a place and
    /// loses none. Within a key, a sender's thousands push no other
    /// sender's first `last_good` past the key's first turn of senders: a
    /// thief of the key who signs Revocations of it, each naming a made-up
    /// `last_good`, fills only the turns of the peers it sends from, so the
    /// `last_good` of the key's honest Revocation of itself is asked for
    /// once each sender ahead of an honest one has had a place. A peer is
    /// one sender however many objects it sends, and a node the key
    /// certified (which a thief of an operator key can mint) comes after
    /// every other.
    ///
    /// The keys a thief mints under a stolen operator key share that key's
    /// group, and so does the key's own honest Revocation of itself. So
    /// that they cannot push it back, the group's own key has every other
    /// place of its group: the thief's thousands of keys take one place
    /// between two of its own, and its honest `last_good` is asked for by
    /// the group's place 2p - 1, where p is its place in the key's own
    /// turns of senders (both counted from 1). The group's other keys come at most about twice
    /// as late as they would without it, and only while its own key has
    /// links waiting.
    pub fn fetch_order(links: &[MissingLink]) -> Vec<Oid> {
        type Keys<T> = BTreeMap<Kid, BTreeMap<Kid, T>>;
        let mut walks: Keys<Vec<Oid>> = BTreeMap::new();
        let mut last_goods: Keys<BTreeMap<Sender, Vec<Oid>>> = BTreeMap::new();
        for m in links {
            // A link built without vouchers counts as its key's own.
            let vouchers = if m.vouchers.is_empty() {
                std::slice::from_ref(&m.key)
            } else {
                &m.vouchers[..]
            };
            for v in vouchers {
                match m.kind {
                    LinkKind::Walk => walks
                        .entry(*v)
                        .or_default()
                        .entry(m.key)
                        .or_default()
                        .push(m.oid),
                    LinkKind::LastGood => {
                        let by = last_goods.entry(*v).or_default().entry(m.key).or_default();
                        // Every waiting Revocation has a sender; one built
                        // without counts as the node's own.
                        if m.senders.is_empty() {
                            by.entry(Sender::Own).or_default().push(m.oid);
                        }
                        for s in &m.senders {
                            by.entry(*s).or_default().push(m.oid);
                        }
                    }
                }
            }
        }
        let sorted = |mut v: Vec<Oid>| {
            v.sort();
            v
        };
        // A group's own key in every other place, the group's other keys
        // in turns in the places between.
        let group = |v: Kid, mut keys: BTreeMap<Kid, Vec<Oid>>| {
            let own = keys.remove(&v);
            let others = in_turns(vec![keys.into_values().collect()]);
            in_turns(vec![own.into_iter().chain([others]).collect()])
        };
        let walks: Vec<Vec<Oid>> = walks
            .into_iter()
            .map(|(v, keys)| {
                let keys = keys.into_iter().map(|(k, l)| (k, sorted(l))).collect();
                group(v, keys)
            })
            .collect();
        let last_goods: Vec<Vec<Oid>> = last_goods
            .into_iter()
            .map(|(v, keys)| {
                let keys = keys
                    .into_iter()
                    .map(|(k, by)| (k, in_turns(vec![by.into_values().map(sorted).collect()])))
                    .collect();
                group(v, keys)
            })
            .collect();
        in_turns(vec![walks, last_goods])
    }
}

/// `groups` of lists, in turns: each turn takes, group after group, the
/// next `oid` of each list in that group that is not already taken; a list
/// with none left drops out. Each `oid` comes once, at its first place.
fn in_turns(groups: Vec<Vec<Vec<Oid>>>) -> Vec<Oid> {
    let mut groups: Vec<Vec<std::vec::IntoIter<Oid>>> = groups
        .into_iter()
        .map(|g| g.into_iter().map(Vec::into_iter).collect())
        .collect();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    while groups.iter().any(|g| !g.is_empty()) {
        for lists in &mut groups {
            lists.retain_mut(|l| match l.find(|o| !seen.contains(o)) {
                Some(o) => {
                    seen.insert(o);
                    out.push(o);
                    true
                }
                None => false,
            });
        }
    }
    out
}

/// A waiting revocation or vote found, while judging a mode-4 bundle, to
/// be one that can never verify: its signature fails under the key its
/// signer's id names, or its sequence fields do not fit that signer (a
/// deterministic error once the signer resolves). Drop it with
/// [`TrustSet::discard_waiting`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NeverVerifies {
    pub oid: Oid,
    key: PublicKey,
    why: Never,
}

/// Why a waiting entry can never verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Never {
    Signature,
    Signer,
}

/// Whether a Revocation's sequence fields do not fit its signer, when that
/// signer is not a root key (design §3.2, §6.8): a node's own Revocation
/// carries none, an operator's carries them. Resolving such a signer
/// always fails, so a waiting one never verifies.
fn sequence_misfit(s: &Statement) -> bool {
    match &s.body {
        Body::Revocation(r) if r.subject_kind == revoke::NODE => {
            s.header.chain.is_some() != (s.header.signer != r.subject)
        }
        Body::Revocation(r)
            if r.subject_kind == revoke::OPERATOR && s.header.signer == r.subject =>
        {
            s.header.chain.is_none()
        }
        _ => false,
    }
}

impl std::fmt::Debug for NeverVerifies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NeverVerifies({})", self.oid)
    }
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
    /// Waiting entries the bundle's keys showed can never verify.
    discard: Vec<NeverVerifies>,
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

    /// Waiting revocations and votes that the bundle's keys showed can
    /// never verify, for [`TrustSet::discard_waiting`] (finding M2 of the
    /// review of pull request #13).
    pub fn discard(&self) -> Vec<NeverVerifies> {
        self.discard.clone()
    }

    /// What to store even when the session is refused (§6.6): every waiting
    /// revocation or vote the bundle resolved, with the bundle's verified
    /// certificates that resolved it. For an operator's revocation of a
    /// node, also the bundle's endorsements of that operator's NodeCerts of
    /// the node, with their endorsers' OperatorCerts, which §6.8's test
    /// needs and which travel with it (design v1.4 row 22; finding F7 of
    /// the review of pull request #13), and, for such a NodeCert that
    /// renews another, the bundle's renewal part of it (its earlier
    /// NodeCerts, their renewers' endorsements and OperatorCerts). Empty
    /// when none was resolved.
    pub fn resolved_objects(&self) -> Vec<SignedObject> {
        if self.resolved.is_empty() {
            return Vec::new();
        }
        let stmts = || {
            self.extra
                .order
                .iter()
                .filter_map(|o| self.extra.stmts.get(o))
        };
        let certs: HashSet<Oid> = stmts()
            .filter(|s| {
                let names = Resolves::of(s);
                matches!(s.body, Body::NodeCert(_) | Body::OperatorCert(_))
                    && self.resolved.iter().any(|(_, k)| names.names(k))
            })
            .map(|s| s.oid())
            .collect();
        // The endorsements of a resolving NodeCert: for an operator's
        // revocation of its node, which §6.8's test needs, and for any
        // other, the anchor without which the NodeCert gives its node and
        // operator key no standing (design v1.4 row 35 (a): a resolver is
        // stored only with its Endorsements).
        let vouching: HashSet<Oid> = stmts()
            .filter(|e| match &e.body {
                Body::Endorsement(en) => self.extra.stmts.get(&en.subject).is_some_and(|c| {
                    certs.contains(&en.subject)
                        && matches!(&c.body, Body::NodeCert(n) if is_node_endorsement(e, &n.node_id()))
                }),
                _ => false,
            })
            .map(|s| s.oid())
            .collect();
        let endorsers: HashSet<Kid> = vouching
            .iter()
            .filter_map(|o| self.extra.stmts.get(o))
            .map(|e| e.header.signer)
            .collect();
        // For a resolving NodeCert that renews another, its renewal part
        // from the bundle (its earlier NodeCerts with the renewers'
        // endorsements and OperatorCerts), which travels with it in kit
        // key 7 and keeps the renewal's endorsements outside the quota
        // (design v1.4 rows 17 and 25 (a); the review of pull request #20).
        let view = View {
            layers: [Some(&self.base.index), Some(&self.extra)],
        };
        let renewal: HashSet<Oid> = stmts()
            .filter(|c| {
                certs.contains(&c.oid())
                    && matches!(&c.body, Body::NodeCert(n)
                    if self.resolved.iter().any(|(_, k)| {
                        *k == WaitKey::NodeBy(n.node_id(), c.header.signer)
                    }))
            })
            .flat_map(|c| view.renewal_part(c))
            .map(Statement::oid)
            .collect();
        stmts()
            .filter(|s| {
                let oid = s.oid();
                self.resolved.iter().any(|(r, _)| *r == oid)
                    || certs.contains(&oid)
                    || vouching.contains(&oid)
                    || renewal.contains(&oid)
                    || matches!(&s.body, Body::OperatorCert(o)
                        if endorsers.contains(&crate::ids::kid(crate::ids::KeyAlg::Ed25519, &o.op_pk)))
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

    /// The bundle's verified Endorsements that name `cert`, and whether
    /// one is held already (design v1.4 row 35 (a): a bundle's NodeCert is
    /// stored only with its Endorsements).
    pub fn endorsements_naming(&self, cert: &Oid) -> (Vec<Oid>, bool) {
        let bundle = self
            .extra
            .endorsements
            .get(cert)
            .cloned()
            .unwrap_or_default();
        (bundle, self.base.view().anchored(cert))
    }

    /// Whether `cert` is a NodeCert that renews a NodeCert held here,
    /// signed by the same operator key: a renewal whose endorsements have
    /// not come yet, which the bundle may start with (row 25 (f)). A thief
    /// of the node's key alone cannot sign one.
    pub fn renews_held(&self, cert: &SignedObject) -> bool {
        let Ok(s) = Statement::parse(cert.clone(), Some(&self.base.mesh)) else {
            return false;
        };
        let Body::NodeCert(n) = &s.body else {
            return false;
        };
        n.renews.and_then(|r| self.base.get(&r)).is_some_and(|old| {
            old.header.signer == s.header.signer && matches!(old.body, Body::NodeCert(_))
        })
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
    /// root, by itself, or by an operator that signed, earlier in its own
    /// chain, a NodeCert of the node that a quorum had vouched for at the
    /// Revocation's own date (§6.8, rule K), in a statement that still
    /// counts. Only this gives 0x11. A NodeCert that its own operator's
    /// Revocation strikes without that test is
    /// `NotAllied(STRUCK_BY_ITS_OPERATOR)`, and one that its operator's
    /// revocation excludes is `NotAllied` too: both 0x10 (design v1.4 row
    /// 25 (e)).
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

/// One suspension question: subject, kind, at, votes before, and whether
/// an undecided vote counts toward it (design v1.4 row 33 (a)).
#[cfg(any(test, feature = "plan-check"))]
type SuspensionAsk = (Kid, u64, u64, u64, bool);

/// The votes against one subject of one kind, judged as far as asked, kept
/// by a judge ([`Judge::vote_run`]).
type SharedVoteRun<'a> = Rc<RefCell<suspension::VoteRun<&'a Statement>>>;

/// For each of one key's votes, how many of its earlier listed ones fall in
/// the quota window ([`suspension::earlier_votes`]).
type EarlierVotes = Rc<HashMap<Oid, u64>>;

/// The allied rule evaluated over a view at one mesh time.
pub struct Judge<'a> {
    view: View<'a>,
    tau: u64,
    clock: ClockState,
    root: Arc<RootView>,
    params: Params,
    tol: u64,
    /// The votes against each subject, by (subject, kind, whether an
    /// undecided vote counts toward the suspension), judged as far as
    /// asked ([`suspension::VoteRun`]).
    vote_runs: RefCell<HashMap<(Kid, u64, bool), SharedVoteRun<'a>>>,
    /// For each key's votes, by (signer, whether an undecided vote counts
    /// toward the suspension asked), how many of its earlier listed votes
    /// fall in the quota window ([`suspension::earlier_votes`]).
    vote_quotas: RefCell<HashMap<(Kid, bool), EarlierVotes>>,
    /// Suspension answers by [`SuspensionAsk`], on the reference
    /// ([`Self::suspended_reference`]).
    #[cfg(any(test, feature = "plan-check"))]
    suspensions: RefCell<HashMap<SuspensionAsk, bool>>,
    /// What this judge, its twins and the judges dated from it share: all
    /// that the view alone decides ([`Shared`]).
    shared: Rc<Shared<'a>>,
    /// Rule 3's quota for each operator key's renewals, judged here
    /// ([`tally::Sweep`]): built when first needed, for a key whose
    /// renewals' listing turns on an earlier endorsement's count.
    sweeps: RefCell<HashMap<Kid, Rc<tally::Sweep>>>,
    /// Each operator key's endorsements, judged once per judge the way they
    /// were before [`tally::ChainTally`]: only on a reference judge
    /// ([`Self::reference`]).
    #[cfg(any(test, feature = "plan-check"))]
    tallies: RefCell<HashMap<Kid, Arc<HashMap<Oid, Tally>>>>,
    /// A judge built the way judges were before they shared what the view
    /// decides: every twin and dated judge with caches of its own, and each
    /// key's endorsements judged whole, once per judge. The reference that
    /// tests and the `plan-check` feature hold the sharing judge to.
    #[cfg(any(test, feature = "plan-check"))]
    reference: bool,
    /// Judges as if every undecided statement a node Revocation relies on
    /// counted (§6.8 "Chain links"): only the twin of [`Self::lenient`].
    lenient: bool,
    /// That twin, built when first needed and only when some key has
    /// undecided statements.
    lenient_twin: OnceCell<Box<Judge<'a>>>,
    mesh: MeshId,
    /// The same view and τ judged as if synced. Built when first needed by
    /// a judge whose clock is not synced.
    synced: OnceCell<Box<Judge<'a>>>,
    /// §6.8's test of an operator's node Revocation, by (NodeCert,
    /// Revocation): whether that NodeCert gave the Revocation rule K's
    /// power (design v1.4 rows 22, 25 (b) and 27 (d)).
    vouching: RefCell<HashMap<(Oid, Oid), bool>>,
    /// The `hlc` of the node Revocation this judge is dated for
    /// ([`Self::as_of`]), on such a judge and its synced twins: rule 3's
    /// [`tally::Sweep`] of a key's renewals may then be shared with the
    /// latest date that judges them alike ([`Shared::tops`]).
    dated: Option<u64>,
}

/// What every judge of one view shares, whatever its τ, clock state,
/// leniency or root view: each answer here is decided by the held
/// statements alone. A judge hands it to its twins and to the judges it
/// dates for §6.8's test of each operator's node Revocation
/// ([`Judge::as_of`]), so that test, asked once for each such Revocation,
/// reads each key's chain once, not once a Revocation: a thief of one
/// operator key that signs NodeCerts, endorsements and node Revocations
/// would otherwise make every judgement cost Revocations times chain.
#[derive(Default)]
struct Shared<'a> {
    /// Each key's fork point: every statement of a chain asks it.
    forks: RefCell<HashMap<Kid, Option<u64>>>,
    /// Each revoked operator key whose own Revocations of itself hold
    /// [`MAX_OWN_REVOCATION_HEADS`] highest ones on a branch (row 40 (d)).
    own_heads_full: RefCell<HashMap<Kid, bool>>,
    /// Each walk down a revoked key's chain from a `last_good` (rows 23 and
    /// 26).
    walks: RefCell<HashMap<(Kid, Oid), Arc<Walk>>>,
    /// Revoked operator keys with undecided statements: a walk that breaks,
    /// or own Revocations that disagree (rows 23 and 26). It reads no clock
    /// state (each judge read it from its synced twin).
    gapped: OnceCell<HashSet<Kid>>,
    /// The root view of the whole held Charter chain, whatever τ and the
    /// clock state, for §6.8's test as of a Revocation's date (design v1.4
    /// row 33 (b)).
    full_root: OnceCell<Arc<RootView>>,
    /// [`Judge::deciding`] by operator key: every Revocation of a revoked
    /// key asks it, and each answer reads all the key's Revocations.
    deciding: RefCell<HashMap<Kid, (Vec<&'a Statement>, bool)>>,
    /// [`Judge::op_chain`] by statement: it reads the key's Revocations,
    /// walks and fork point, never τ.
    verdicts: RefCell<HashMap<Oid, ChainVerdict>>,
    /// [`Judge::quota_schedule`], read from the whole Charter chain.
    schedule: OnceCell<Vec<(u64, u64, u64)>>,
    /// What each operator key's endorsements give rule 3 whatever τ, by key
    /// and leniency ([`tally::ChainTally`]).
    tallies: RefCell<HashMap<(Kid, bool), Rc<tally::ChainTally<'a>>>>,
    /// The dates at which a judge dated for §6.8's test may judge an
    /// endorsement's signer otherwise ([`tally::DateClasses`]).
    dates: OnceCell<tally::DateClasses>,
    /// [`tally::ClassSweep`] by key, leniency and class of dates.
    tops: RefCell<HashMap<tally::ClassKey, tally::ClassSweep>>,
}

/// One endorsement in its signer's chain (§6.6 rule 3), as the reference
/// `Judge::tallies` judges it.
#[cfg(any(test, feature = "plan-check"))]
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

/// The `endorse_quota` and `quota_window` in force at `hlc` in a
/// [`Judge::quota_schedule`]: those of the last Charter on the chain that
/// has taken force by `hlc`, else genesis's, as [`Judge::params_at`] finds
/// it. The schedule is in chain order and dated by when each Charter takes
/// force ([`Judge::in_force`]), so its dates never fall: a new root key's
/// first Charter dated before the Charter that brought the key in takes
/// force with that Charter, not before it (design v1.4 row 33, settled
/// after pull request #32).
fn quota_at(schedule: &[(u64, u64, u64)], hlc: u64) -> (u64, u64) {
    let (_, q, w) = schedule
        .iter()
        .rev()
        .find(|(ch, _, _)| *ch <= hlc)
        .or(schedule.first())
        .copied()
        .unwrap_or_default();
    (q, w)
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

/// Where a walk down a key's chain from a `last_good` stopped (design v1.4
/// rows 23 and 26 (d)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WalkEnd {
    /// Every link from `last_good` down to the start of the chain is held.
    Complete,
    /// The link at this `cseq`, with this oid, is not held: statements at
    /// or below that position are neither proven in the chain nor out of
    /// it until it is fetched.
    Missing(u64, Oid),
    /// `last_good` itself is not held: nothing of the key is decided until
    /// it is fetched.
    NoHead(Oid),
    /// The link at this `cseq` is held but signed by another key (row 26
    /// (d)), or sits at another `cseq` (row 40 (b)): the walk ends there as
    /// at a link that is never fetched.
    Foreign(u64, Oid),
    /// `last_good` is held but is not a chain statement of the revoked key
    /// (row 26 (d)): nothing of the key is decided by this walk.
    ForeignHead(Oid),
}

impl WalkEnd {
    /// The highest `cseq` this walk leaves undecided (`u64::MAX` when it
    /// decides nothing), or `None` when the walk is whole.
    fn undecided_to(self) -> Option<u64> {
        match self {
            Self::Complete => None,
            Self::Missing(m, _) | Self::Foreign(m, _) => Some(m),
            Self::NoHead(_) | Self::ForeignHead(_) => Some(u64::MAX),
        }
    }
}

/// A walk down `key`'s chain from a `last_good`: the held statements of
/// that key on it, and where it stopped.
#[derive(Debug)]
struct Walk {
    run: HashSet<Oid>,
    end: WalkEnd,
}

/// Walks down from `from` along `cprev` links signed by `key` (design v1.4
/// rows 23 and 26 (d)): a `last_good` or a link signed by another key, or
/// at a `cseq` other than one below (row 40 (b)), ends the walk like a
/// link that is never fetched.
fn walk(view: &View<'_>, key: &Kid, from: &Oid) -> Walk {
    let mut run = HashSet::new();
    let ours = |s: &Statement| s.header.signer == *key && s.header.chain.is_some();
    let Some(mut cur) = view.get(from) else {
        return Walk {
            run,
            end: WalkEnd::NoHead(*from),
        };
    };
    if !ours(cur) {
        return Walk {
            run,
            end: WalkEnd::ForeignHead(*from),
        };
    }
    let end = loop {
        if !run.insert(cur.oid()) {
            break WalkEnd::Complete;
        }
        let Some(pos) = cur.header.chain else {
            break WalkEnd::Complete;
        };
        let Some(prev) = pos.cprev else {
            break WalkEnd::Complete;
        };
        match view.get(&prev) {
            None => break WalkEnd::Missing(pos.cseq.saturating_sub(1), prev),
            Some(p) if !ours(p) => break WalkEnd::Foreign(pos.cseq.saturating_sub(1), prev),
            // `cprev` names the statement at `cseq` − 1 (§3.2 key 7): one
            // at another `cseq` ends the walk as a link of another key does
            // (row 40 (b)), so no walk climbs back up through it.
            Some(p) if p.header.chain.map(|c| c.cseq.saturating_add(1)) != Some(pos.cseq) => {
                break WalkEnd::Foreign(pos.cseq.saturating_sub(1), prev);
            }
            Some(p) => cur = p,
        }
    };
    Walk { run, end }
}

/// Where one deciding Revocation's walk places a statement of the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// On the walk: in the run up to its `last_good`.
    On,
    /// Proven off the run.
    Off,
    /// At or below where the walk stopped: not known yet.
    Unknown,
}

fn place(w: &Walk, s: &Statement, cseq: u64) -> Place {
    if w.run.contains(&s.oid()) {
        Place::On
    } else if w.end.undecided_to().is_some_and(|m| cseq <= m) {
        Place::Unknown
    } else {
        Place::Off
    }
}

/// How a statement of an operator key stands in its chain (§6.6 rule 3,
/// §6.8 "Chain links" and "A revoked operator key's own word"; design v1.4
/// rows 23 and 26).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChainVerdict {
    /// In the counting part of the chain.
    Counts,
    /// Proven outside it: past a fork, or off the run that decides.
    Excluded,
    /// Neither proven in nor out: below a link not held (or under a
    /// `last_good` not held, or one signed by another key), or the key's
    /// own Revocations disagree about it. It adds no trust, but a node
    /// Revocation that relies on it holds its node back.
    Undecided,
}

/// The [`NodeStatus::NotAllied`] reason of a node held back (design v1.4
/// rows 23, 26 and 33): a revocation of it relies on undecided statements,
/// behind a missing chain link that [`TrustSet::missing_links`] names, in
/// a revoked operator key's own dispute that only a root Revocation of the
/// key settles, or below a `last_good` that no fetch will bring (both
/// raise [`TrustSet::chain_alerts`]); or a join kit's key 9 named it, and
/// the first trust sync has not brought what the kit left out. Refused with
/// 0x10, never 0x11.
pub const HELD_BACK: &str = "held back: a revocation of it rests on undecided statements";

/// The [`NodeStatus::NotAllied`] reason of a NodeCert struck by its own
/// signer's node Revocation, one that fails §6.8's second part and so does
/// not count against the node (design v1.4 row 25 (e)): refused with 0x10.
pub const STRUCK_BY_ITS_OPERATOR: &str = "NodeCert revoked by its own operator";

/// One key's Endorsements, or its SuspensionVotes, for the keep plan's
/// quota rule (design v1.4 rows 27 (f) and 33 (e)): a live one keeps each
/// of the key's earlier ones (lower `cseq`) whose quota window it falls in
/// (the window's end, `hlc` plus the window, above its `hlc`).
///
/// Asked once for every live one, a scan of all the earlier ones costs
/// the square of the key's chain. Here each is found once: a max tree
/// over the window ends, in `cseq` order, hands over every one below a
/// `cseq` whose end lies above an `hlc`, and takes it out, since a second
/// keep changes nothing. A key's statements cost their number times its
/// logarithm, whatever order the plan asks in.
#[derive(Default)]
struct QuotaRun {
    /// `(cseq, window end, oid)`, sorted once [`Self::seal`]ed.
    items: Vec<(u64, u64, Oid)>,
    /// A max tree over the window ends: leaf `size + i` is item `i`'s, 0
    /// once taken out (an end of 0 lies above no `hlc`).
    tree: Vec<u64>,
    size: usize,
}

impl QuotaRun {
    fn push(&mut self, cseq: u64, end: u64, oid: Oid) {
        self.items.push((cseq, end, oid));
    }

    fn seal(&mut self) {
        self.items.sort();
        self.size = self.items.len().next_power_of_two();
        self.tree = vec![0; 2 * self.size];
        for (i, (_, end, _)) in self.items.iter().enumerate() {
            self.tree[self.size + i] = *end;
        }
        for i in (1..self.size).rev() {
            self.tree[i] = self.tree[2 * i].max(self.tree[2 * i + 1]);
        }
    }

    /// Hands `keep` each item not yet handed over with a `cseq` below
    /// `cseq` and a window end above `hlc`, lowest `cseq` first.
    fn take_below(&mut self, cseq: u64, hlc: u64, mut keep: impl FnMut(Oid)) {
        let end = self.items.partition_point(|x| x.0 < cseq);
        if end == 0 {
            return;
        }
        let mut taken = Vec::new();
        // Nodes as (index, first leaf, past the last leaf).
        let mut stack = vec![(1, 0, self.size)];
        while let Some((n, lo, hi)) = stack.pop() {
            if lo >= end || self.tree[n] <= hlc {
                continue;
            }
            if n >= self.size {
                keep(self.items[lo].2);
                self.tree[n] = 0;
                taken.push(n);
                continue;
            }
            let mid = lo + (hi - lo) / 2;
            stack.push((2 * n + 1, mid, hi));
            stack.push((2 * n, lo, mid));
        }
        for leaf in taken {
            let mut n = leaf / 2;
            while n >= 1 {
                self.tree[n] = self.tree[2 * n].max(self.tree[2 * n + 1]);
                n /= 2;
            }
        }
    }
}

/// What the §9.1 pruner keeps at one τ (design v1.4 rows 22, 23, 25 (a)
/// and 27).
#[cfg_attr(any(test, feature = "plan-check"), derive(Debug, PartialEq, Eq))]
struct KeepPlan {
    /// Every held statement some rule keeps live.
    live: HashSet<Oid>,
    /// By operator key: the lowest `cseq` of a statement that keeps the run
    /// above it.
    from: HashMap<Kid, u64>,
    /// By revoked operator key: the highest `cseq` the run is kept to.
    cap: HashMap<Kid, u64>,
}

impl KeepPlan {
    /// Whether the run rule keeps a statement of `key` at `cseq`, held or
    /// not (§9.1, the operator-key row).
    fn keeps_position(&self, key: &Kid, cseq: u64) -> bool {
        self.from.get(key).is_some_and(|f| *f < cseq)
            && cseq <= self.cap.get(key).copied().unwrap_or(u64::MAX)
    }

    /// Whether a statement of `key` at `cseq` is kept by the run rule or is
    /// the one it keeps the run from (`from` ≤ `cseq`, that one live by its
    /// own row), and not above the run's cap.
    fn keeps_from(&self, key: &Kid, cseq: u64) -> bool {
        self.from.get(key).is_some_and(|f| *f <= cseq)
            && cseq <= self.cap.get(key).copied().unwrap_or(u64::MAX)
    }

    /// Whether the `last_good` of `key`'s Revocation `r`, not held, is
    /// fetched: its place is unknown, so it is taken as below the
    /// Revocation's own for the key's own, and the run rule must keep a
    /// position there (rows 23 and 27 (c)).
    fn fetches_head(&self, key: &Kid, r: &Statement) -> bool {
        let bound = match r.header.chain {
            Some(p) if r.header.signer == *key => p.cseq.saturating_sub(1),
            _ => u64::MAX,
        };
        let cap = self.cap.get(key).copied().unwrap_or(u64::MAX);
        self.from.get(key).is_some_and(|f| *f < bound.min(cap))
    }
}

/// The run of `key`'s chain held from `last_good` down, in `cseq` order
/// (oldest first), following only links signed by that key at the `cseq`
/// below (design v1.4 rows 26 (d), 40 (b)), and stopping below `low`: the walk's statement at or below
/// that position is the last one taken.
fn chain_run<'a>(view: &View<'a>, key: &Kid, last_good: &Oid, low: u64) -> Vec<&'a Statement> {
    let mut run = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = view.get(last_good);
    let mut want: Option<u64> = None;
    while let Some(c) = cur {
        let Some(pos) = c.header.chain else { break };
        // A jump in `cseq` ends it, as it ends [`walk`].
        if c.header.signer != *key || !seen.insert(c.oid()) || want.is_some_and(|w| w != pos.cseq) {
            break;
        }
        want = Some(pos.cseq.saturating_sub(1));
        run.push(c);
        if pos.cseq <= low {
            break;
        }
        cur = pos.cprev.and_then(|o| view.get(&o));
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
        let root = Arc::new(Self::root_view(&view, mesh, tau, clock));
        let params = Params::from_charter(&root.current.params);
        let shared = Rc::new(Shared::default());
        if tau == u64::MAX && clock == ClockState::Synced {
            let _ = shared.full_root.set(Arc::clone(&root));
        }
        Self::with_root(view, mesh, tau, clock, lenient, root, params, shared)
    }

    /// A judge of `view` at `tau` built the way judges were before they
    /// shared what the view decides ([`Self::reference`]), for tests and the
    /// `plan-check` feature to hold [`TrustSet::judge`]'s to.
    #[cfg(any(test, feature = "plan-check"))]
    fn reference_judge(view: View<'a>, mesh: MeshId, tau: u64, clock: ClockState) -> Self {
        let mut j = Self::build(view, mesh, tau, clock, false);
        j.reference = true;
        j
    }

    /// A reference judge ([`Self::reference`]) of this judge's view, τ,
    /// clock state, leniency and root view, with caches of its own.
    #[cfg(feature = "plan-check")]
    fn reference_twin(&self) -> Judge<'a> {
        let shared = Shared::default();
        if let Some(f) = self.shared.full_root.get() {
            let _ = shared.full_root.set(Arc::clone(f));
        }
        let mut j = Judge::with_root(
            self.view,
            self.mesh,
            self.tau,
            self.clock,
            self.lenient,
            Arc::clone(&self.root),
            self.params.clone(),
            Rc::new(shared),
        );
        j.reference = true;
        j
    }

    #[allow(clippy::too_many_arguments)]
    fn with_root(
        view: View<'a>,
        mesh: MeshId,
        tau: u64,
        clock: ClockState,
        lenient: bool,
        root: Arc<RootView>,
        params: Params,
        shared: Rc<Shared<'a>>,
    ) -> Self {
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
            vote_runs: RefCell::default(),
            vote_quotas: RefCell::default(),
            #[cfg(any(test, feature = "plan-check"))]
            suspensions: RefCell::default(),
            shared,
            sweeps: RefCell::default(),
            #[cfg(any(test, feature = "plan-check"))]
            tallies: RefCell::default(),
            #[cfg(any(test, feature = "plan-check"))]
            reference: false,
            lenient,
            lenient_twin: OnceCell::new(),
            mesh,
            synced: OnceCell::new(),
            vouching: RefCell::default(),
            dated: None,
        }
    }

    /// What a judge made from this one shares with it: all of [`Shared`],
    /// except on a reference judge, whose twins and dated judges each
    /// start their own, as every judge did before (only the whole root
    /// view handed on, as then).
    fn shared_onward(&self) -> Rc<Shared<'a>> {
        #[cfg(any(test, feature = "plan-check"))]
        if self.reference {
            let s = Shared::default();
            if let Some(f) = self.shared.full_root.get() {
                let _ = s.full_root.set(Arc::clone(f));
            }
            return Rc::new(s);
        }
        Rc::clone(&self.shared)
    }

    /// A judge made from this one, with its reference mark.
    fn derived(&self, j: Judge<'a>) -> Judge<'a> {
        Judge {
            #[cfg(any(test, feature = "plan-check"))]
            reference: self.reference,
            ..j
        }
    }

    /// A judge of the same view and τ with another clock state or
    /// leniency, on this judge's root view (design v1.4 row 33 (b): the
    /// hold-back twin and the set of disputed keys use the root view of
    /// the judge they serve, whatever its clock state).
    fn twin(&self, clock: ClockState, lenient: bool) -> Judge<'a> {
        let j = self.derived(Judge::with_root(
            self.view,
            self.mesh,
            self.tau,
            clock,
            lenient,
            Arc::clone(&self.root),
            self.params.clone(),
            self.shared_onward(),
        ));
        // A dated judge is synced, so its synced twin is the judge
        // `as_of` would date with that leniency.
        Judge {
            dated: self.dated.filter(|_| clock == ClockState::Synced),
            ..j
        }
    }

    /// [`Shared::full_root`]'s view, built once.
    fn whole_root(&self) -> Arc<RootView> {
        Arc::clone(self.shared.full_root.get_or_init(|| {
            Arc::new(Self::root_view(
                &self.view,
                self.mesh,
                u64::MAX,
                ClockState::Synced,
            ))
        }))
    }

    /// This judge if its clock is synced, else a synced twin over the same
    /// view and τ: so that a test that must not depend on the clock state
    /// checks every time bound, as a synced node does.
    fn as_synced(&self) -> &Judge<'a> {
        if self.clock == ClockState::Synced {
            return self;
        }
        self.synced
            .get_or_init(|| Box::new(self.twin(ClockState::Synced, self.lenient)))
    }

    /// A synced judge of the same view as of `at_hlc`, the date of an
    /// operator's node Revocation, for §6.8's test of it (design v1.4 row 25
    /// (b)): with the parameters of the Charter in force then (the last of the
    /// Charter chain that has taken force by the Revocation's `hlc`,
    /// [`Self::in_force`]), and with τ at that date, so the timing rule lets a
    /// NodeCert, an endorsement, a root endorsement, an OperatorCert, a
    /// SuspensionVote or a SuspensionLift count only if dated no later than
    /// `at` + `tol`. The Charter is found on the whole held Charter chain, each
    /// Charter followed whatever its distance from this judge's τ and whatever
    /// its clock state, and the root keys and their chains' ends are read from
    /// that whole chain (row 33 (b)): so every node holding the same objects
    /// judges the Revocation the same way, and what strikes the vouching is
    /// read whatever its date.
    ///
    /// It shares [`Shared`] with this judge: what the view alone decides,
    /// each key's chain verdicts and what rule 3 reads of its endorsements
    /// whatever τ included, is worked out once for every Revocation's date.
    fn as_of(&self, at_hlc: u64) -> Judge<'a> {
        let root = self.whole_root();
        let params = self.params_at(&root, at_hlc);
        let j = self.derived(Judge::with_root(
            self.view,
            self.mesh,
            at_hlc >> 16,
            ClockState::Synced,
            self.lenient,
            root,
            params,
            self.shared_onward(),
        ));
        Judge {
            dated: Some(at_hlc),
            ..j
        }
    }

    /// The Charters of `root`'s chain, oldest first, each with the `hlc`
    /// from which it is in force: its own `hlc` or the date the Charter
    /// before it on the chain took force, whichever is later (design v1.4
    /// row 33, settled after pull request #32). So the dates never fall
    /// along the chain, and a Charter takes force in the order §6.6 rule
    /// 1's walk reaches it: a new root key's first Charter, dated before
    /// the Charter that brought the key in, takes force with that Charter.
    fn in_force(&self, root: &RootView) -> Vec<(u64, &'a Statement)> {
        let mut from = 0;
        root.chain
            .iter()
            .filter_map(|o| self.view.get(o))
            .map(|c| {
                from = from.max(c.header.hlc);
                (from, c)
            })
            .collect()
    }

    /// The parameters of the Charter in force at `at_hlc` on `root`, the
    /// whole held Charter chain: the last that has taken force by `at_hlc`
    /// ([`Self::in_force`]), else genesis (design v1.4 rows 25 (b) and 33
    /// (e), and row 33 as settled after pull request #32).
    fn params_at(&self, root: &RootView, at_hlc: u64) -> Params {
        let chain = self.in_force(root);
        let charter = chain
            .iter()
            .rev()
            .find(|(from, _)| *from <= at_hlc)
            .or(chain.first())
            .map(|(_, c)| *c);
        match charter.map(|c| &c.body) {
            Some(Body::Charter(c)) => Params::from_charter(&c.params),
            _ => Params::from_charter(&root.current.params),
        }
    }

    /// The endorsement quota of each Charter on the whole held Charter
    /// chain, oldest first: (the `hlc` from which it is in force,
    /// `endorse_quota`, `quota_window`), for [`quota_at`] (§6.6 rule 3,
    /// design v1.4 row 33 (e) and as settled after pull request #32).
    fn quota_schedule(&self) -> &[(u64, u64, u64)] {
        self.shared
            .schedule
            .get_or_init(|| self.quota_schedule_uncached())
    }

    fn quota_schedule_uncached(&self) -> Vec<(u64, u64, u64)> {
        let root = self.whole_root();
        let out: Vec<(u64, u64, u64)> = self
            .in_force(&root)
            .into_iter()
            .filter_map(|(from, c)| match &c.body {
                Body::Charter(ch) => {
                    let p = Params::from_charter(&ch.params);
                    Some((from, p.endorse_quota, p.quota_window))
                }
                _ => None,
            })
            .collect();
        if out.is_empty() {
            let p = Params::from_charter(&root.current.params);
            return vec![(0, p.endorse_quota, p.quota_window)];
        }
        out
    }

    /// A synced twin of this judge over the same view and τ that takes
    /// every undecided statement as counting where a node Revocation relies
    /// on it (the Revocation, its signer's NodeCert, that NodeCert's
    /// endorsements; §6.8 "Chain links", design v1.4 rows 23 and 26).
    /// `None` when no revoked operator key has undecided statements, so the
    /// twin would judge as this one does. Not so votes: here an undecided
    /// vote counts toward no suspension (design v1.4 row 33 (a)), so it
    /// never suspends an endorser and so never lifts a hold; in the check
    /// that a voter was not suspended when it voted, one against that voter
    /// counts (see [`Self::suspended_by_votes_before`]). The twin uses this
    /// judge's root view (row 33 (b)).
    fn lenient(&self) -> Option<&Judge<'a>> {
        if !self.disputed() {
            return None;
        }
        if self.lenient && self.clock == ClockState::Synced {
            return Some(self);
        }
        Some(
            self.lenient_twin
                .get_or_init(|| Box::new(self.twin(ClockState::Synced, true))),
        )
    }

    /// Whether the hold-back twin is needed: some revoked operator key has
    /// undecided statements ([`Self::gapped`]). Design v1.4 row 33 (b)
    /// needs the twin when a key is disputed on this judge's root view or on
    /// the root view §6.8's test reads, the whole held Charter chain
    /// ([`Self::as_of`]). Root Revocations are read on that whole chain
    /// whatever τ ([`Self::root_counts`]), so the two sets are one: a node
    /// whose τ lags behind a Charter that changed the root key, and whose
    /// §6.8 test sees the new root's Revocation of a key, sees it here too,
    /// and holds back what that test relies on as synced nodes do.
    fn disputed(&self) -> bool {
        !self.gapped().is_empty()
    }

    /// Revoked operator keys with undecided statements (design v1.4 rows
    /// 23 and 26): a deciding Revocation whose walk down from its
    /// `last_good` breaks, or the key's own Revocations that disagree. Read
    /// on the synced twin, whatever this judge's clock state, like the
    /// twin that uses it.
    fn gapped(&self) -> &HashSet<Kid> {
        if self.clock != ClockState::Synced {
            return self.as_synced().gapped();
        }
        self.shared.gapped.get_or_init(|| {
            // A kit's key 9 leaves every statement of the keys it names
            // undecided (row 33 (c)).
            let mut keys: HashSet<Kid> = self
                .view
                .layers()
                .flat_map(|l| l.withheld.iter().copied())
                .collect();
            for r in self.view.all_revocations() {
                let Body::Revocation(rv) = &r.body else {
                    continue;
                };
                if rv.subject_kind != revoke::OPERATOR || keys.contains(&rv.subject) {
                    continue;
                }
                let (revs, by_root) = self.deciding(&rv.subject);
                let walks: Vec<Arc<Walk>> = revs
                    .iter()
                    .filter_map(|o| match &o.body {
                        Body::Revocation(x) => x.last_good.map(|lg| self.walk(&rv.subject, &lg)),
                        _ => None,
                    })
                    .collect();
                let broken = walks.iter().any(|w| w.end != WalkEnd::Complete);
                let dispute = !by_root && walks.windows(2).any(|p| p[0].run != p[1].run);
                if broken || dispute {
                    keys.insert(rv.subject);
                }
            }
            keys
        })
    }

    /// [`walk`], kept in [`Shared`].
    fn walk(&self, key: &Kid, from: &Oid) -> Arc<Walk> {
        if let Some(w) = self.shared.walks.borrow().get(&(*key, *from)) {
            return Arc::clone(w);
        }
        let w = Arc::new(walk(&self.view, key, from));
        self.shared
            .walks
            .borrow_mut()
            .insert((*key, *from), Arc::clone(&w));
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

    /// Whether held statement `oid`, a chain statement of an operator key,
    /// counts in its key's chain (§6.8; design v1.4 rows 23, 26 and 40):
    /// neither excluded nor undecided. `None` when it is not held.
    pub fn counts_in_chain(&self, oid: &Oid) -> Option<bool> {
        let s = self.view.get(oid)?;
        Some(self.op_counts(s))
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
    /// exempt from the timing rule, and are read on the root view of the
    /// whole held Charter chain, whatever τ and the clock state (design
    /// v1.4 row 33, as mended by the smaller findings of the look at pull
    /// request #25): so the Revocations that decide for an operator key,
    /// and so every statement's place in its signer's chain, do not depend
    /// on τ. A kit's export (judged at the end of time) and a joiner whose
    /// clock lags behind a Charter that changed the root key then agree on
    /// what decides, and §6.8's test reads a node Revocation's own place on
    /// the same root view as the rest of it.
    fn root_counts(&self, s: &Statement) -> bool {
        if matches!(s.body, Body::Revocation(_)) {
            let whole = self.whole_root();
            return self.root_counts_on(&whole, s);
        }
        if !self.in_time(s) {
            return false;
        }
        self.root_counts_on(&self.root, s)
    }

    /// [`Self::root_counts`] on root view `root`, the timing rule aside.
    fn root_counts_on(&self, root: &RootView, s: &Statement) -> bool {
        let Some(end) = root.keys.get(&s.header.signer) else {
            return false;
        };
        let Some(pos) = s.header.chain else {
            return false;
        };
        match end {
            Some(_) => root
                .ended_sets
                .get(&s.header.signer)
                .is_some_and(|set| set.contains(&s.oid())),
            None => {
                if root.frozen_at.is_some_and(|f| pos.cseq >= f) {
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
        if let Some(f) = self.shared.forks.borrow().get(signer) {
            return *f;
        }
        let f = chain_fork_at(&self.view, signer);
        self.shared.forks.borrow_mut().insert(*signer, f);
        f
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

    /// The Revocations of operator key `op` that decide which of its
    /// statements count (§6.8 "A revoked operator key's own word"; design
    /// v1.4 row 26 (a, b)): the root's alone when one counts, else the
    /// key's own. With whether the root's decide. Empty when the key is
    /// not revoked.
    fn deciding(&self, op: &Kid) -> (Vec<&'a Statement>, bool) {
        if let Some(d) = self.shared.deciding.borrow().get(op) {
            return d.clone();
        }
        let d = self.deciding_uncached(op);
        self.shared.deciding.borrow_mut().insert(*op, d.clone());
        d
    }

    /// The Revocations of operator key `op` a kit carries (design v1.4 row
    /// 33 (c)): the root's when one counts, else every one of the key's own
    /// that the maker holds, so the joiner holds what its maker holds and
    /// judges them as it does (rows 35 (d) and 40).
    fn carried(&self, op: &Kid) -> Vec<&'a Statement> {
        let (root, own): (Vec<&'a Statement>, Vec<&'a Statement>) = self
            .operator_revocations(op)
            .into_iter()
            .partition(|s| s.header.signer != *op);
        if root.is_empty() { own } else { root }
    }

    /// [`Self::deciding`], worked out afresh.
    fn deciding_uncached(&self, op: &Kid) -> (Vec<&'a Statement>, bool) {
        let (root, own): (Vec<&'a Statement>, Vec<&'a Statement>) = self
            .operator_revocations(op)
            .into_iter()
            .partition(|s| s.header.signer != *op);
        if root.is_empty() {
            // Row 40 (b, d): only those row 35 (d) keeps, so what else a node
            // holds of them, as links of a walk, plays no part.
            let keep = deciding_of_group(&self.view, &own);
            (
                own.into_iter()
                    .filter(|s| keep.contains(&s.oid()))
                    .collect(),
                false,
            )
        } else {
            (root, true)
        }
    }

    /// Whether `s` is an operator key's Revocation that the root's walks
    /// exclude, once a root Revocation of the key counts (§9.1, design v1.4
    /// row 33 (g)): it plays no part (the root decides alone, and only
    /// narrows) and is no longer live, so a thief's Revocations of a key the
    /// root has revoked are pruned. One on a root walk stays.
    fn released_by_root(&self, s: &Statement) -> bool {
        matches!(s.body, Body::Revocation(_))
            && s.header.chain.is_some()
            && !self.whole_root().keys.contains_key(&s.header.signer)
            && self.deciding(&s.header.signer).1
            && self.op_chain(s) == ChainVerdict::Excluded
    }

    /// Whether `s` is an operator key's Revocation that every deciding root
    /// Revocation's walk proves off its run (design v1.4 row 33 (g)): it is
    /// no link of any walk, so the run rule keeps it at no position. One
    /// that a shorter root walk excludes but a longer one passes through
    /// ([`Self::released_by_root`] alone) is still a link of that walk.
    fn off_every_root_walk(&self, s: &Statement) -> bool {
        if !self.released_by_root(s) {
            return false;
        }
        let Some(pos) = s.header.chain else {
            return false;
        };
        let op = s.header.signer;
        self.deciding(&op).0.iter().all(|r| match &r.body {
            Body::Revocation(rv) => match rv.last_good {
                Some(lg) => place(&self.walk(&op, &lg), s, pos.cseq) == Place::Off,
                None => true,
            },
            _ => true,
        })
    }

    /// Whether an operator-signed chain statement still counts: forks stop
    /// a chain at the fork, and a revocation keeps only the chain up to its
    /// `last_good` (§6.8).
    fn op_counts(&self, s: &Statement) -> bool {
        self.op_chain(s) == ChainVerdict::Counts
    }

    /// Where an operator-signed chain statement stands (§6.8, design v1.4
    /// rows 23 and 26). For a revoked key, each deciding Revocation's walk
    /// down from its `last_good` puts the statement on its run, off it, or
    /// at or below where the walk broke (not known). When the root's
    /// Revocations decide, each of them limits the key: one that proves the
    /// statement off excludes it, else one that does not know leaves it
    /// undecided. When the key's own decide, they count only where they
    /// agree: on every run it counts, off every run it is excluded, and
    /// otherwise (a dispute, or a walk that does not know) it is undecided.
    /// `effective` plays no part (row 26 (c)).
    fn op_chain(&self, s: &Statement) -> ChainVerdict {
        if let Some(v) = self.shared.verdicts.borrow().get(&s.oid()) {
            return *v;
        }
        let v = self.op_chain_uncached(s);
        self.shared.verdicts.borrow_mut().insert(s.oid(), v);
        v
    }

    /// [`Self::op_chain`], worked out afresh.
    fn op_chain_uncached(&self, s: &Statement) -> ChainVerdict {
        let op = s.header.signer;
        let Some(pos) = s.header.chain else {
            return ChainVerdict::Excluded;
        };
        // Until the first trust sync, a key that a kit's key 9 names
        // (design v1.4 row 33 (c)).
        if self.view.withheld(&op) {
            return ChainVerdict::Undecided;
        }
        let (revs, by_root) = self.deciding(&op);
        if revs.is_empty() {
            return if self.chain_fork_at(&op).is_none_or(|f| pos.cseq < f) {
                ChainVerdict::Counts
            } else {
                ChainVerdict::Excluded
            };
        }
        let mut places = Vec::with_capacity(revs.len());
        for r in &revs {
            // Parsing refuses an operator Revocation without `last_good`
            // (row 16); one would keep nothing.
            let p = match &r.body {
                Body::Revocation(rv) => match rv.last_good {
                    Some(lg) => place(&self.walk(&op, &lg), s, pos.cseq),
                    None => Place::Off,
                },
                _ => Place::Off,
            };
            places.push(p);
        }
        let all = |p: Place| places.iter().all(|x| *x == p);
        if by_root {
            if places.contains(&Place::Off) {
                ChainVerdict::Excluded
            } else if places.contains(&Place::Unknown) {
                ChainVerdict::Undecided
            } else {
                ChainVerdict::Counts
            }
        } else if all(Place::On) {
            ChainVerdict::Counts
        } else if all(Place::Off) && !self.own_heads_full(&op, &revs) {
            ChainVerdict::Excluded
        } else {
            ChainVerdict::Undecided
        }
    }

    /// Whether operator key `op`'s own Revocations of itself (`own`) hold
    /// [`MAX_OWN_REVOCATION_HEADS`] highest ones on a branch: a node may
    /// then have let a further one go (row 40 (d)), so what every kept walk
    /// leaves out is undecided, not excluded.
    fn own_heads_full(&self, op: &Kid, own: &[&Statement]) -> bool {
        if let Some(v) = self.shared.own_heads_full.borrow().get(op) {
            return *v;
        }
        let v = own_heads_full(&self.view, op, own);
        self.shared.own_heads_full.borrow_mut().insert(*op, v);
        v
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

    /// An OperatorCert making `op` certified at `x` with `right`, ignoring
    /// suspensions (§6.6 rule 2). A Revocation of `op` plays no part here:
    /// the statements `op` signed stand or fall by their place in its chain
    /// alone, `effective` aside (design v1.4 row 26 (c)); for anything new
    /// at τ, see [`Self::operator_certified`].
    fn certification(
        &self,
        op: &Kid,
        x: u64,
        right: u64,
    ) -> Option<(&'a Statement, &'a OperatorCert)> {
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

    /// Whether `subject` is suspended at `at` (§6.8). An undecided vote
    /// counts toward it in the allied rule and toward none on the hold-back
    /// twin (design v1.4 row 33 (a)).
    fn suspended_at(&self, subject: &Kid, kind: u64, at: u64) -> bool {
        self.suspended_by_votes_before(subject, kind, at, at.saturating_add(1), !self.lenient)
    }

    /// Whether `subject` is suspended at `at` by votes whose `hlc` is below
    /// `before`. A vote counts only from an operator certified when it
    /// voted, and that includes not being suspended then (§6.6 rule 2,
    /// §6.8): judged by votes strictly earlier than that vote, so the
    /// question always moves back in time and two operators voting against
    /// each other cannot loop.
    ///
    /// `undecided_counts`: whether an undecided vote counts toward this
    /// suspension. Each undecided vote is taken the way that cannot add
    /// trust (design v1.4 row 33 (a)): a voter that counts as suspended
    /// loses its vote, so in the check that a voter was not suspended when
    /// it voted, an undecided vote against that voter is taken the other
    /// way from the suspension the voter's vote counts toward, and so on
    /// down.
    ///
    /// Whether each vote counts does not depend on the date asked, so the
    /// votes against `subject` are judged once for the life of the judge,
    /// in `hlc` order and only as far as asked ([`suspension::VoteRun`]),
    /// and each question is then a binary search: a thief of one operator
    /// key who signs votes without end costs every judgement their number
    /// times its logarithm, not its square for each date asked.
    fn suspended_by_votes_before(
        &self,
        subject: &Kid,
        kind: u64,
        at: u64,
        before: u64,
        undecided_counts: bool,
    ) -> bool {
        let run = self.vote_run(subject, kind, undecided_counts);
        // Judging a vote may ask this run again, about earlier dates only,
        // and those it has judged: no borrow is held while a vote is
        // judged.
        loop {
            let Some((i, vote)) = run.borrow().next_before(before) else {
                break;
            };
            let counts = self.vote_counts(vote, undecided_counts);
            run.borrow_mut().judge(i, counts);
        }
        let r = run.borrow().suspended(at, before);
        // Every answer checked against the reference, in every suite:
        // `--features mm-admission/plan-check`.
        #[cfg(feature = "plan-check")]
        assert_eq!(
            r,
            self.suspended_reference(subject, kind, at, before, undecided_counts),
            "the suspension of {subject} (kind {kind}) at {at}, by votes before {before}, differs from its reference"
        );
        r
    }

    /// The votes against `subject` of `kind` that may count whatever their
    /// signer: in time, not lifted by a root that counts, and not by the
    /// subject's own operator (for a node, an operator that certified it).
    /// Kept for the life of the judge, with what [`Self::vote_counts`] has
    /// judged of them.
    fn vote_run(&self, subject: &Kid, kind: u64, undecided_counts: bool) -> SharedVoteRun<'a> {
        let key = (*subject, kind, undecided_counts);
        if let Some(r) = self.vote_runs.borrow().get(&key) {
            return Rc::clone(r);
        }
        let own_ops: BTreeSet<Kid> = if kind == revoke::NODE {
            self.view
                .node_certs(subject)
                .iter()
                .map(|s| s.header.signer)
                .collect()
        } else {
            BTreeSet::from([*subject])
        };
        let lifted = self.lifted_votes(subject);
        let votes: Vec<(u64, Kid, &'a Statement)> = self
            .view
            .votes(subject)
            .into_iter()
            .filter(|s| match &s.body {
                Body::SuspensionVote(v) => v.subject_kind == kind,
                _ => false,
            })
            .filter(|s| self.in_time(s) && !lifted.contains(&s.oid()))
            .filter(|s| !own_ops.contains(&s.header.signer))
            .map(|s| (s.header.hlc_ms(), s.header.signer, s))
            .collect();
        let run = Rc::new(RefCell::new(suspension::VoteRun::new(
            votes,
            self.params.admission_quorum,
            self.params.suspension_period,
        )));
        self.vote_runs.borrow_mut().insert(key, Rc::clone(&run));
        run
    }

    /// The votes against `subject` lifted by a SuspensionLift that counts.
    fn lifted_votes(&self, subject: &Kid) -> HashSet<Oid> {
        self.view
            .lifts(subject)
            .into_iter()
            .filter(|s| self.root_counts(s))
            .flat_map(|s| match &s.body {
                Body::SuspensionLift(l) => l.votes.clone(),
                _ => Vec::new(),
            })
            .collect()
    }

    /// Whether a vote that [`Self::vote_run`] took counts toward the
    /// suspension: its signer certified to vote and not suspended when it
    /// voted (by votes strictly earlier, undecided ones taken the other
    /// way), and in the counting part of its chain within its quota, or
    /// undecided where an undecided vote counts (design v1.4 row 33 (a):
    /// where it counts toward this suspension it is not listed for its
    /// signer's quota, and where it counts toward none it is listed). An
    /// excluded vote never counts.
    fn vote_counts(&self, s: &Statement, undecided_counts: bool) -> bool {
        let h = s.header.hlc_ms();
        self.certification(&s.header.signer, h, rights::VOTE)
            .is_some()
            && !self.suspended_by_votes_before(
                &s.header.signer,
                revoke::OPERATOR,
                h,
                h,
                !undecided_counts,
            )
            && match self.op_chain(s) {
                ChainVerdict::Counts => self.within_vote_quota(s, undecided_counts),
                ChainVerdict::Undecided => undecided_counts,
                ChainVerdict::Excluded => false,
            }
    }

    /// Whether a vote is within its signer's `suspend_quota` (§6.8): fewer
    /// than that many of its earlier votes (lower `cseq`) fall within 30
    /// days before it. An excluded vote is never listed, and an undecided
    /// one is taken the way that cannot add trust: not listed where an
    /// undecided vote counts toward the suspension (`undecided_counts`, the
    /// allied rule's own test), listed where it counts toward none (the
    /// lenient twin's, and a voter's check one level down; design v1.4 rows
    /// 27 (e) and 33 (a)).
    ///
    /// The counts of all the signer's votes are worked out at once, the
    /// first time one is asked ([`suspension::earlier_votes`]), so a vote's
    /// quota no longer reads its signer's whole chain.
    fn within_vote_quota(&self, vote: &Statement, undecided_counts: bool) -> bool {
        if vote.header.chain.is_none() {
            return false;
        }
        let signer = vote.header.signer;
        let key = (signer, undecided_counts);
        let cached = self.vote_quotas.borrow().get(&key).map(Rc::clone);
        let counts = match cached {
            Some(c) => c,
            None => {
                let votes: Vec<(u64, u64, Oid, bool)> = self
                    .view
                    .chain(&signer)
                    .into_iter()
                    .filter(|s| matches!(s.body, Body::SuspensionVote(_)))
                    .filter_map(|s| {
                        let pos = s.header.chain?;
                        let listed = match self.op_chain(s) {
                            ChainVerdict::Counts => true,
                            ChainVerdict::Undecided => !undecided_counts,
                            ChainVerdict::Excluded => false,
                        };
                        Some((pos.cseq, s.header.hlc_ms(), s.oid(), listed))
                    })
                    .collect();
                let c = Rc::new(suspension::earlier_votes(votes, SUSPEND_QUOTA_WINDOW));
                self.vote_quotas.borrow_mut().insert(key, Rc::clone(&c));
                c
            }
        };
        let earlier = match counts.get(&vote.oid()) {
            Some(n) => *n,
            // Every chained statement is in its signer's chain index; were
            // one not, it is counted the way the reference does.
            None => self.earlier_votes_scan(vote, undecided_counts),
        };
        earlier < self.params.suspend_quota
    }

    /// [`Self::within_vote_quota`]'s count, by a scan of the signer's whole
    /// chain: how it was worked out before, and the reference.
    fn earlier_votes_scan(&self, vote: &Statement, undecided_counts: bool) -> u64 {
        let Some(pos) = vote.header.chain else {
            return 0;
        };
        let h = vote.header.hlc_ms();
        self.view
            .chain(&vote.header.signer)
            .into_iter()
            .filter(|s| matches!(s.body, Body::SuspensionVote(_)))
            .filter(|s| s.header.chain.is_some_and(|p| p.cseq < pos.cseq))
            .filter(|s| s.header.hlc_ms().saturating_add(SUSPEND_QUOTA_WINDOW) > h)
            .filter(|s| match self.op_chain(s) {
                ChainVerdict::Counts => true,
                ChainVerdict::Undecided => !undecided_counts,
                ChainVerdict::Excluded => false,
            })
            .count() as u64
    }

    /// [`Self::suspended_by_votes_before`] worked out the way it was before
    /// [`suspension::VoteRun`]: every vote against `subject` read afresh
    /// for each date asked, each vote's quota by a scan of its signer's
    /// chain, and the distinct voters counted again for each vote. The
    /// reference the bounded answer is held to; it asks only itself one
    /// level down, so it shares nothing with what it checks.
    #[cfg(any(test, feature = "plan-check"))]
    fn suspended_reference(
        &self,
        subject: &Kid,
        kind: u64,
        at: u64,
        before: u64,
        undecided_counts: bool,
    ) -> bool {
        let key = (*subject, kind, at, before, undecided_counts);
        if let Some(r) = self.suspensions.borrow().get(&key) {
            return *r;
        }
        let r = self.suspended_reference_uncached(subject, kind, at, before, undecided_counts);
        self.suspensions.borrow_mut().insert(key, r);
        r
    }

    #[cfg(any(test, feature = "plan-check"))]
    fn suspended_reference_uncached(
        &self,
        subject: &Kid,
        kind: u64,
        at: u64,
        before: u64,
        undecided_counts: bool,
    ) -> bool {
        let own_ops: BTreeSet<Kid> = if kind == revoke::NODE {
            self.view
                .node_certs(subject)
                .iter()
                .map(|s| s.header.signer)
                .collect()
        } else {
            BTreeSet::from([*subject])
        };
        let lifted = self.lifted_votes(subject);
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
                    && !self.suspended_reference(
                        &s.header.signer,
                        revoke::OPERATOR,
                        h,
                        h,
                        !undecided_counts,
                    )
            })
            .filter(|s| match self.op_chain(s) {
                ChainVerdict::Counts => {
                    s.header.chain.is_some()
                        && self.earlier_votes_scan(s, undecided_counts) < self.params.suspend_quota
                }
                ChainVerdict::Undecided => undecided_counts,
                ChainVerdict::Excluded => false,
            })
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

    /// Whether endorsement `e` in `op`'s chain counts under rule 3, the
    /// quota included: what `Self::tallies` gives it, worked out from
    /// what the view alone decides of the chain ([`tally::ChainTally`],
    /// shared by every judge of the view) and only the checks that read
    /// τ, the clock state or the root view made here, so a judge dated for
    /// one node Revocation pays for the endorsements it asks about, not
    /// for the whole chain.
    fn tally_counts(&self, op: &Kid, e: &Oid) -> bool {
        #[cfg(any(test, feature = "plan-check"))]
        if self.reference {
            return self.tallies(op).get(e).is_some_and(|t| t.counts);
        }
        let counts = self.counts_lazily(op, e);
        // Every count checked against the whole chain judged the old way,
        // in every suite: `--features mm-admission/plan-check`.
        #[cfg(feature = "plan-check")]
        assert_eq!(
            counts,
            self.tallies(op).get(e).is_some_and(|t| t.counts),
            "rule 3's count of {e} differs from its reference"
        );
        counts
    }

    /// The endorsements in `op`'s chain, each judged under rule 3. They are
    /// taken in `cseq` order, so whether a kind-2 endorsement is outside
    /// the quota depends only on earlier ones, and every chain is judged in
    /// one pass, however its renewals nest. The reference
    /// [`Self::tally_counts`] is held to.
    #[cfg(any(test, feature = "plan-check"))]
    fn tallies(&self, op: &Kid) -> Arc<HashMap<Oid, Tally>> {
        if let Some(t) = self.tallies.borrow().get(op) {
            return Arc::clone(t);
        }
        let t = Arc::new(self.tally_chain(op));
        self.tallies.borrow_mut().insert(*op, Arc::clone(&t));
        t
    }

    #[cfg(any(test, feature = "plan-check"))]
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
        // Design v1.4 row 33 (e): each endorsement's quota is judged with
        // the `endorse_quota` and `quota_window` of the Charter in force at
        // its own `hlc`, on the whole held Charter chain, so a Charter that
        // changes them applies to endorsements dated from it on and never
        // re-judges older ones.
        let schedule = self.quota_schedule();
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
                // Design v1.4 row 27 (e): an excluded endorsement is never
                // listed. An undecided one is taken the way that cannot
                // add trust: listed in the allied rule, where it counts for
                // nothing; not listed on the lenient twin, where it counts.
                let node_kind = matches!(en.kind, endorse_kind::ADMIT | endorse_kind::RENEW);
                let listed = match self.op_chain(e) {
                    ChainVerdict::Excluded => false,
                    ChainVerdict::Undecided if self.lenient => false,
                    ChainVerdict::Undecided => node_kind,
                    ChainVerdict::Counts => match en.kind {
                        endorse_kind::ADMIT => true,
                        endorse_kind::RENEW => !self.renewal_vouched(op, en, cseq, &out),
                        _ => false,
                    },
                };
                let h = e.header.hlc_ms();
                let (quota, window) = quota_at(schedule, e.header.hlc);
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
    #[cfg(any(test, feature = "plan-check"))]
    fn endorsement_ok(&self, e: &Statement, en: &crate::object::Endorsement) -> bool {
        self.endorsement_relied(e, en) && self.endorsement_timely(e)
    }

    /// What `Self::endorsement_ok` reads of the view alone: about the node
    /// of the NodeCert it names, and in the counting part of its signer's
    /// chain (on the lenient twin, not excluded from it).
    fn endorsement_relied(&self, e: &Statement, en: &crate::object::Endorsement) -> bool {
        if let Some(Body::NodeCert(n)) = self.view.get(&en.subject).map(|c| &c.body)
            && !is_node_endorsement(e, &n.node_id())
        {
            return false;
        }
        self.op_relied(e)
    }

    /// The rest of `Self::endorsement_ok`, which reads τ, the clock state
    /// and the root view: in time, and the signer certified with right 1
    /// at its `hlc`.
    fn endorsement_timely(&self, e: &Statement) -> bool {
        self.in_time(e)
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
    #[cfg(any(test, feature = "plan-check"))]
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
                        && !self.whole_root().keys.contains_key(&s.header.signer)
                        && self.op_relied(s)
                }
                _ => false,
            })
    }

    /// Whether an operator that a quorum vouched runs the node revoked it
    /// (§6.8; design v1.4 rows 17, 22, 25 (b) and 27 (d)). Its counting
    /// revocation of the node counts against every NodeCert of the node,
    /// not only those it signed, when it signed a held NodeCert of the node
    /// earlier in its own chain that a quorum vouched for at the
    /// revocation's date ([`Self::vouches`]).
    ///
    /// A NodeCert nobody endorsed gives no such power, so a kept join
    /// request lets nobody remove the node alone. The test is made as of
    /// the revocation's date, not at τ, so a revocation that counts keeps
    /// counting after the NodeCert expires; it stops only if the vouching
    /// itself is struck (an endorser's or the signer's key revoked with a
    /// `last_good` that excludes it, or a fork below it). Rule 3 never reads
    /// a node's revocation status, so this cannot loop through rule L.
    fn revoked_by_a_vouching_operator(&self, node: &NodeId, certs: &[&'a Statement]) -> bool {
        self.operator_node_revocations(node)
            .any(|r| certs.iter().any(|c| self.vouches(node, c, r)))
    }

    /// Whether NodeCert `c` of `node` gives the operator's node Revocation
    /// `r` rule K's power (§6.8): `c` is signed by `r`'s signer earlier in
    /// its chain (lower `cseq`; design v1.4 row 27 (d)), so a statement a
    /// thief places below a NodeCert, as below the pruned start of a run,
    /// has none; and a quorum vouched for `c` at `r`'s date, judged wholly
    /// as of that date ([`Self::as_of`], row 25 (b)). Kept for the life of
    /// the judge.
    fn vouches(&self, node: &NodeId, c: &'a Statement, r: &'a Statement) -> bool {
        if c.header.signer != r.header.signer {
            return false;
        }
        let earlier = match (c.header.chain, r.header.chain) {
            (Some(cp), Some(rp)) => cp.cseq < rp.cseq,
            _ => false,
        };
        if !earlier {
            return false;
        }
        let key = (c.oid(), r.oid());
        if let Some(v) = self.vouching.borrow().get(&key) {
            return *v;
        }
        let v = self
            .as_of(r.header.hlc)
            .vouched_at(node, c, r.header.hlc_ms());
        self.vouching.borrow_mut().insert(key, v);
        v
    }

    /// Whether NodeCert `c` of `node` was one a quorum vouched for at `at`
    /// (ms), for §6.8's test of an operator's node revocation, on a judge
    /// made as of that date ([`Self::as_of`]): it counts in its signer's
    /// chain, its lifetime is within `node_cert_max_life`, it is dated and
    /// within its validity at `at` whatever the clock state, and its root
    /// endorsement or the endorsement that completed its quorum is dated no
    /// later than `at` + `tol`.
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

    /// The endorsements §6.8's test relies on for NodeCert `c` and the
    /// operator's node Revocation `r` when `c` gives it rule K's power: the
    /// counting endorsements as of `r`'s date (design v1.4 rows 22 and 27
    /// (a)). Empty otherwise.
    fn vouchers_for(&self, node: &NodeId, c: &'a Statement, r: &'a Statement) -> Vec<Oid> {
        if !self.vouches(node, c, r) {
            return Vec::new();
        }
        self.as_of(r.header.hlc)
            .endorsed(node, c)
            .map(|(root_e, v, _)| {
                root_e
                    .into_iter()
                    .chain(v.iter().map(|x| x.endorsement))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The allied rule for one node at τ (§6.6 rule 4).
    pub fn node(&self, node: &NodeId) -> NodeStatus {
        let status = self.node_status(node);
        // Every answer checked against a judge built the way judges were
        // before they shared what the view decides, in every suite:
        // `--features mm-admission/plan-check`.
        #[cfg(feature = "plan-check")]
        if !self.reference {
            assert_eq!(
                status,
                self.reference_twin().node_status(node),
                "the allied rule for {node} differs from its reference at {}",
                self.tau
            );
        }
        status
    }

    fn node_status(&self, node: &NodeId) -> NodeStatus {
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
        // Row 33 (c): a node a kit's key 9 names, until the first trust
        // sync.
        if self.view.withheld(node) {
            return NodeStatus::NotAllied(HELD_BACK);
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
                NodeStatus::Allied(_) => 6,
                NodeStatus::Revoked => 5,
                NodeStatus::Suspended => 4,
                NodeStatus::Expired => 3,
                NodeStatus::NotAllied(HELD_BACK) => 2,
                NodeStatus::NotAllied(STRUCK_BY_ITS_OPERATOR) => 1,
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
        let status = self.cert_status(node, cert);
        #[cfg(feature = "plan-check")]
        if !self.reference {
            assert_eq!(
                status,
                self.reference_twin().cert_status(node, cert),
                "the allied rule for {node}'s NodeCert {cert} differs from its reference"
            );
        }
        status
    }

    fn cert_status(&self, node: &NodeId, cert: &Oid) -> NodeStatus {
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
        if self.view.withheld(node) {
            return NodeStatus::NotAllied(HELD_BACK);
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
            if !self.tally_counts(&e.header.signer, &e.oid()) {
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
        // Its own signer's node Revocation that fails §6.8's second part
        // (else [`Self::node`] found the node Revoked) strikes the NodeCerts
        // that signer signed, which harms no one else: such a NodeCert is
        // simply not allied, 0x10, since that Revocation does not count
        // against the node (design v1.4 row 25 (e)).
        if self.revoked_by_operator(node, s) {
            return NodeStatus::NotAllied(STRUCK_BY_ITS_OPERATOR);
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

    /// Whether `op` is a certified operator with `right` at τ, for anything
    /// it signs now: only while no counting Revocation of its key exists
    /// (§6.6 rule 2, design v1.4 row 26 (c)), and not while a kit's key 9
    /// names it (row 33 (c)): its Revocations were left out of that kit, so
    /// until the first trust sync ends nothing here can tell that none
    /// exists.
    pub fn operator_certified(&self, op: &Kid, right: u64) -> bool {
        !self.view.withheld(op)
            && self.operator_revocations(op).is_empty()
            && self.certified(op, self.tau, right).is_some()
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

#[cfg(test)]
mod judge_reference;
#[cfg(any(test, feature = "plan-check"))]
mod plan_reference;
mod suspension;
#[cfg(test)]
mod suspension_reference;
mod tally;

mod sweep;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mint::{self, Chain};

    use crate::object::SuspensionVote;
    use crate::rng::SeededRng;
    use crate::sig::{Signer, SigningKey};

    /// [`Undecided`] lists compare by what they list, whichever chains
    /// they share, and two lists of one chain compare as their prefixes
    /// do.
    #[test]
    fn undecided_lists_compare_by_their_statements() {
        let o = |i: u8| Oid([i; 32]);
        let chain =
            |v: &[(u64, u8)]| -> Arc<[(u64, Oid)]> { v.iter().map(|(c, i)| (*c, o(*i))).collect() };
        let at = |chain: &Arc<[(u64, Oid)]>, len: usize| Undecided {
            chain: chain.clone(),
            len,
        };
        let a = chain(&[(1, 1), (2, 2), (3, 3)]);
        // Agrees with `a` on its two lowest, then differs.
        let b = chain(&[(1, 1), (2, 2), (3, 9), (4, 4)]);
        let c = chain(&[(1, 1), (2, 2), (3, 3)]);
        let mut common = HashMap::new();
        assert!(at(&a, 2).same_as(&at(&b, 2), &mut common));
        // The same pair, now past where they agree: not equal.
        assert!(!at(&a, 3).same_as(&at(&b, 3), &mut common));
        assert!(!at(&a, 2).same_as(&at(&a, 3), &mut common));
        assert_eq!(at(&a, 3), at(&c, 3));
        assert_ne!(at(&a, 3), at(&b, 3));
        assert_eq!(at(&b, 3).to_sorted_vec(), vec![o(1), o(2), o(9)]);
        assert_eq!(at(&a, 2).iter().copied().collect::<Vec<_>>(), [o(1), o(2)]);
        assert!(at(&b, 4).contains(&o(4)) && !at(&b, 3).contains(&o(4)));
        let link = |u: Undecided| MissingLink {
            oid: o(7),
            key: Kid([7; 32]),
            last_good: o(7),
            undecided: u,
            kind: LinkKind::LastGood,
            senders: Vec::new(),
            vouchers: Vec::new(),
        };
        let x: Vec<_> = (0..3).map(|_| link(at(&a, 3))).collect();
        let y: Vec<_> = (0..3).map(|_| link(at(&c, 3))).collect();
        let z: Vec<_> = (0..3).map(|_| link(at(&b, 3))).collect();
        assert!(MissingLink::same_lists(&x, &y));
        assert!(!MissingLink::same_lists(&x, &z));
        assert!(!MissingLink::same_lists(&x, &y[..2]));
        // Three links of one chain keep it once.
        assert_eq!(MissingLink::held_size(&x), 3 + 3);
        // Links that differ in one field alone, even one that an alert
        // leaves out (senders, vouchers), compare as `==` does: unequal.
        type Change = fn(&mut MissingLink);
        let differ_in: [(&str, Change); 6] = [
            ("oid", |m| m.oid = Oid([8; 32])),
            ("key", |m| m.key = Kid([8; 32])),
            ("last_good", |m| m.last_good = Oid([8; 32])),
            ("kind", |m| m.kind = LinkKind::Walk),
            ("senders", |m| m.senders = vec![Sender::Own]),
            ("vouchers", |m| m.vouchers = vec![NO_VOUCHER]),
        ];
        for (field, change) in differ_in {
            let mut w = y.clone();
            // The middle link, so a later equal link can't hide it.
            change(&mut w[1]);
            assert_eq!(x == w, MissingLink::same_lists(&x, &w), "{field}");
            assert!(!MissingLink::same_lists(&x, &w), "{field}");
            assert!(!MissingLink::same_lists(&w, &x), "{field}");
        }
    }
    /// Finding M3 of the review of pull request #13: a waiting vote waits
    /// for its signer's OperatorCert only, so a NodeCert that the same key
    /// signs never retries it; an operator's own revocation still waits for
    /// either.
    #[test]
    fn a_waiting_vote_waits_for_an_operator_cert_only() {
        let mut rng = SeededRng::new(3);
        let op = SigningKey::generate(&mut rng);
        let node = SigningKey::generate(&mut rng);
        let mesh = MeshId::default();
        let parse = |o: SignedObject| Statement::parse(o, Some(&mesh)).unwrap();
        let vote = mint::suspension_vote(
            &op,
            &mut Chain::new(),
            mesh,
            SuspensionVote {
                subject: node.kid(),
                subject_kind: revoke::OPERATOR,
                reason: 2,
                evidence: vec![],
                note: String::new(),
            },
            mint::hlc(1_000),
        )
        .unwrap();
        assert_eq!(WaitKey::of(&parse(vote)), WaitKey::Voter(op.kid()));
        let req = mint::join_request(&node, &mesh, &op.kid(), "n", &mut rng);
        let cert = mint::node_cert(
            &op,
            &mut Chain::new(),
            mesh,
            &req,
            "op",
            3,
            (0, 1_000),
            None,
            mint::hlc(1_000),
        )
        .unwrap();
        match Resolves::of(&parse(cert)) {
            Resolves::Some { keys, .. } => {
                assert!(keys.contains(&WaitKey::Operator(op.kid())));
                assert!(!keys.contains(&WaitKey::Voter(op.kid())));
            }
            Resolves::All => panic!("a NodeCert resolves only what names it"),
        }
    }
}
