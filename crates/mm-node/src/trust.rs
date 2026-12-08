//! The node's trust store: the mesh trust set of `mm-admission`, kept on
//! disk and acted on (design §6.7, §6.8, §9.1, §9.2, §9.4; v1.4 rows 23,
//! 27, 28, 33 and 35).
//!
//! [`NodeTrust`] holds the live [`TrustSet`] that the node's
//! [`mm_admission::net::AlliedAuthenticator`] judges every session against,
//! and keeps it in `trust.db` beside the node's store:
//!
//! - every stored object in a local log (`log_epoch`, `seq`, §9.2), which
//!   StateDelta (op 2) serves to peers and a restart reloads. The log is
//!   kept in the order the trust set stored its objects
//!   ([`TrustSet::stored_objects`]), so each object comes after what it
//!   rests on: a peer that pulls it, or this node reloading it, never meets
//!   a root key's Revocation of an operator before the Charter that names
//!   that key (refused outright, not held as pending). A reload replays
//!   the log until a pass stores nothing more, and logs what stays
//!   refused; a superseded PeerRecord's row is deleted;
//! - objects waiting for their signer, with the peer that sent each, so a
//!   revocation that waits is not lost by a restart and the per-peer bound
//!   on waiting revocations still counts after one;
//! - a bookmark per peer;
//! - kit key 9's hold (row 33 (c)). It is not a stored object, so it is
//!   kept on its own: a node restarted from its store still holds back the
//!   nodes its kit named, until a trust sync brings their Revocations.
//!
//! Objects the authenticator stores behind the store's back (a joiner's
//! bundle) are written by [`NodeTrust::sweep`], and by every step that
//! decides from the whole set (the hold's end, the pruner) inside the same
//! lock, so nothing it decides on is lost by a crash.
//!
//! What the node does with the store's answers:
//!
//! - **Keep** (§9.1, row 35): the pruner deletes a stored object of any
//!   class exactly when [`TrustSet::kept_objects`] leaves it out, asking
//!   once per pass.
//! - **Fetch** (row 23, row 27 (c), row 35 (a)): after each trust sync,
//!   after storing a revocation, and again after each link it stores (a
//!   walk names only its first missing link), the node asks its Ready
//!   peers for [`TrustSet::missing_links`] and
//!   [`TrustSet::missing_subjects`] with GetObjects (op 4, unsalted), and
//!   stores the answers as asked for ([`Source::Asked`]).
//! - **Junk** (§9.4, row 35 (f)): per peer node id, the bytes that every
//!   node judges junk alike count against `peer_junk_budget`
//!   ([`PEER_JUNK_BUDGET`] an hour); past it the peer is cut off for
//!   [`CUT_OFF_MS`] and named in [`TrustAlerts::cut_off`].
//! - **Pace** (§7.1, §9.4, row 35 (c)): [`NodeTrust::pace_record`] tells
//!   the node whether it may send a PeerRecord of one origin to one peer
//!   now (`peer_record_pace`).
//! - **Alert**: a link no Ready peer holds is alerted on with
//!   [`TrustSet::missing_link_details`], and so is everything
//!   [`TrustSet::chain_alerts`] lists (row 33 (d)): see [`TrustAlerts`].
//! - **Kit export** (§6.7): kit keys 7 and 9 from
//!   [`JoinKit::fill_revocations`]; key 9 also names what this node still
//!   holds back. An export whose required groups pass key 7's bound fails
//!   with [`mm_admission::Error::KitTooLarge`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use mm_admission::ids::{Kid, NodeId, Oid};
use mm_admission::kit::JoinKit;
use mm_admission::net::{Clock, system_clock};
use mm_admission::object::{Body, MAX_OBJECT_BYTES, ObjectType, SignedObject, Statement};
use mm_admission::trust::{
    ChainAlert, ClockState, Inserted, LinkKind, MissingLink, Source, TrustSet,
};
use mm_net::cbor::Value;
use mm_net::rng::Rng;
use mm_net::rpc::{Request, Response, status};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

/// Operation numbers of mesh-state sync (design §8.5).
pub mod op {
    pub const STATE_DELTA: u64 = 2;
    pub const GET_OBJECTS: u64 = 4;
    pub const PUT_OBJECTS: u64 = 5;
}

/// Mesh-state classes (design §9.1), as StateDelta's bitmask names them.
pub mod class {
    pub const TRUST: u64 = 1;
    pub const DIRECTORY: u64 = 2;
    pub const PEERS: u64 = 4;
    /// Every class this store holds.
    pub const ALL: u64 = TRUST | DIRECTORY | PEERS;
}

/// The class of an object type.
fn class_of(t: ObjectType) -> u64 {
    match t {
        ObjectType::NodeKeys => class::DIRECTORY,
        ObjectType::PeerRecord => class::PEERS,
        _ => class::TRUST,
    }
}

/// Most ids one GetObjects names (each 34 bytes on the wire: a request
/// stays far below the smallest frame).
pub const MAX_GET_IDS: usize = 256;

/// Most GetObjects one round of the link fetch sends one peer: with
/// [`MAX_GET_IDS`] each, up to 4096 oids a peer a round.
pub const MAX_FETCH_ASKS: usize = 16;

/// Most links of one key that [`TrustAlerts::missing_links`] lists: the
/// rest are counted in [`TrustAlerts::missing_link_counts`]. Any key can
/// sign Revocations of itself that name made-up `last_good`s, thousands a
/// peer, so the alert is bounded by key, not by link. A key's links are
/// listed in the turns the fetch asks for them in, one `last_good` of
/// each sender a turn, so a key's honest `last_good` is listed unless 16
/// links of it come first: its walk links, or `last_good`s of senders
/// that come before its own (row 35 (e)); it is still counted, with its
/// key's links if the alert lists the key, else in its voucher groups'
/// [`TrustAlerts::unlisted_keys`] (see [`MAX_ALERT_KEYS_PER_GROUP`]).
pub const MAX_ALERT_LINKS_PER_KEY: usize = 16;

/// Most keys of one voucher group whose links [`TrustAlerts::missing_links`]
/// lists: the rest are counted in [`TrustAlerts::unlisted_keys`]. A thief of
/// an operator key can mint node keys at will, each naming made-up
/// `last_good`s, thousands a peer, but whatever it mints is vouched for by
/// that key alone (design v1.4 row 35 (e)), so the alert is bounded by the
/// keys with standing, not by the keys: at most this many keys, and
/// [`MAX_ALERT_LINKS_PER_KEY`] links of each, a key with standing.
///
/// A group lists its own key first, then its other keys in the group's
/// own turns of the fetch (keys with walk links first, then by id), which
/// nothing outside the group changes. So the minted keys fill only the
/// stolen key's group: they push no key out of another group, and the
/// stolen key's own honest Revocation of itself is listed first of its
/// group's. A key the thief endorses joins the stolen key's group too, and
/// may be listed there as well; it is listed if any of its groups lists it.
///
/// What this does not keep: the stolen key's own honest node keys, which
/// only it vouches for, look like the keys the thief mints, and are listed
/// only if they come among its group's first keys (a thief that mints
/// keys with walk links, or with ids that sort first, pushes them out); an
/// honest group with more keys missing links than this lists its first
/// ones; and the keys that no key with standing vouches for share one
/// group with no key of its own. Those keys are still counted, by group.
pub const MAX_ALERT_KEYS_PER_GROUP: usize = 16;

/// Most keys newly alerted on for missing links that the node logs a line
/// each for when its alert changes; one more line counts the rest.
pub const MAX_ALERT_WARNINGS: usize = 16;

/// Most objects one PutObjects carries.
pub const MAX_PUT_OBJECTS: usize = 64;

/// `peer_junk_budget` (§9.4, §16 node-local, row 35 (f)): the junk bytes
/// one peer may send in an hour.
pub const PEER_JUNK_BUDGET: u64 = 64 * 1024;

/// The window `peer_junk_budget` counts over.
const JUNK_WINDOW_MS: u64 = 3_600_000;

/// How long a peer past its junk budget is refused, as under
/// `refusal_limit` (§8.3).
pub const CUT_OFF_MS: u64 = 600_000;

/// `peer_record_pace` (§7.1, row 35 (c)): PeerRecords of one origin sent
/// to one peer at once before the pace holds.
pub const PEER_RECORD_BURST: u64 = 4;

/// `peer_record_pace` on C and S links: one PeerRecord of an origin per
/// 5 min. On L and W links it is `peer_record_min_interval`.
pub const PEER_RECORD_SLOW_INTERVAL_MS: u64 = 300_000;

/// A (signer, subject) group of Revocations by a key other than a root
/// key: what row 40 (a) paces per peer.
pub type RevocationGroup = (Kid, Kid);

/// A paced group the pace lets go (row 40 (a)): the first of its
/// Revocations just stored, the group, and what goes in its place: the
/// group's Revocations that decide now.
pub type GroupToSend = (Oid, RevocationGroup, Vec<Oid>);

/// Whether a cut-off until `until` holds at `tau`: one that seems to run
/// longer than [`CUT_OFF_MS`] began at a time the clock has since gone back
/// from, and ends.
fn in_cut_off(tau: u64, until: u64) -> bool {
    tau < until && until <= tau.saturating_add(CUT_OFF_MS)
}

/// A pace of `burst` at once, then one per `interval` (a GCRA, kept as the
/// time at which the next is theoretically due).
#[derive(Clone, Copy, Debug, Default)]
struct Pace {
    due: u64,
}

impl Pace {
    /// Takes one at `tau` if the pace allows it.
    fn take(&mut self, tau: u64, interval: u64, burst: u64) -> bool {
        // A clock that moved back leaves `due` at most a full burst ahead.
        self.due = self
            .due
            .min(tau.saturating_add(interval.saturating_mul(burst)));
        let due = self.due.max(tau);
        if due - tau > interval.saturating_mul(burst.saturating_sub(1)) {
            return false;
        }
        self.due = due.saturating_add(interval);
        true
    }
}

/// Per peer: the junk it sent within the hour, the pace of its own
/// PeerRecords, and whether it is cut off.
#[derive(Default)]
struct Junk {
    spent: HashMap<Kid, VecDeque<(u64, u64)>>,
    cut_off: HashMap<Kid, u64>,
    /// The peer's own PeerRecords as it sends them (origin = sender).
    received: HashMap<Kid, Pace>,
    /// PeerRecords this node sends: per (peer, origin).
    sent: HashMap<(Kid, Kid), Pace>,
    /// Revocations by keys other than root keys this node sends: per
    /// (peer, signer, subject) (row 40 (a)).
    revocations_sent: HashMap<(Kid, Kid, Kid), Pace>,
    /// Of those, the open ones (row 40 (d)) this node has sent each peer:
    /// not bounded in number, each goes to a peer once, not at every turn.
    revocations_open_sent: HashMap<(Kid, Kid, Kid), HashSet<Oid>>,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    oid BLOB NOT NULL UNIQUE,
    t INTEGER NOT NULL,
    bytes BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS pending (
    oid BLOB PRIMARY KEY,
    removes_trust INTEGER NOT NULL,
    bytes BLOB NOT NULL,
    sender BLOB
);
CREATE TABLE IF NOT EXISTS pending_senders (
    oid BLOB NOT NULL,
    sender BLOB NOT NULL,
    PRIMARY KEY (oid, sender)
);
CREATE TABLE IF NOT EXISTS bookmarks (
    peer BLOB PRIMARY KEY,
    epoch BLOB NOT NULL,
    seq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS own_revocations (
    oid BLOB PRIMARY KEY,
    signer BLOB NOT NULL UNIQUE,
    bytes BLOB NOT NULL,
    last_good BLOB
);
";

/// Row 40 (e): how many Revocations of operator keys by themselves, one
/// per key, the node keeps aside for its own operator's tools. An honest
/// tool signs one of each key it holds, so this is far more than any
/// operator needs; past it a new one is stored as any other, and not kept
/// aside.
pub const MAX_OWN_REVOCATIONS: usize = 64;

/// Row 40 (e): a Revocation of an operator key by itself that this node's
/// own operator's tool stored through it ([`NodeTrust::insert_own`]), kept
/// aside with the statement it names as `last_good`, whatever the trust
/// set deletes.
#[derive(Clone, Debug)]
struct OwnRevocation {
    signer: Kid,
    rev: SignedObject,
    /// The tool's own statement that `rev` names as `last_good`, once the
    /// node has held it.
    last_good: Option<SignedObject>,
    /// Whether it decided here when last looked at (in memory only: after a
    /// restart, one that decides is handed on once more).
    deciding: bool,
}

/// Who sent a waiting object, as the `pending` table keeps it: NULL for
/// the node itself, an empty blob for a join kit, a peer's node id, and
/// for an object the node asked a peer for, a byte 1 and the peer's id.
fn sender_to_sql(from: Source) -> Option<Vec<u8>> {
    match from {
        Source::Local => None,
        Source::Kit => Some(Vec::new()),
        Source::Peer(p) => Some(p.0.to_vec()),
        Source::Asked(p) => Some([&[1u8][..], &p.0].concat()),
    }
}

/// A later sender of a waiting revocation, as the `pending_senders` table
/// keeps it: as [`sender_to_sql`], but the node itself as a byte 0, which
/// [`sender_from_sql`] reads back as the node itself.
fn also_sender_to_sql(from: Source) -> Vec<u8> {
    sender_to_sql(from).unwrap_or_else(|| vec![0])
}

fn sender_from_sql(b: Option<Vec<u8>>) -> Source {
    match b {
        None => Source::Local,
        Some(b) if b.is_empty() => Source::Kit,
        Some(b) if b.len() == 33 && b[0] == 1 => match <[u8; 32]>::try_from(&b[1..]) {
            Ok(k) => Source::Asked(Kid(k)),
            Err(_) => Source::Local,
        },
        Some(b) => match <[u8; 32]>::try_from(b.as_slice()) {
            Ok(k) => Source::Peer(Kid(k)),
            Err(_) => Source::Local,
        },
    }
}

/// Why the trust store failed.
#[derive(Debug)]
pub enum TrustError {
    Db(rusqlite::Error),
    Admission(mm_admission::Error),
    Io(std::io::Error),
    /// The store on disk belongs to another mesh than the trust set given.
    WrongMesh,
    /// The trust set given has no genesis Charter to found the store on.
    NoGenesis,
}

impl fmt::Display for TrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Db(e) => write!(f, "trust store: {e}"),
            Self::Admission(e) => write!(f, "trust store: {e}"),
            Self::Io(e) => write!(f, "trust store: {e}"),
            Self::WrongMesh => f.write_str("trust store: the store on disk is another mesh's"),
            Self::NoGenesis => f.write_str("trust store: no genesis Charter"),
        }
    }
}

impl std::error::Error for TrustError {}

impl From<rusqlite::Error> for TrustError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Db(e)
    }
}

impl From<mm_admission::Error> for TrustError {
    fn from(e: mm_admission::Error) -> Self {
        Self::Admission(e)
    }
}

/// What the node alerts its operators about (design §6.8 "Chain links",
/// v1.4 rows 23, 26 and 33 (d)). The node logs each new alert at warn
/// level; an operator's tool reads them with
/// [`crate::NodeHandle::trust_alerts`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustAlerts {
    /// Chain links that no Ready peer held when the node last asked, each
    /// with the revoked key, its `last_good` and the statements the gap
    /// leaves undecided: at most [`MAX_ALERT_KEYS_PER_GROUP`] keys of each
    /// voucher group (its own key first, then in the order the links are
    /// asked for), at most [`MAX_ALERT_LINKS_PER_KEY`] links of each key
    /// (its walk links first, then in the order they are asked for),
    /// sorted by `oid`, then key.
    pub missing_links: Vec<MissingLink>,
    /// How many links of each key no Ready peer held when the node last
    /// asked, those `missing_links` leaves out included: each key that
    /// `missing_links` names, once.
    pub missing_link_counts: BTreeMap<Kid, usize>,
    /// The keys with links no Ready peer held that `missing_links` names
    /// none of, by each key with standing that vouches for them (design
    /// v1.4 row 35 (e); `NO_VOUCHER` for the keys nobody with standing
    /// vouches for): how many, and their links. A key with several
    /// vouchers that no group lists is counted under each.
    pub unlisted_keys: BTreeMap<Kid, UnlistedKeys>,
    /// Held statements of a revoked key that no link the node asks for
    /// would settle (a dispute, a walk ending at a link signed by another
    /// key, a `last_good` not held where no fetch is due).
    pub chain_alerts: Vec<ChainAlert>,
    /// Subjects held back under kit key 9: from opening the store (the
    /// kit's names on first start, the stored hold after a restart) until
    /// a complete trust sync brings their Revocations; after each sync,
    /// those its peers did not hold Revocations for either.
    pub withheld: Vec<Kid>,
    /// Peers cut off for sending more than `peer_junk_budget` (§9.4, row
    /// 35 (f)), while their [`CUT_OFF_MS`] lasts.
    pub cut_off: Vec<Kid>,
}

impl TrustAlerts {
    pub fn is_empty(&self) -> bool {
        self.missing_links.is_empty()
            && self.missing_link_counts.is_empty()
            && self.unlisted_keys.is_empty()
            && self.chain_alerts.is_empty()
            && self.withheld.is_empty()
            && self.cut_off.is_empty()
    }
}

/// Keys of one voucher group with links that no Ready peer held, which
/// [`TrustAlerts::missing_links`] leaves out (past
/// [`MAX_ALERT_KEYS_PER_GROUP`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnlistedKeys {
    /// How many keys.
    pub keys: usize,
    /// How many links of theirs.
    pub links: usize,
}

/// The node's trust store. Cheap to clone; every clone is the same store.
#[derive(Clone)]
pub struct NodeTrust {
    shared: Arc<Shared>,
}

struct Shared {
    set: Arc<RwLock<TrustSet>>,
    db: Mutex<Db>,
    epoch: [u8; 8],
    genesis: SignedObject,
    alerts: Mutex<TrustAlerts>,
    dir: PathBuf,
    /// The authenticator's clock, so the node judges its sessions with the
    /// same clock state as the handshake did (§13.3).
    clock: RwLock<Option<Clock>>,
    junk: Mutex<Junk>,
    /// Where the moving half of the link fetch starts in the links past
    /// the first half of a round (row 35 (e)); moves on by that half
    /// each round.
    link_window: AtomicUsize,
}

struct Db {
    conn: Connection,
    /// The oids in the log that the trust set held when they were written
    /// or reloaded, so a sweep for objects stored behind the store's back
    /// (a mode-4 bundle the authenticator absorbed) is cheap. A row the set
    /// does not hold (refused on reload, or waiting again) is left out: the
    /// sweep writes it again, after what it rests on, once the set holds it.
    logged: HashSet<Oid>,
    /// The logged PeerRecord of each node, so the row of one a newer
    /// record supersedes is deleted.
    peer_rows: HashMap<NodeId, Oid>,
    /// Log rows a reload refused outright (`load_rows`): tried again each
    /// time something new is stored.
    refused: Vec<Vec<u8>>,
    /// Objects a sweep inside another step wrote, for the next
    /// [`NodeTrust::sweep`] to hand to the node (to push and act on).
    unannounced: Vec<Oid>,
    /// Row 40 (e): the Revocations of operator keys by themselves that this
    /// node's own operator's tools stored through it, by `oid`, kept aside
    /// (on disk too) whatever the trust set deletes: at most
    /// [`MAX_OWN_REVOCATIONS`], one per key.
    own: BTreeMap<Oid, OwnRevocation>,
}

impl Db {
    fn new(conn: Connection, set: &TrustSet, refused: Vec<Vec<u8>>) -> Result<Self, TrustError> {
        let mut db = Self {
            conn,
            logged: HashSet::new(),
            peer_rows: HashMap::new(),
            refused,
            unannounced: Vec::new(),
            own: BTreeMap::new(),
        };
        db.reindex(set)?;
        db.load_own(set)?;
        Ok(db)
    }

    /// Reads the Revocations kept aside for the node's own tools (row 40
    /// (e)). A row that no longer decodes, whose Revocation is not an
    /// operator key's of itself, or whose `signer` is not the key that
    /// signed it is left out, and deleted; a `last_good` that is not the statement the
    /// Revocation names, signed by that key, is dropped (it is noted again
    /// once the set holds the right one). The rows are only ever written by
    /// [`NodeTrust::insert_own`], so this guards against a damaged or
    /// edited file, not the network.
    fn load_own(&mut self, set: &TrustSet) -> Result<(), TrustError> {
        type Row = (Vec<u8>, Vec<u8>, Vec<u8>, Option<Vec<u8>>);
        let rows: Vec<Row> = {
            let mut q = self
                .conn
                .prepare("SELECT oid, signer, bytes, last_good FROM own_revocations")?;
            q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        let mut bad = Vec::new();
        for (raw, signer, bytes, lg) in rows {
            let (Some(oid), Ok(signer), Ok(rev)) = (
                oid_from(&raw),
                <[u8; 32]>::try_from(signer.as_slice()),
                SignedObject::decode(&bytes, MAX_OBJECT_BYTES),
            ) else {
                tracing::warn!("a Revocation kept aside for the node's tools is unreadable");
                bad.push(raw);
                continue;
            };
            let parsed = (rev.oid() == oid && set.is_own_revocation_kind(&rev))
                .then(|| Statement::parse(rev.clone(), Some(&set.mesh_id())).ok())
                .flatten();
            let Some(Statement {
                header,
                body: Body::Revocation(r),
                ..
            }) = parsed
            else {
                tracing::warn!(%oid, "a row kept aside is no operator key's Revocation of itself");
                bad.push(raw);
                continue;
            };
            if header.signer.0 != signer {
                tracing::warn!(%oid, "a Revocation kept aside names another signer: left out");
                bad.push(raw);
                continue;
            }
            let last_good = lg
                .and_then(|b| SignedObject::decode(&b, MAX_OBJECT_BYTES).ok())
                .filter(|g| {
                    Some(g.oid()) == r.last_good
                        && Statement::parse(g.clone(), Some(&set.mesh_id()))
                            .is_ok_and(|gs| gs.header.signer == header.signer)
                });
            self.own.insert(
                oid,
                OwnRevocation {
                    signer: Kid(signer),
                    rev,
                    last_good,
                    deciding: false,
                },
            );
        }
        // A row left out is deleted, or its `oid` and `signer` would stay
        // taken, and the tool's Revocation could never be kept aside again.
        for raw in bad {
            self.conn
                .execute("DELETE FROM own_revocations WHERE oid = ?1", [raw])?;
        }
        Ok(())
    }

    /// Takes `logged` and `peer_rows` from the log and what `set`, just
    /// built from it, holds. Where the log is out of the set's storage
    /// order (a row the reload took only in a later pass, or unlocked by a
    /// later row), the log is written again from that row on, in storage
    /// order, so peers pulling it meet each object after what it rests on;
    /// and what the set holds that the log does not (a waiting row the
    /// reload unlocked) is written too.
    fn reindex(&mut self, set: &TrustSet) -> Result<(), TrustError> {
        let rows: Vec<Oid> = {
            let mut q = self.conn.prepare("SELECT oid FROM log ORDER BY seq")?;
            q.query_map([], |r| r.get::<_, Vec<u8>>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .iter()
                .filter_map(|b| oid_from(b))
                .filter(|o| set.contains(o))
                .collect()
        };
        self.logged = rows.iter().copied().collect();
        self.peer_rows = set
            .stored_objects()
            .into_iter()
            .filter(|o| o.object_type() == ObjectType::PeerRecord)
            .filter_map(|o| Some((set.get(&o.oid())?.header.signer, o.oid())))
            .collect();
        let order: Vec<Oid> = set
            .stored_objects()
            .into_iter()
            .map(SignedObject::oid)
            .filter(|o| self.logged.contains(o))
            .collect();
        if let Some(i) = rows.iter().zip(&order).position(|(a, b)| a != b) {
            tracing::info!(
                rows = order.len() - i,
                "trust log rewritten in storage order"
            );
            record(self, set, &order[i..])?;
        }
        let swept = sweep_into(self, set)?;
        self.unannounced.extend(swept);
        Ok(())
    }
}

impl fmt::Debug for NodeTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeTrust")
            .field("mesh", &self.shared.genesis.oid())
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn kids_to_bytes(kids: &[Kid]) -> Vec<u8> {
    kids.iter().flat_map(|k| k.0).collect()
}

fn kids_from_bytes(b: &[u8]) -> Vec<Kid> {
    b.chunks_exact(32)
        .map(|c| {
            let mut k = [0u8; 32];
            k.copy_from_slice(c);
            Kid(k)
        })
        .collect()
}

fn oid_from(b: &[u8]) -> Option<Oid> {
    <[u8; 32]>::try_from(b).ok().map(Oid)
}

/// Objects that only remove trust wait for their signer without an age or
/// count limit (§6.6).
fn removes_trust(t: ObjectType) -> bool {
    matches!(t, ObjectType::Revocation | ObjectType::SuspensionVote)
}

/// A stored object that may change which nodes are allied or which links
/// are missing: the node then re-judges its sessions and asks for links.
pub(crate) fn changes_standing(t: ObjectType) -> bool {
    matches!(
        t,
        ObjectType::Revocation
            | ObjectType::SuspensionVote
            | ObjectType::SuspensionLift
            | ObjectType::Charter
    )
}

/// A page of the local log, as StateDelta returns it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delta {
    pub objects: Vec<Vec<u8>>,
    pub upto: ([u8; 8], u64),
    pub more: bool,
}

impl NodeTrust {
    /// Opens the trust store in `data_dir` (`trust.db`).
    ///
    /// On first start the store is founded on `initial` (for a joiner, its
    /// kit's [`JoinKit::trust_set`], with the hold its key 9 sets). Once
    /// founded, the store on disk is what counts: `initial` is only checked
    /// to be the same mesh, and kit key 9's hold is the one kept on disk,
    /// so a restart neither drops a hold nor brings back one a trust sync
    /// ended.
    pub fn open(data_dir: &Path, initial: TrustSet) -> Result<Self, TrustError> {
        std::fs::create_dir_all(data_dir).map_err(TrustError::Io)?;
        let mut conn = Connection::open(data_dir.join("trust.db"))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let _mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        conn.execute_batch("PRAGMA synchronous = FULL;")?;
        conn.execute_batch(SCHEMA)?;
        // A store made before waiting objects kept their sender.
        let has_sender = conn
            .prepare("SELECT 1 FROM pragma_table_info('pending') WHERE name = 'sender'")?
            .exists([])?;
        if !has_sender {
            conn.execute_batch("ALTER TABLE pending ADD COLUMN sender BLOB")?;
        }
        let meta = |conn: &Connection, k: &str| -> rusqlite::Result<Option<Vec<u8>>> {
            conn.query_row("SELECT v FROM meta WHERE k = ?1", [k], |r| r.get(0))
                .optional()
        };
        let mesh = initial.mesh_id();
        let (set, epoch, genesis, refused) =
            match meta(&conn, "genesis")? {
                None => {
                    let genesis = initial
                        .get(&mesh)
                        .map(|s| s.obj.clone())
                        .ok_or(TrustError::NoGenesis)?;
                    let mut epoch = [0u8; 8];
                    Rng::from_entropy().fill(&mut epoch);
                    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    tx.execute(
                    "INSERT INTO meta (k, v) VALUES ('genesis', ?1), ('epoch', ?2), ('hold', ?3)",
                    params![genesis.encode(), epoch.to_vec(), kids_to_bytes(&initial.withheld())],
                )?;
                    // In the order the set stored them, never gossip order: a
                    // reload, or a peer pulling this log, then meets every
                    // object after what it rests on.
                    for o in initial.stored_objects() {
                        tx.execute(
                            "INSERT OR IGNORE INTO log (oid, t, bytes) VALUES (?1, ?2, ?3)",
                            params![o.oid().0.to_vec(), o.object_type().code(), o.encode()],
                        )?;
                    }
                    tx.commit()?;
                    (initial, epoch, genesis, Vec::new())
                }
                Some(g) => {
                    let genesis = SignedObject::decode(&g, MAX_OBJECT_BYTES)?;
                    if genesis.oid() != mesh {
                        return Err(TrustError::WrongMesh);
                    }
                    let epoch: [u8; 8] = meta(&conn, "epoch")?
                        .and_then(|e| e.try_into().ok())
                        .ok_or(TrustError::NoGenesis)?;
                    let hold = kids_from_bytes(&meta(&conn, "hold")?.unwrap_or_default());
                    let mut set = TrustSet::new(genesis.clone())?;
                    let refused = load_rows(&conn, &mut set)?;
                    set.end_withheld();
                    set.hold_withheld(&hold);
                    (set, epoch, genesis, refused)
                }
            };
        let mut set = set;
        let mut db = Db::new(conn, &set, refused)?;
        // Row 40 (e): what was kept aside and decides again, after a
        // restart too.
        restore_own(&mut db, &mut set)?;
        // The hold is alerted from the start, not only after a sync.
        let alerts = TrustAlerts {
            withheld: set.withheld(),
            ..TrustAlerts::default()
        };
        Ok(Self {
            shared: Arc::new(Shared {
                set: Arc::new(RwLock::new(set)),
                db: Mutex::new(db),
                epoch,
                genesis,
                alerts: Mutex::new(alerts),
                dir: data_dir.to_path_buf(),
                clock: RwLock::new(None),
                junk: Mutex::new(Junk::default()),
                link_window: AtomicUsize::new(0),
            }),
        })
    }

    /// Judges sessions ([`Self::not_allied`]) with the clock state of
    /// `clock`: give it the node's `AlliedAuthenticator`'s clock, so a
    /// session is never closed for what the handshake does not enforce
    /// (with an Unsynced clock, certificate validity windows, §13.3).
    /// Without one, the store judges as Synced.
    pub fn set_clock(&self, clock: Clock) {
        *self
            .shared
            .clock
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(clock);
    }

    /// The clock state sessions are judged with.
    pub fn clock_state(&self) -> ClockState {
        self.shared
            .clock
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map_or(ClockState::Synced, |c| c().1)
    }

    /// The live trust set: hand it to the node's
    /// [`mm_admission::net::AlliedAuthenticator`], so sessions are judged
    /// against what this store holds.
    pub fn set(&self) -> Arc<RwLock<TrustSet>> {
        self.shared.set.clone()
    }

    pub fn read(&self) -> RwLockReadGuard<'_, TrustSet> {
        self.shared
            .set
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, TrustSet> {
        self.shared
            .set
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn db(&self) -> MutexGuard<'_, Db> {
        lock(&self.shared.db)
    }

    /// The directory that holds `trust.db`: the node's data directory.
    pub fn data_dir(&self) -> PathBuf {
        self.shared.dir.clone()
    }

    /// This store's `log_epoch` (§9.2).
    pub fn log_epoch(&self) -> [u8; 8] {
        self.shared.epoch
    }

    /// Whether the store holds `oid` as a stored (verified) object.
    pub fn contains(&self, oid: &Oid) -> bool {
        self.read().contains(oid)
    }

    /// The subjects held back under kit key 9.
    pub fn withheld(&self) -> Vec<Kid> {
        self.read().withheld()
    }

    /// What the node alerts operators about now.
    pub fn alerts(&self) -> TrustAlerts {
        let mut a = lock(&self.shared.alerts).clone();
        let tau = self.now().0;
        let mut cut: Vec<Kid> = lock(&self.shared.junk)
            .cut_off
            .iter()
            .filter(|(_, until)| tau < **until)
            .map(|(k, _)| *k)
            .collect();
        cut.sort();
        a.cut_off = cut;
        a
    }

    /// Mesh time and clock state from the authenticator's clock, once set.
    fn clock_now(&self) -> Option<(u64, ClockState)> {
        self.shared
            .clock
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|c| c())
    }

    /// Mesh time and clock state: the authenticator's clock, or the system
    /// clock taken as synchronised.
    fn now(&self) -> (u64, ClockState) {
        self.clock_now().unwrap_or_else(|| system_clock()())
    }

    // ----- junk and pace (§9.4, row 35 (c) and (f)) -----

    /// Counts `bytes` of junk against `peer` at `tau`. Past
    /// [`PEER_JUNK_BUDGET`] within the hour the peer is cut off for
    /// [`CUT_OFF_MS`] and reported; true if this charge cut it off.
    fn charge(&self, peer: Kid, bytes: u64, tau: u64) -> bool {
        if bytes == 0 {
            return false;
        }
        let mut j = lock(&self.shared.junk);
        let spent = j.spent.entry(peer).or_default();
        // Within the hour before `tau`; what a clock that moved back left
        // in the future counts no more.
        spent.retain(|(t, _)| *t <= tau && t.saturating_add(JUNK_WINDOW_MS) > tau);
        spent.push_back((tau, bytes));
        let total: u64 = spent.iter().map(|(_, b)| b).sum();
        if total <= PEER_JUNK_BUDGET {
            return false;
        }
        spent.clear();
        let was = j.cut_off.get(&peer).is_some_and(|u| in_cut_off(tau, *u));
        j.cut_off.insert(peer, tau.saturating_add(CUT_OFF_MS));
        if !was {
            tracing::warn!(%peer, total, "peer past its junk budget: cut off for 10 min");
        }
        !was
    }

    /// Whether `peer` is cut off now for sending more than
    /// `peer_junk_budget` (§9.4): its sessions are closed and refused.
    pub fn cut_off(&self, peer: &Kid) -> bool {
        let tau = self.now().0;
        lock(&self.shared.junk)
            .cut_off
            .get(peer)
            .is_some_and(|until| in_cut_off(tau, *until))
    }

    /// Whether the node may send a PeerRecord of `origin` to `peer` now
    /// (`peer_record_pace`, §7.1): [`PEER_RECORD_BURST`] at once, then one
    /// per `peer_record_min_interval` on L and W links (`slow` false) and
    /// one per [`PEER_RECORD_SLOW_INTERVAL_MS`] on C and S links. Takes
    /// the turn when it does. What it may not send now it sends later, the
    /// newest it holds ([`Self::peer_record_of`]).
    pub fn pace_record(&self, peer: Kid, origin: Kid, slow: bool) -> bool {
        let tau = self.now().0;
        let interval = if slow {
            PEER_RECORD_SLOW_INTERVAL_MS
        } else {
            self.read().params().peer_record_min_interval
        };
        lock(&self.shared.junk)
            .sent
            .entry((peer, origin))
            .or_default()
            .take(tau, interval, PEER_RECORD_BURST)
    }

    /// Which of `records`, PeerRecords just stored with their origins, to
    /// send `peer` now, at [`Self::pace_record`] (§7.1, row 35 (c)). Each
    /// goes as the newest held of its origin, as one stored meanwhile (two
    /// arriving at once) supersedes it; the origins the pace holds back are
    /// returned as owed.
    pub fn records_to_send(
        &self,
        peer: Kid,
        slow: bool,
        records: &[(Oid, Kid)],
    ) -> (Vec<(Oid, Kid)>, Vec<Kid>) {
        let mut send = Vec::new();
        let mut owed = Vec::new();
        for (o, origin) in records {
            if self.pace_record(peer, *origin, slow) {
                send.push((self.peer_record_of(origin).unwrap_or(*o), *origin));
            } else {
                owed.push(*origin);
            }
        }
        (send, owed)
    }

    /// Settles what a peer is owed once `sent` ([`Self::records_to_send`])
    /// went out: what went out clears what was owed of its origin; a record
    /// superseded before it was encoded leaves its origin owed, so the
    /// backlog sends the newest (§7.1, row 35 (c)). `owed` is added.
    pub fn settle_owed(&self, sent: &[(Oid, Kid)], owed: Vec<Kid>, backlog: &mut BTreeSet<Kid>) {
        for (o, origin) in sent {
            if self.contains(o) {
                backlog.remove(origin);
            } else {
                backlog.insert(*origin);
            }
        }
        backlog.extend(owed);
    }

    /// Whether the node may send `peer` now a Revocation that `group.0`, a
    /// key other than a root key, signed of `group.1` (row 40 (a)): at
    /// `peer_record_pace`, [`PEER_RECORD_BURST`] at once, then one per
    /// `peer_record_min_interval` on L and W links (`slow` false) and one
    /// per [`PEER_RECORD_SLOW_INTERVAL_MS`] on C and S links. Takes the
    /// turn when it does. An honest key signs one Revocation of each
    /// subject, so it goes at once, unless a thief of the key has spent the
    /// group's turns toward `peer`: then it goes with the group's next turn,
    /// within one interval and the node's next housekeeping tick.
    pub fn pace_revocation(&self, peer: Kid, group: RevocationGroup, slow: bool) -> bool {
        let tau = self.now().0;
        let interval = if slow {
            PEER_RECORD_SLOW_INTERVAL_MS
        } else {
            self.read().params().peer_record_min_interval
        };
        lock(&self.shared.junk)
            .revocations_sent
            .entry((peer, group.0, group.1))
            .or_default()
            .take(tau, interval, PEER_RECORD_BURST)
    }

    /// Splits `stored` into the Revocations by keys other than root keys,
    /// each with its (signer, subject), which go to each peer at
    /// [`Self::pace_revocation`], and the rest (row 40 (a)).
    pub fn paced_revocations(&self, stored: &[Oid]) -> (Vec<(Oid, RevocationGroup)>, Vec<Oid>) {
        let set = self.read();
        let mut paced = Vec::new();
        let mut rest = Vec::new();
        for o in stored {
            match set.paced_revocation(o) {
                Some(g) => paced.push((*o, g)),
                None => rest.push(*o),
            }
        }
        (paced, rest)
    }

    /// What of `revs`, Revocations just stored with their (signer,
    /// subject), to send `peer` now (row 40 (a)): the pace
    /// ([`Self::pace_revocation`]) is asked once per group; when it allows,
    /// the group goes as the Revocations of it that decide now (row 35
    /// (d)), so what it owed `peer` goes too, and it is no longer owed.
    /// Returns, for each group that goes, its first Revocation in `revs`
    /// with what goes in its place, and the groups held back, owed.
    pub fn revocations_to_send(
        &self,
        peer: Kid,
        slow: bool,
        revs: &[(Oid, RevocationGroup)],
    ) -> (Vec<GroupToSend>, Vec<RevocationGroup>) {
        let mut send = Vec::new();
        let mut owed = Vec::new();
        let mut asked: BTreeSet<RevocationGroup> = BTreeSet::new();
        for (o, group) in revs {
            if !asked.insert(*group) {
                continue;
            }
            if self.pace_revocation(peer, *group, slow) {
                let (each, open) = self.deciding_and_open(*group);
                send.push((*o, *group, self.group_turn(peer, *group, each, open)));
            } else {
                owed.push(*group);
            }
        }
        (send, owed)
    }

    /// Forgets the pace of every (peer, signer, subject) whose turns are
    /// all back, as if it had sent none (row 40 (a)); and, of the open
    /// Revocations sent each peer, those no longer held, and all sent a
    /// peer that `ready` no longer holds, so a new session gets them again.
    pub fn prune_revocation_paces(&self, ready: impl Fn(&Kid) -> bool) {
        let tau = self.now().0;
        let set = self.read();
        let mut junk = lock(&self.shared.junk);
        junk.revocations_sent.retain(|_, p| p.due > tau);
        junk.revocations_open_sent.retain(|(peer, _, _), sent| {
            sent.retain(|o| set.contains(o));
            ready(peer) && !sent.is_empty()
        });
    }

    /// The held Revocations of a paced group that decide (row 35 (d)): what
    /// the node sends a peer it owes the group once the pace allows (row 40
    /// (a)).
    pub fn deciding_revocations(&self, group: RevocationGroup) -> Vec<Oid> {
        self.read().deciding_revocations(&group.0, &group.1)
    }

    /// [`Self::deciding_revocations`], split into those bounded in number
    /// and those open (row 40 (d)).
    pub fn deciding_and_open(&self, group: RevocationGroup) -> (Vec<Oid>, Vec<Oid>) {
        self.read().deciding_and_open(&group.0, &group.1)
    }

    /// What of `group` to send `peer` at a turn the pace gave it (row 40
    /// (a)): `each`, those that decide and are bounded in number, at every
    /// turn, so what the pace held back goes too; and of `open`, which are
    /// not, those not sent to `peer` yet, now marked sent. So a turn
    /// carries at most five Revocations of a group beside what came since
    /// the last, and an honest one that is open goes with the next turn.
    pub fn group_turn(
        &self,
        peer: Kid,
        group: RevocationGroup,
        each: Vec<Oid>,
        open: Vec<Oid>,
    ) -> Vec<Oid> {
        let aside: HashSet<Oid> = self.db().own.keys().copied().collect();
        let mut junk = lock(&self.shared.junk);
        let sent = junk
            .revocations_open_sent
            .entry((peer, group.0, group.1))
            .or_default();
        // What the node's own tools signed goes after the rest of what
        // decides (row 40 (e)): it may decide only beside a thief's
        // Revocation in the same turn, so a peer must take that one first,
        // or it refuses the honest one. The open ones go after it: they cut
        // nothing (row 40 (d)), so it needs none of them, and a thief may
        // sign many, which would hold it back a page each.
        let mut out = each;
        out.sort_by_key(|o| (aside.contains(o), *o));
        let mut fresh: Vec<Oid> = open.into_iter().filter(|o| sent.insert(*o)).collect();
        fresh.sort_by_key(|o| (aside.contains(o), *o));
        out.extend(fresh);
        out
    }

    /// Forgets that `oids`, open Revocations of their groups (row 40 (d)),
    /// went to `peer`: a push that carried them got no answer, so the
    /// group's next turn sends them again ([`Self::group_turn`]). Any
    /// other oid is passed over.
    pub fn unsend_open(&self, peer: Kid, oids: &[(RevocationGroup, Oid)]) {
        let mut junk = lock(&self.shared.junk);
        for (group, o) in oids {
            if let Some(sent) = junk
                .revocations_open_sent
                .get_mut(&(peer, group.0, group.1))
            {
                sent.remove(o);
            }
        }
    }

    /// The (signer, subject) of held Revocation `oid` when the node paces
    /// it toward each peer (row 40 (a)): see [`Self::paced_revocations`].
    pub fn paced_revocation(&self, oid: &Oid) -> Option<RevocationGroup> {
        self.read().paced_revocation(oid)
    }

    /// The signer of a stored object.
    pub fn signer_of(&self, oid: &Oid) -> Option<Kid> {
        self.read().get(oid).map(|s| s.header.signer)
    }

    /// The oid of the PeerRecord held for `node`, the newest.
    pub fn peer_record_of(&self, node: &NodeId) -> Option<Oid> {
        self.read().peer_record_oid(node)
    }

    /// Charges what one insert from `from` found as junk (§9.4): a
    /// refusal on content alone, the dropped objects the set reports,
    /// and the peer's own PeerRecords beyond `peer_record_pace`. Counted on
    /// the most lenient pace, one per `peer_record_min_interval`, as the
    /// sender may class the link otherwise than this node does.
    fn count_junk(
        &self,
        set: &mut TrustSet,
        obj: &SignedObject,
        from: Source,
        result: &Result<Inserted, mm_admission::Error>,
        tau: u64,
    ) {
        let mut charges: Vec<(Kid, u64)> = set.take_junk();
        if let Some(peer) = from.peer() {
            let len = obj.encode().len() as u64;
            match result {
                Err(e) if e.counts_as_junk() => charges.push((peer, len)),
                // A duplicate or a stale record reads what this node
                // holds: it never counts.
                Err(_) | Ok(Inserted::Duplicate | Inserted::Stale | Inserted::Pending) => {}
                Ok(Inserted::Stored { .. }) => {
                    if obj.object_type() == ObjectType::PeerRecord
                        && Statement::parse(obj.clone(), Some(&set.mesh_id()))
                            .is_ok_and(|s| s.header.signer == peer)
                    {
                        let interval = set.params().peer_record_min_interval;
                        let ok = lock(&self.shared.junk)
                            .received
                            .entry(peer)
                            .or_default()
                            .take(tau, interval, PEER_RECORD_BURST);
                        if !ok {
                            charges.push((peer, len));
                        }
                    }
                }
            }
        }
        for (peer, bytes) in charges {
            self.charge(peer, bytes, tau);
        }
    }

    /// Fills kit keys 7 and 9 for `kit` from this store (§6.7, design v1.4
    /// row 33 (c)): key 7 by [`JoinKit::fill_revocations`], within its
    /// bound, and key 9 naming the groups left out and every subject this
    /// node itself still holds back, so the joiner holds them back too.
    /// Fails with [`mm_admission::Error::KitTooLarge`], naming the subject,
    /// when the groups the kit's own provenance relies on pass the bound
    /// alone: the operator asks the root to revoke that key, which shrinks
    /// its group to the root's own.
    pub fn export_kit(&self, kit: &mut JoinKit) -> Result<(), mm_admission::Error> {
        kit.fill_revocations(&self.read())
    }

    /// Stores one of the node's own objects (its operator's tools), as
    /// [`Self::insert_from`] with [`Source::Local`].
    pub fn insert(&self, obj: SignedObject) -> Result<Vec<Oid>, TrustError> {
        self.insert_from(obj, Source::Local)
    }

    /// Stores one of the node's own objects as [`Self::insert`], and, when
    /// it is a Revocation of an operator key by itself that the set now
    /// holds, keeps it aside for good (row 40 (e)), with the statement it
    /// names as `last_good`: the node's own operator's tool signed it, and
    /// a thief's Revocations of the key can make every node delete it
    /// (row 40 (c)), this one too. Kept aside, it is stored again, and
    /// sent again to every Ready peer, whenever it would decide again
    /// ([`TrustSet::would_decide_again`]). Only this call keeps one aside:
    /// what a peer sends, and what a restart reloads from the log, never
    /// is. One per key, at most [`MAX_OWN_REVOCATIONS`]: an honest tool
    /// signs one Revocation of its key; a second of the same key is stored
    /// as any other, and not kept aside.
    pub fn insert_own(&self, obj: SignedObject) -> Result<Vec<Oid>, TrustError> {
        let r = self.insert(obj.clone());
        let oid = obj.oid();
        let set = self.read();
        // Stored now (so its signature verified), or held: a peer's
        // Revocation may have swept it out again in between, and a failed
        // write leaves it held but not on disk.
        let stored_now = r.as_ref().is_ok_and(|v| v.contains(&oid));
        if !(stored_now || set.contains(&oid)) || !set.is_own_revocation_kind(&obj) {
            return r;
        }
        let stored = match r {
            Ok(v) => v,
            Err(e) => {
                drop(set);
                return Err(e);
            }
        };
        let Ok(s) = Statement::parse(obj.clone(), Some(&set.mesh_id())) else {
            return Ok(stored);
        };
        let signer = s.header.signer;
        let last_good = own_last_good(&set, &s);
        let mut db = self.db();
        if db.own.contains_key(&oid) {
            return Ok(stored);
        }
        if db.own.values().any(|o| o.signer == signer) {
            tracing::warn!(%oid, "a second Revocation of an operator key by itself: not kept aside");
            return Ok(stored);
        }
        if db.own.len() >= MAX_OWN_REVOCATIONS {
            tracing::warn!(%oid, "own Revocations kept aside are at their bound: not kept aside");
            return Ok(stored);
        }
        db.conn.execute(
            "INSERT INTO own_revocations (oid, signer, bytes, last_good) VALUES (?1, ?2, ?3, ?4)",
            params![
                oid.0.to_vec(),
                signer.0.to_vec(),
                obj.encode(),
                last_good.as_ref().map(SignedObject::encode)
            ],
        )?;
        // Whether it decides now: stored as the operator's own it was handed
        // on, deciding or not, so it is handed on again only once it starts
        // to decide.
        let deciding = set.decides_placed(&signer, &signer, &oid);
        db.own.insert(
            oid,
            OwnRevocation {
                signer,
                rev: obj,
                last_good,
                deciding,
            },
        );
        Ok(stored)
    }

    /// Whether objects wait to be handed to the node by [`Self::sweep`]:
    /// an own Revocation stored again or deciding again (row 40 (e)), or
    /// what a sweep inside another step wrote. The node wakes its trust
    /// loop for them.
    pub fn has_unannounced(&self) -> bool {
        !self.db().unannounced.is_empty()
    }

    /// The Revocations kept aside for the node's own tools (row 40 (e)),
    /// in `oid` order.
    pub fn own_revocations(&self) -> Vec<Oid> {
        self.db().own.keys().copied().collect()
    }

    /// The tool's own statement kept aside with the Revocation `oid` as its
    /// `last_good` (row 40 (e)), once the node has held it.
    pub fn own_last_good(&self, oid: &Oid) -> Option<Oid> {
        self.db()
            .own
            .get(oid)
            .and_then(|o| o.last_good.as_ref().map(SignedObject::oid))
    }

    /// Row 40 (e): stores again what was kept aside for the node's own
    /// tools and decides again ([`restore_own`]), and forgets that it went
    /// to any peer as an open one (row 40 (d)), so it goes to each again.
    fn restore_own_with(&self, db: &mut Db, set: &mut TrustSet) -> Result<(), TrustError> {
        let again = restore_own(db, set)?;
        if !again.is_empty() {
            let mut junk = lock(&self.shared.junk);
            for sent in junk.revocations_open_sent.values_mut() {
                for o in &again {
                    sent.remove(o);
                }
            }
        }
        Ok(())
    }

    /// Verifies and stores `obj`, keeping it on disk. Returns the oids
    /// newly stored: the object and the waiting ones it unlocked (and any
    /// log row a reload refused that it makes acceptable). An object that
    /// waits for its signer is kept on disk as waiting, with its sender.
    ///
    /// A [`TrustError::Db`] means the trust set may hold what the disk does
    /// not: a stored object is written by the next sweep, but a waiting one
    /// is not, so the caller must not move a bookmark past it.
    pub fn insert_from(&self, obj: SignedObject, from: Source) -> Result<Vec<Oid>, TrustError> {
        // The intake tests that read τ use the authenticator's clock and its
        // state's tolerance (row 35); with none set, none reads τ.
        let clocked = self.clock_now();
        let tau = clocked.map_or_else(|| self.now().0, |(t, _)| t);
        let mut set = self.write();
        if let Some((t, c)) = clocked {
            set.set_now(t, c);
        }
        let r = set.insert_from(obj.clone(), from);
        self.count_junk(&mut set, &obj, from, &r, tau);
        let r = r?;
        let mut db = self.db();
        match r {
            Inserted::Stored { oid, also, .. } => {
                let mut stored = vec![oid];
                stored.extend(also);
                stored.extend(retry_refused(&mut db, &mut set));
                record(&mut db, &set, &stored)?;
                // Row 35 (d): a Revocation displaced by a better one is
                // deleted, and is not passed on.
                drop_displaced(&mut db, &mut set)?;
                // Row 40 (e): what this one changed may let an own
                // Revocation decide again: a Revocation or a chain link
                // (and what it unlocked).
                if stored.len() > 1
                    || obj.object_type() == ObjectType::Revocation
                    || set.get(&oid).is_some_and(|s| s.header.chain.is_some())
                {
                    self.restore_own_with(&mut db, &mut set)?;
                }
                stored.retain(|o| set.contains(o));
                Ok(stored)
            }
            Inserted::Pending => {
                let removes = removes_trust(obj.object_type());
                // A waiting revocation's later senders (row 35 (e)), each
                // once, so a restart takes the same turns by sender.
                let senders = set.waiting_senders(&obj.oid());
                if senders.len() > 1 && senders[1..].contains(&from) {
                    db.conn.execute(
                        "INSERT OR IGNORE INTO pending_senders (oid, sender) VALUES (?1, ?2)",
                        params![obj.oid().0.to_vec(), also_sender_to_sql(from)],
                    )?;
                }
                // The first sender is the one the set counts (a second
                // copy of a waiting object adds nothing), so the row keeps
                // the first too.
                db.conn.execute(
                    "INSERT OR IGNORE INTO pending (oid, removes_trust, bytes, sender)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        obj.oid().0.to_vec(),
                        removes,
                        obj.encode(),
                        sender_to_sql(from)
                    ],
                )?;
                if !removes {
                    // The set drops its own per sender (row 35 (f)): the
                    // rows follow it.
                    let rows: Vec<Vec<u8>> = {
                        let mut q = db
                            .conn
                            .prepare_cached("SELECT oid FROM pending WHERE removes_trust = 0")?;
                        q.query_map([], |r| r.get(0))?
                            .collect::<rusqlite::Result<_>>()?
                    };
                    let waiting = set.pending_oids();
                    for o in rows {
                        if !oid_from(&o).is_some_and(|o| waiting.contains(&o)) {
                            db.conn.execute("DELETE FROM pending WHERE oid = ?1", [o])?;
                        }
                    }
                }
                Ok(Vec::new())
            }
            Inserted::Duplicate | Inserted::Stale => Ok(Vec::new()),
        }
    }

    /// As [`Self::insert_from`], from wire bytes (size limit first). Bytes
    /// that do not decode count against the peer that sent them (§9.4).
    pub fn insert_bytes(&self, bytes: &[u8], from: Source) -> Result<Vec<Oid>, TrustError> {
        let obj = match SignedObject::decode(bytes, MAX_OBJECT_BYTES) {
            Ok(o) => o,
            Err(e) => {
                if let Some(peer) = from.peer()
                    && e.counts_as_junk()
                {
                    self.charge(peer, bytes.len() as u64, self.now().0);
                }
                return Err(e.into());
            }
        };
        self.insert_from(obj, from)
    }

    /// Writes to disk every object the trust set holds that the log does
    /// not: those stored behind this store's back, as when the
    /// authenticator absorbs a joiner's bundle before it accepts (§6.7 step
    /// 5). Returns their oids, with those that a sweep inside another step
    /// (the hold's end, the pruner) wrote since the last call, so the node
    /// pushes and acts on each once. What it writes may let a Revocation
    /// kept aside for the node's own tools decide again (row 40 (e)), so it
    /// looks at those then, as [`Self::insert`] does.
    pub fn sweep(&self) -> Result<Vec<Oid>, TrustError> {
        let mut set = self.write();
        let mut db = self.db();
        let mut new = sweep_into(&mut db, &set)?;
        if !new.is_empty() {
            self.restore_own_with(&mut db, &mut set)?;
        }
        let mut out = std::mem::take(&mut db.unannounced);
        out.append(&mut new);
        Ok(out)
    }

    /// The type of a stored object.
    pub fn object_type(&self, oid: &Oid) -> Option<ObjectType> {
        self.read().get(oid).map(|s| s.obj.object_type())
    }

    /// The encodings of stored objects, for pushing to peers.
    pub fn encoded(&self, oids: &[Oid]) -> Vec<Vec<u8>> {
        let set = self.read();
        oids.iter()
            .filter_map(|o| set.get(o))
            .map(|s| s.obj.encode())
            .collect()
    }

    /// [`Self::encoded`], each beside its oid, so a send knows what each
    /// page carried.
    pub fn encoded_with_oids(&self, oids: &[Oid]) -> Vec<(Oid, Vec<u8>)> {
        let set = self.read();
        oids.iter()
            .filter_map(|o| set.get(o).map(|s| (*o, s.obj.encode())))
            .collect()
    }

    // ----- the local log (§9.2) -----

    /// StateDelta (op 2): stored objects of `classes` after `since` in log
    /// order, up to about `max_bytes` (at least one object). A `since`
    /// with another `log_epoch` means from the start. A row the trust set
    /// does not hold (refused on reload, or waiting again) is not served.
    pub fn delta(&self, since: Option<([u8; 8], u64)>, classes: u64, max_bytes: usize) -> Delta {
        let epoch = self.shared.epoch;
        let mut after = match since {
            Some((e, s)) if e == epoch => s,
            _ => 0,
        };
        let set = self.read();
        let db = self.db();
        let mut objects = Vec::new();
        let mut bytes = 0usize;
        loop {
            let rows: Vec<(u64, Vec<u8>, u16, Vec<u8>)> = db
                .conn
                .prepare_cached(
                    "SELECT seq, oid, t, bytes FROM log WHERE seq > ?1 ORDER BY seq LIMIT 128",
                )
                .and_then(|mut q| {
                    q.query_map([after as i64], |r| {
                        Ok((r.get::<_, i64>(0)? as u64, r.get(1)?, r.get(2)?, r.get(3)?))
                    })?
                    .collect()
                })
                .unwrap_or_default();
            if rows.is_empty() {
                return Delta {
                    objects,
                    upto: (epoch, after),
                    more: false,
                };
            }
            for (seq, oid, t, b) in rows {
                let wanted = ObjectType::from_code(u64::from(t))
                    .map(|t| class_of(t) & classes != 0)
                    .unwrap_or(false)
                    && oid_from(&oid).is_some_and(|o| set.contains(&o));
                if wanted {
                    if !objects.is_empty() && bytes + b.len() > max_bytes {
                        return Delta {
                            objects,
                            upto: (epoch, after),
                            more: true,
                        };
                    }
                    bytes += b.len();
                    objects.push(b);
                }
                after = seq;
            }
        }
    }

    /// The bookmark kept for `peer`'s log.
    pub fn bookmark(&self, peer: &Kid) -> Option<([u8; 8], u64)> {
        let db = self.db();
        db.conn
            .query_row(
                "SELECT epoch, seq FROM bookmarks WHERE peer = ?1",
                [peer.0.to_vec()],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()
            .ok()
            .flatten()
            .and_then(|(e, s)| Some((<[u8; 8]>::try_from(e).ok()?, s as u64)))
    }

    pub fn set_bookmark(&self, peer: &Kid, at: ([u8; 8], u64)) -> Result<(), TrustError> {
        self.db().conn.execute(
            "INSERT INTO bookmarks (peer, epoch, seq) VALUES (?1, ?2, ?3)
             ON CONFLICT (peer) DO UPDATE SET epoch = excluded.epoch, seq = excluded.seq",
            params![peer.0.to_vec(), at.0.to_vec(), at.1 as i64],
        )?;
        Ok(())
    }

    /// GetObjects (op 4, unsalted): the stored objects named, in the order
    /// asked, up to about `max_bytes` (at least one).
    pub fn get_objects(&self, ids: &[Oid], max_bytes: usize) -> Vec<Vec<u8>> {
        let set = self.read();
        let mut out = Vec::new();
        let mut bytes = 0usize;
        for id in ids {
            let Some(s) = set.get(id) else { continue };
            let b = s.obj.encode();
            if !out.is_empty() && bytes + b.len() > max_bytes {
                break;
            }
            bytes += b.len();
            out.push(b);
        }
        out
    }

    // ----- kit key 9 (row 33 (c)) -----

    /// After a complete trust sync that served `served` (every object the
    /// peer's StateDelta pages carried, newly stored or already held): ends
    /// kit key 9's hold for every subject of a Revocation among them that
    /// the store holds, and keeps it, on disk too, for the rest. Only a
    /// Revocation counts, and only one the sync itself served: a
    /// suspension vote alone revokes nothing, and a Revocation the node
    /// held before says nothing about whether this peer holds the group
    /// the kit left out. A sync with a peer that does not hold them
    /// (another joiner) ends nothing. True if the hold changed.
    ///
    /// Everything the set holds is written to disk first, under the same
    /// lock: the hold's end must never reach the disk ahead of a
    /// certificate that resolved one of those Revocations.
    pub fn end_hold_after_sync(&self, served: &[Oid]) -> Result<bool, TrustError> {
        let mut set = self.write();
        let held = set.withheld();
        if held.is_empty() {
            return Ok(false);
        }
        let mut db = self.db();
        let swept = sweep_into(&mut db, &set)?;
        let swept_any = !swept.is_empty();
        db.unannounced.extend(swept);
        let brought: HashSet<Kid> = served
            .iter()
            .filter_map(|o| match set.get(o).map(|s| &s.body) {
                Some(Body::Revocation(r)) => Some(r.subject),
                _ => None,
            })
            .collect();
        let remaining: Vec<Kid> = held
            .iter()
            .copied()
            .filter(|k| !brought.contains(k))
            .collect();
        {
            let mut a = lock(&self.shared.alerts);
            a.withheld = remaining.clone();
        }
        let ended = remaining.len() < held.len();
        if ended {
            db.conn.execute(
                "UPDATE meta SET v = ?1 WHERE k = 'hold'",
                [kids_to_bytes(&remaining)],
            )?;
            set.end_withheld();
            set.hold_withheld(&remaining);
        }
        // Row 40 (e): what it wrote may let one kept aside decide again;
        // the next sweep finds nothing new to write, so it would not look.
        if swept_any {
            self.restore_own_with(&mut db, &mut set)?;
        }
        Ok(ended)
    }

    // ----- the §9.1 pruner -----

    /// Deletes every stored object, of every class, that
    /// [`TrustSet::kept_objects`] does not keep at mesh time `tau_ms`,
    /// asking it once (§9.1, row 35): trust statements as
    /// [`TrustSet::kept_links`] says, NodeKeys and PeerRecords by their own
    /// rows. Returns how many were deleted.
    pub fn prune(&self, tau_ms: u64) -> Result<usize, TrustError> {
        let mut set = self.write();
        let mut db = self.db();
        // Under the same lock: what the authenticator stored a moment ago
        // must be on disk before the set is rebuilt from the disk.
        let swept = sweep_into(&mut db, &set)?;
        let swept_any = !swept.is_empty();
        db.unannounced.extend(swept);
        let kept: HashSet<Oid> = set.kept_objects(tau_ms).into_iter().collect();
        let genesis = self.shared.genesis.oid();
        let drop: Vec<Oid> = set
            .objects()
            .into_iter()
            .map(SignedObject::oid)
            .filter(|o| *o != genesis && !kept.contains(o))
            .collect();
        if drop.is_empty() {
            // Row 40 (e): what it swept in may let one kept aside decide.
            if swept_any {
                self.restore_own_with(&mut db, &mut set)?;
            }
            return Ok(0);
        }
        {
            let tx = db
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            for o in &drop {
                tx.execute("DELETE FROM log WHERE oid = ?1", [o.0.to_vec()])?;
            }
            tx.commit()?;
        }
        // The trust set has no removal: build it again from what is kept,
        // as a restart does, with the waiting objects (and their senders)
        // and the same hold.
        let mut fresh = TrustSet::new(self.shared.genesis.clone())?;
        db.refused = load_rows(&db.conn, &mut fresh)?;
        fresh.end_withheld();
        fresh.hold_withheld(&set.withheld());
        // What each peer sent that the store does not keep (row 35 (f)).
        fresh.carry_peer_notes(&mut set);
        *set = fresh;
        db.reindex(&set)?;
        self.restore_own_with(&mut db, &mut set)?;
        Ok(drop.len())
    }

    // ----- chain links (rows 23, 27 (c), 33 (d)) -----

    /// Asks `peers` for the missing chain links at `tau_ms`, and the
    /// NodeCerts that stored Endorsements name (row 35 (a)), again after
    /// each round that stored one (a walk names only its first missing
    /// link), until none is missing or a round brings nothing new. Only
    /// objects asked for are stored, as asked for ([`Source::Asked`]). A
    /// link that no peer holds is kept as an alert, with its evidence.
    /// Returns the oids stored.
    ///
    /// `get` asks one peer with GetObjects; `None` when it could not.
    pub async fn fetch_missing_links<P, F, Fut>(
        &self,
        tau_ms: u64,
        peers: &[(Kid, P)],
        get: F,
    ) -> Vec<Oid>
    where
        F: Fn(&P, Vec<Oid>) -> Fut,
        Fut: Future<Output = Option<Vec<Vec<u8>>>>,
    {
        let mut stored = Vec::new();
        // What each peer answered an ask for in this fetch: no peer that
        // answers is asked for an object twice in one fetch (an answer cut
        // short by its page's bytes answers only up to its last object, so
        // a slow link's honest pages are all fetched), so made-up
        // `last_good`s that no peer holds cost one ask each a peer however
        // many rounds a fetch takes, and a later round asks for what is
        // new or not asked yet. An ask that got no answer (a timeout on a
        // slow or broken link) is asked again next round, as before. The
        // next fetch asks afresh, so a link that reaches a peer late is
        // still fetched.
        let mut asked: Vec<HashSet<Oid>> = vec![HashSet::new(); peers.len()];
        // Each round stores at least one new object or stops, so this ends;
        // the bound is only a guard.
        for _ in 0..10_000 {
            let (details, subjects) = {
                let set = self.read();
                (
                    set.missing_link_details(tau_ms),
                    set.missing_subjects(tau_ms),
                )
            };
            // Links first, so Endorsement subjects (which any key with an
            // OperatorCert can name) never crowd them out; then subjects.
            // The links go in turns by the keys with standing that vouch
            // for their keys, one walk link and then one `last_good` of
            // each such key's group a turn, within a group its own key's
            // every other place and the other keys' one key's a turn in
            // between, and a key's `last_good`s in turns by sender (row 35
            // (e)), so no keys that one stolen operator key minted crowd
            // out another group's links or that key's own, no key's
            // another key's, and no sender's another sender's.
            let mut order: Vec<Oid> = MissingLink::fetch_order(&details);
            // Past what a round asks a peer for, half the round goes in
            // order and half to a window over the rest that moves on each
            // round, so every link is asked for within a bounded number
            // of rounds, also one that shares its sender's turns with a
            // thief's thousands (row 35 (e)).
            const ROUND: usize = MAX_GET_IDS * MAX_FETCH_ASKS;
            if order.len() > ROUND {
                let rest = order.split_off(ROUND / 2);
                let at = self
                    .shared
                    .link_window
                    .fetch_add(ROUND / 2, Ordering::Relaxed)
                    % rest.len();
                order.extend_from_slice(&rest[at..]);
                order.extend_from_slice(&rest[..at]);
            }
            let links: BTreeSet<Oid> = order.iter().copied().collect();
            order.extend(subjects.into_iter().filter(|o| !links.contains(o)));
            let mut want: BTreeSet<Oid> = order.iter().copied().collect();
            if want.is_empty() {
                let mut a = lock(&self.shared.alerts);
                a.missing_links.clear();
                a.missing_link_counts.clear();
                a.unlisted_keys.clear();
                break;
            }
            let mut got = false;
            for ((kid, p), asked) in peers.iter().zip(&mut asked) {
                // Each peer is asked for all that is still wanted and that
                // it was not asked for in this fetch, a GetObjects of at
                // most MAX_GET_IDS at a time, up to MAX_FETCH_ASKS of them
                // a round.
                let still: Vec<Oid> = order
                    .iter()
                    .copied()
                    .filter(|o| want.contains(o) && !asked.contains(o))
                    .collect();
                for ask in still.chunks(MAX_GET_IDS).take(MAX_FETCH_ASKS) {
                    let Some(objs) = get(p, ask.to_vec()).await else {
                        break;
                    };
                    // A peer answers in the order asked and stops at its
                    // page's bytes, so what it held past the last object
                    // it gave may be cut off: only the ids up to that
                    // object count as answered, and the rest are asked
                    // again next round. An empty answer answers all.
                    let mut upto = if objs.is_empty() { ask.len() } else { 0 };
                    for b in objs {
                        let Ok(obj) = SignedObject::decode(&b, MAX_OBJECT_BYTES) else {
                            // Counts against the peer that answered (§9.4).
                            let _ = self.insert_bytes(&b, Source::Asked(*kid));
                            continue;
                        };
                        if let Some(i) = ask.iter().position(|o| *o == obj.oid()) {
                            upto = upto.max(i + 1);
                        }
                        if !want.contains(&obj.oid()) {
                            continue;
                        }
                        if let Ok(new) = self.insert_from(obj, Source::Asked(*kid))
                            && !new.is_empty()
                        {
                            got = true;
                            stored.extend(new);
                        }
                    }
                    asked.extend(ask[..upto].iter().copied());
                    want.retain(|o| !self.contains(o));
                }
            }
            if !got {
                // The order the links were asked in, before who sent them
                // and who vouches for their keys is left out: it picks the
                // links an alert lists for each key.
                let rank: HashMap<Oid, usize> = MissingLink::fetch_order(&details)
                    .into_iter()
                    .enumerate()
                    .map(|(i, o)| (o, i))
                    .collect();
                // Who sent a waiting Revocation, and who vouches for a
                // key, is no evidence, and a new sender or endorser raises
                // no new alert: at most, through the order and the groups,
                // it changes which keys and links are listed, a few lines
                // a fetch (a key newly listed is logged as new).
                // `alert_links` groups the keys by their vouchers, then
                // leaves both out.
                let unheld: Vec<MissingLink> = details
                    .into_iter()
                    .filter(|d| want.contains(&d.oid))
                    .collect();
                let AlertList {
                    listed,
                    counts,
                    unlisted,
                    unlisted_keys,
                    unlisted_links,
                } = alert_links(unheld, &rank);
                let mut a = lock(&self.shared.alerts);
                // The keys no group lists, one line for all of them, so a
                // thief's thousands of minted keys cannot fill the log
                // either.
                if a.unlisted_keys != unlisted {
                    if !unlisted.is_empty() {
                        tracing::warn!(
                            groups = unlisted.len(),
                            keys = unlisted_keys,
                            links = unlisted_links,
                            "operator chain links held by no Ready peer, of keys \
                             past the alert's {MAX_ALERT_KEYS_PER_GROUP} a voucher: \
                             see the node's trust alerts"
                        );
                    }
                    a.unlisted_keys = unlisted;
                }
                // Compared and logged in time bounded by the links and the
                // chains they share (thousands of links can share one): one
                // line for each key newly alerted on, up to
                // MAX_ALERT_WARNINGS of them, one for the rest, and one for
                // the keys already alerted on, whose links or evidence may
                // have changed. So a key that names thousands of made-up
                // `last_good`s, or a thief that grows a chain each round,
                // cannot fill the log.
                if a.missing_link_counts != counts
                    || !MissingLink::same_lists(&a.missing_links, &listed)
                {
                    let mut first: HashMap<Kid, &MissingLink> = HashMap::new();
                    let mut undecided: HashMap<Kid, usize> = HashMap::new();
                    for m in &listed {
                        let u = undecided.entry(m.key).or_default();
                        *u = (*u).max(m.undecided.len());
                        let f = first.entry(m.key).or_insert(m);
                        if alert_rank(m, &rank) < alert_rank(f, &rank) {
                            *f = m;
                        }
                    }
                    let fresh: Vec<(&Kid, &usize)> = counts
                        .iter()
                        .filter(|(k, _)| !a.missing_link_counts.contains_key(*k))
                        .collect();
                    for (key, links) in fresh.iter().take(MAX_ALERT_WARNINGS) {
                        let f = first[*key];
                        tracing::warn!(
                            key = %key,
                            links = **links,
                            link = %f.oid,
                            last_good = %f.last_good,
                            undecided = undecided[*key],
                            "operator chain links held by no Ready peer"
                        );
                    }
                    if fresh.len() > MAX_ALERT_WARNINGS {
                        let rest = &fresh[MAX_ALERT_WARNINGS..];
                        tracing::warn!(
                            keys = rest.len(),
                            links = rest.iter().map(|(_, n)| **n).sum::<usize>(),
                            "more keys' operator chain links held by no Ready peer: \
                             see the node's trust alerts"
                        );
                    }
                    let known: Vec<&Kid> = counts
                        .keys()
                        .filter(|k| a.missing_link_counts.contains_key(*k))
                        .collect();
                    if !known.is_empty() {
                        tracing::warn!(
                            keys = known.len(),
                            links = known.iter().map(|k| counts[*k]).sum::<usize>(),
                            undecided = known.iter().map(|k| undecided[*k]).max(),
                            "operator chain links held by no Ready peer, alerted on before; \
                             their links or evidence may have changed"
                        );
                    }
                    a.missing_links = listed;
                    a.missing_link_counts = counts;
                }
                break;
            }
        }
        stored
    }

    /// Takes the trust store's chain alerts at `tau_ms` (row 33 (d)),
    /// logging each new one.
    pub fn refresh_chain_alerts(&self, tau_ms: u64) {
        let now = self.read().chain_alerts(tau_ms);
        let mut a = lock(&self.shared.alerts);
        if a.chain_alerts != now {
            for c in now.iter().filter(|c| !a.chain_alerts.contains(c)) {
                tracing::warn!(
                    key = %c.key,
                    evidence = c.evidence.len(),
                    undecided = c.undecided.len(),
                    "revoked operator key leaves statements undecided"
                );
            }
            a.chain_alerts = now;
        }
    }

    /// Which of `peers` are not allied at `tau_ms`, with the close code
    /// each gets (design §8.6: a revocation or suspension of a Ready peer
    /// closes its session at once). Judged with [`Self::clock_state`], the
    /// authenticator's, so a peer the handshake admits is not closed for
    /// what it does not enforce.
    pub fn not_allied(&self, peers: &[Kid], tau_ms: u64) -> Vec<(Kid, u32)> {
        let clock = self.clock_state();
        let set = self.read();
        let j = set.judge(tau_ms, clock);
        peers
            .iter()
            .filter_map(|p| {
                let st = j.node(p);
                st.refusal_code().map(|c| (*p, c as u32))
            })
            .collect()
    }
}

/// Where `m` comes among its key's links in an alert: walk links first
/// (they break a deciding Revocation's walk), then in the order the links
/// are asked for (`rank`, [`MissingLink::fetch_order`] before the window
/// that moves each round), one `last_good` of each sender a turn, so a
/// thief's thousands push a key's honest `last_good` back by one place
/// for each sender of theirs that comes before its own, as in the fetch.
fn alert_rank(m: &MissingLink, rank: &HashMap<Oid, usize>) -> (LinkKind, usize, Oid) {
    (
        m.kind,
        rank.get(&m.oid).copied().unwrap_or(usize::MAX),
        m.oid,
    )
}

/// What an alert lists of the links that no peer held, from [`alert_links`].
struct AlertList {
    /// The links listed, without who sent them or who vouches for their
    /// keys, which are no evidence.
    listed: Vec<MissingLink>,
    /// How many links each key `listed` names has.
    counts: BTreeMap<Kid, usize>,
    /// The keys `listed` names none of, by voucher group: a key under each
    /// of its groups.
    unlisted: BTreeMap<Kid, UnlistedKeys>,
    /// How many keys `listed` names none of, each once, and their links.
    unlisted_keys: usize,
    unlisted_links: usize,
}

/// What an alert lists of `unheld`, the links that no peer held.
///
/// The keys go in groups by the keys with standing that vouch for them
/// ([`MissingLink::vouchers`]; none counts as the key itself, as in
/// [`MissingLink::fetch_order`]), and each group lists at most
/// [`MAX_ALERT_KEYS_PER_GROUP`] of its keys: its own key first, then the
/// others in the group's own turns of the fetch, keys with walk links
/// first, then by id. That order rests on nothing outside the group, so no
/// key that another group holds, or that another key with standing
/// endorses, moves a group's keys. A key is listed if any of its groups
/// lists it. A thief of an operator key mints keys that only that key
/// vouches for, so however many it mints they add at most that many keys
/// to the alert. Each listed key gets at most [`MAX_ALERT_LINKS_PER_KEY`]
/// links, picked by [`alert_rank`]; the listed links keep `unheld`'s
/// order.
fn alert_links(unheld: Vec<MissingLink>, rank: &HashMap<Oid, usize>) -> AlertList {
    let mut by_key: HashMap<Kid, Vec<usize>> = HashMap::new();
    for (i, m) in unheld.iter().enumerate() {
        by_key.entry(m.key).or_default().push(i);
    }
    // Each key's links in the order an alert picks them.
    for at in by_key.values_mut() {
        at.sort_by_cached_key(|&i| alert_rank(&unheld[i], rank));
    }
    let mut groups: BTreeMap<Kid, Vec<Kid>> = BTreeMap::new();
    for (key, at) in &by_key {
        let vouchers: BTreeSet<Kid> = at
            .iter()
            .flat_map(|&i| {
                let v = &unheld[i].vouchers;
                if v.is_empty() { vec![*key] } else { v.clone() }
            })
            .collect();
        for v in vouchers {
            groups.entry(v).or_default().push(*key);
        }
    }
    // A key's first turn in a group's fetch: walk links before
    // `last_good`s (alert_rank sorts a key's walk links first).
    let kind = |k: &Kid| unheld[by_key[k][0]].kind;
    let mut listed_keys: HashSet<Kid> = HashSet::new();
    for (v, keys) in &mut groups {
        keys.sort_by_key(|k| (k != v, kind(k), *k));
        listed_keys.extend(keys.iter().take(MAX_ALERT_KEYS_PER_GROUP));
    }
    let mut unlisted: BTreeMap<Kid, UnlistedKeys> = BTreeMap::new();
    for (v, keys) in &groups {
        for k in keys.iter().filter(|k| !listed_keys.contains(*k)) {
            let u = unlisted.entry(*v).or_default();
            u.keys += 1;
            u.links += by_key[k].len();
        }
    }
    let (mut unlisted_keys, mut unlisted_links) = (0, 0);
    for (k, at) in &by_key {
        if !listed_keys.contains(k) {
            unlisted_keys += 1;
            unlisted_links += at.len();
        }
    }
    let mut keep = vec![false; unheld.len()];
    let mut counts = BTreeMap::new();
    for key in &listed_keys {
        let at = &by_key[key];
        counts.insert(*key, at.len());
        for &i in at.iter().take(MAX_ALERT_LINKS_PER_KEY) {
            keep[i] = true;
        }
    }
    let listed = unheld
        .into_iter()
        .zip(keep)
        .filter(|(_, k)| *k)
        .map(|(mut m, _)| {
            m.senders.clear();
            m.vouchers.clear();
            m
        })
        .collect();
    AlertList {
        listed,
        counts,
        unlisted,
        unlisted_keys,
        unlisted_links,
    }
}

/// Appends `oids`, which `set` holds, in that order, to the end of the log,
/// and takes them out of the waiting rows. One already in the log (a row a
/// reload refused, or that waited again, and that the set holds now) moves
/// to the end, after what it rests on. A PeerRecord's row replaces the row
/// of the record it supersedes.
fn record(db: &mut Db, set: &TrustSet, oids: &[Oid]) -> Result<(), TrustError> {
    let mut written = Vec::new();
    let mut superseded = Vec::new();
    let mut peer_rows = Vec::new();
    let tx = db
        .conn
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    for oid in oids {
        let Some(s) = set.get(oid) else { continue };
        let t = s.obj.object_type();
        tx.execute("DELETE FROM log WHERE oid = ?1", [oid.0.to_vec()])?;
        tx.execute(
            "INSERT INTO log (oid, t, bytes) VALUES (?1, ?2, ?3)",
            params![oid.0.to_vec(), t.code(), s.obj.encode()],
        )?;
        tx.execute("DELETE FROM pending WHERE oid = ?1", [oid.0.to_vec()])?;
        tx.execute(
            "DELETE FROM pending_senders WHERE oid = ?1",
            [oid.0.to_vec()],
        )?;
        written.push(*oid);
        if t == ObjectType::PeerRecord {
            let node = s.header.signer;
            if let Some(old) = db.peer_rows.get(&node)
                && old != oid
                && !set.contains(old)
            {
                tx.execute("DELETE FROM log WHERE oid = ?1", [old.0.to_vec()])?;
                superseded.push(*old);
            }
            peer_rows.push((node, *oid));
        }
    }
    tx.commit()?;
    db.logged.extend(written);
    for o in &superseded {
        db.logged.remove(o);
    }
    db.peer_rows.extend(peer_rows);
    Ok(())
}

/// Row 40 (e): stores again each Revocation kept aside for the node's own
/// tools that `set` no longer holds but that would decide now
/// ([`TrustSet::would_decide_again`]), with the tool's own statement it
/// names as `last_good` when `set` no longer holds that either, as the tool
/// does. One that `set` still holds but that did not decide (a node's own
/// tools' objects are stored without a sweep, and a sweep may not have
/// come since) and decides now is handed on as well: a peer may have
/// deleted it meanwhile. What it stores is logged, and with what starts to
/// decide, handed to the node through [`NodeTrust::sweep`], which sends
/// each such Revocation to every Ready peer at its group's pace (row 40
/// (a)); each also gets a new row at the log's end, so a peer not Ready
/// now pulls it when it next syncs. Also notes the `last_good` of one held whose `last_good` was not
/// kept aside yet. Returns the Revocations that start to decide.
fn restore_own(db: &mut Db, set: &mut TrustSet) -> Result<Vec<Oid>, TrustError> {
    if db.own.is_empty() {
        return Ok(Vec::new());
    }
    let mut stored = Vec::new();
    let mut again = Vec::new();
    let mut noted = Vec::new();
    let mut now_deciding = Vec::new();
    for (oid, own) in &db.own {
        if set.contains(oid) {
            if own.last_good.is_none()
                && let Some(g) = set.get(oid).and_then(|s| own_last_good(set, s))
            {
                noted.push((*oid, g));
            }
            let decides = set.decides_placed(&own.signer, &own.signer, oid);
            if decides && !own.deciding {
                tracing::info!(%oid, "an own Revocation decides again: sent again");
                again.push(*oid);
            }
            now_deciding.push((*oid, decides));
            continue;
        }
        now_deciding.push((*oid, false));
        if !set.would_decide_again(&own.rev, own.last_good.as_ref()) {
            continue;
        }
        if let Some(g) = &own.last_good
            && !set.contains(&g.oid())
        {
            match set.insert(g.clone()) {
                Ok(Inserted::Stored { oid, also, .. }) => {
                    stored.push(oid);
                    stored.extend(also);
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(oid = %g.oid(), "an own last_good not stored again: {e}");
                    continue;
                }
            }
        }
        // One that waited for that `last_good` (a peer's copy) may be
        // stored by now.
        if set.contains(oid) {
            if set.decides_placed(&own.signer, &own.signer, oid) {
                again.push(*oid);
                now_deciding.push((*oid, true));
            }
            continue;
        }
        match set.insert(own.rev.clone()) {
            Ok(Inserted::Stored { oid, also, .. }) => {
                tracing::info!(%oid, "an own Revocation decides again: stored and sent again");
                stored.push(oid);
                stored.extend(also);
                again.push(oid);
                now_deciding.push((oid, true));
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(%oid, "an own Revocation not stored again: {e}"),
        }
    }
    for (oid, g) in noted {
        db.conn.execute(
            "UPDATE own_revocations SET last_good = ?2 WHERE oid = ?1",
            params![oid.0.to_vec(), g.encode()],
        )?;
        if let Some(o) = db.own.get_mut(&oid) {
            o.last_good = Some(g);
        }
    }
    for (oid, d) in now_deciding {
        if let Some(o) = db.own.get_mut(&oid) {
            o.deciding = d;
        }
    }
    if !stored.is_empty() {
        stored.retain(|o| set.contains(o));
        record(db, set, &stored)?;
        // What storing a `last_good` again unlocked may have swept others.
        drop_displaced(db, set)?;
        stored.retain(|o| set.contains(o));
    }
    // One held all along that starts to decide is written to the log
    // again, at its end: a push reaches only the peers Ready now, and a
    // peer that pulled it before and deleted it since has its bookmark
    // past its old row, so only a new row serves it to every peer that
    // syncs later (after a restart too). What was stored again has one.
    let held: Vec<Oid> = again
        .iter()
        .copied()
        .filter(|o| !stored.contains(o) && set.contains(o))
        .collect();
    if !held.is_empty() {
        record(db, set, &held)?;
    }
    for o in &again {
        if !stored.contains(o) {
            stored.push(*o);
        }
    }
    db.unannounced.extend(stored);
    Ok(again)
}

/// The held statement Revocation `s` names as `last_good`, when the
/// Revocation's own signer signed it: the tool's own statement (row 40
/// (e)).
fn own_last_good(set: &TrustSet, s: &Statement) -> Option<SignedObject> {
    let Body::Revocation(r) = &s.body else {
        return None;
    };
    let g = set.get(&r.last_good?)?;
    (g.header.signer == s.header.signer).then(|| g.obj.clone())
}

/// Deletes from the log the Revocations `set` deleted as displaced (row 35
/// (d)).
fn drop_displaced(db: &mut Db, set: &mut TrustSet) -> Result<(), TrustError> {
    let gone = set.take_displaced();
    if gone.is_empty() {
        return Ok(());
    }
    let tx = db
        .conn
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    for o in &gone {
        tx.execute("DELETE FROM log WHERE oid = ?1", [o.0.to_vec()])?;
    }
    tx.commit()?;
    for o in &gone {
        db.logged.remove(o);
    }
    Ok(())
}

/// Writes what `set` holds and the log does not, in the order the set
/// stored it (see [`NodeTrust::sweep`]). Returns the oids written.
fn sweep_into(db: &mut Db, set: &TrustSet) -> Result<Vec<Oid>, TrustError> {
    drop_stale_waiting(db, set)?;
    let new: Vec<Oid> = set
        .stored_objects()
        .into_iter()
        .map(SignedObject::oid)
        .filter(|o| !db.logged.contains(o))
        .collect();
    if !new.is_empty() {
        record(db, set, &new)?;
    }
    Ok(new)
}

/// Deletes the rows of waiting revocations and votes that the set neither
/// holds as waiting any more nor stores (dropped behind this store's back:
/// a waiting entry that can never verify, one whose `last_good` turned out
/// to be another key's, one refused when its signer came), and their later
/// senders, so a restart or the pruner does not hold them again, charged
/// to every sender (row 35 (f)). Scans only when the rows outnumber what
/// waits.
fn drop_stale_waiting(db: &mut Db, set: &TrustSet) -> Result<(), TrustError> {
    let rows: i64 = db.conn.query_row(
        "SELECT COUNT(*) FROM pending WHERE removes_trust = 1",
        [],
        |r| r.get(0),
    )?;
    if rows as usize > set.waiting_len() {
        let oids: Vec<Vec<u8>> = {
            let mut q = db
                .conn
                .prepare_cached("SELECT oid FROM pending WHERE removes_trust = 1")?;
            q.query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        let waiting = set.pending_oids();
        let tx = db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for o in oids {
            if !oid_from(&o).is_some_and(|o| waiting.contains(&o) || set.contains(&o)) {
                tx.execute("DELETE FROM pending WHERE oid = ?1", [&o])?;
            }
        }
        tx.commit()?;
    }
    db.conn.execute(
        "DELETE FROM pending_senders WHERE oid NOT IN (SELECT oid FROM pending)",
        [],
    )?;
    Ok(())
}

/// Tries again the log rows a reload refused, after something new was
/// stored. Returns the oids newly stored (recorded with it, so they move to
/// the end of the log).
fn retry_refused(db: &mut Db, set: &mut TrustSet) -> Vec<Oid> {
    if db.refused.is_empty() {
        return Vec::new();
    }
    let (stored, refused) = replay(set, std::mem::take(&mut db.refused));
    db.refused = refused;
    stored
}

/// Inserts `rows` into `set` in order, then those refused again and again
/// until a pass stores nothing more. Returns the oids stored and the rows
/// still refused. A row that waits for its signer is not refused: the set
/// holds it as pending and stores it when its signer comes.
fn replay(set: &mut TrustSet, rows: Vec<Vec<u8>>) -> (Vec<Oid>, Vec<Vec<u8>>) {
    let mut stored = Vec::new();
    let mut rest = rows;
    loop {
        let mut progress = false;
        let mut refused = Vec::new();
        for b in rest {
            match set.insert_bytes(&b, Source::Local) {
                Ok(Inserted::Stored { oid, also, .. }) => {
                    stored.push(oid);
                    stored.extend(also);
                    progress = true;
                }
                Ok(_) => {}
                Err(_) => refused.push(b),
            }
        }
        rest = refused;
        if !progress || rest.is_empty() {
            return (stored, rest);
        }
    }
}

/// Rebuilds `set` from the log, then the waiting rows (each with the
/// sender that the per-peer bound counts). The log is replayed in `seq`
/// order, then what was refused again and again until a pass stores
/// nothing more, so a row that came before what it rests on (an older
/// store's log, or a link the pruner dropped and a sync brought back) is
/// not lost: most objects would wait for their signer anyway, but some
/// are refused outright (an operator Revocation by a root key no held
/// Charter names yet). Returns the rows that stay refused, each logged.
fn load_rows(conn: &Connection, set: &mut TrustSet) -> Result<Vec<Vec<u8>>, TrustError> {
    let log: Vec<Vec<u8>> = {
        let mut q = conn.prepare("SELECT bytes FROM log ORDER BY seq")?;
        q.query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    let (_, mut rest) = replay(set, log);
    let waiting: Vec<(Vec<u8>, Option<Vec<u8>>)> = {
        let mut q = conn.prepare("SELECT bytes, sender FROM pending ORDER BY rowid")?;
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    // Then the later senders of waiting revocations (row 35 (e)).
    let also: Vec<(Vec<u8>, Vec<u8>)> = {
        let mut q = conn.prepare(
            "SELECT p.bytes, s.sender FROM pending_senders s JOIN pending p ON p.oid = s.oid
             ORDER BY s.rowid",
        )?;
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    let mut unlocked = false;
    for (b, sender) in waiting
        .into_iter()
        .chain(also.into_iter().map(|(b, s)| (b, Some(s))))
    {
        // What no longer verifies (it should all) is simply not held.
        unlocked |= set
            .insert_bytes(&b, sender_from_sql(sender))
            .is_ok_and(|r| r.is_stored());
    }
    if unlocked && !rest.is_empty() {
        rest = replay(set, rest).1;
    }
    // What a reload drops is no peer's junk now.
    let _ = set.take_junk();
    let _ = set.take_displaced();
    for b in &rest {
        match SignedObject::decode(b, usize::MAX) {
            Ok(o) => tracing::warn!(oid = %o.oid(), "trust log row refused on reload"),
            Err(e) => tracing::warn!("trust log row unreadable on reload: {e}"),
        }
    }
    Ok(rest)
}

// ----- the wire (design §8.5, ops 2, 4 and 5) -----

/// A StateDelta request.
pub fn delta_request(since: Option<([u8; 8], u64)>, classes: u64, max_bytes: usize) -> Request {
    let (e, s) = since.unwrap_or(([0; 8], 0));
    Request::new(
        op::STATE_DELTA,
        Value::map([
            (
                0,
                Value::map([(0, Value::bytes(e.to_vec())), (1, Value::Uint(s))]),
            ),
            (1, Value::Uint(classes)),
            (2, Value::Uint(max_bytes as u64)),
        ]),
    )
}

/// A GetObjects request (unsalted).
pub fn get_request(ids: &[Oid]) -> Request {
    Request::new(
        op::GET_OBJECTS,
        Value::map([
            (
                0,
                Value::Array(ids.iter().map(|o| Value::bytes(o.0.to_vec())).collect()),
            ),
            (1, Value::Bool(false)),
        ]),
    )
}

/// A PutObjects request.
pub fn put_request(objects: &[Vec<u8>]) -> Request {
    Request::new(
        op::PUT_OBJECTS,
        Value::map([(
            0,
            Value::Array(objects.iter().map(|b| Value::bytes(b.clone())).collect()),
        )]),
    )
}

fn objects_of(v: &Value, key: u64) -> Option<Vec<Vec<u8>>> {
    v.get(key)?
        .as_array()?
        .iter()
        .map(|o| o.as_bytes().map(<[u8]>::to_vec))
        .collect()
}

fn position(v: Option<&Value>) -> Option<([u8; 8], u64)> {
    let v = v?;
    let e: [u8; 8] = v.get(0)?.as_bytes()?.try_into().ok()?;
    Some((e, v.get(1)?.as_u64()?))
}

/// A StateDelta response, parsed.
pub fn parse_delta(resp: &Response) -> Option<Delta> {
    let b = &resp.body;
    Some(Delta {
        objects: objects_of(b, 0)?,
        upto: position(b.get(1))?,
        more: b.get(2)?.as_bool()?,
    })
}

/// A GetObjects response, parsed.
pub fn parse_objects(resp: &Response) -> Option<Vec<Vec<u8>>> {
    objects_of(&resp.body, 0)
}

/// What serving one mesh-state request did.
#[derive(Debug)]
pub struct Served {
    pub response: Response,
    /// Objects newly stored (PutObjects).
    pub stored: Vec<Oid>,
}

impl NodeTrust {
    /// Serves StateDelta, GetObjects and PutObjects from `peer`; `None` for
    /// any other operation.
    pub fn serve(&self, peer: Kid, req: &Request, max_bytes: usize) -> Option<Served> {
        let answer = |response| Served {
            response,
            stored: Vec::new(),
        };
        let bad = || answer(Response::error(status::BAD_REQUEST));
        let b = &req.body;
        Some(match req.op {
            op::STATE_DELTA => {
                let Some(classes) = b.get(1).and_then(Value::as_u64) else {
                    return Some(bad());
                };
                let since = position(b.get(0)).filter(|(e, _)| *e != [0; 8]);
                let want = b
                    .get(2)
                    .and_then(Value::as_u64)
                    .map_or(max_bytes, |m| (m as usize).min(max_bytes));
                let d = self.delta(since, classes, want);
                answer(Response::ok(Value::map([
                    (
                        0,
                        Value::Array(d.objects.into_iter().map(Value::bytes).collect()),
                    ),
                    (
                        1,
                        Value::map([
                            (0, Value::bytes(d.upto.0.to_vec())),
                            (1, Value::Uint(d.upto.1)),
                        ]),
                    ),
                    (2, Value::Bool(d.more)),
                ])))
            }
            op::GET_OBJECTS => {
                if b.get(1).and_then(Value::as_bool) != Some(false) {
                    // Salted ids come with set reconciliation (§9.3),
                    // which this node does not run yet.
                    return Some(bad());
                }
                let Some(ids) = b
                    .get(0)
                    .and_then(Value::as_array)
                    .filter(|a| a.len() <= MAX_GET_IDS)
                    .and_then(|a| {
                        a.iter()
                            .map(|v| v.as_bytes().and_then(oid_from))
                            .collect::<Option<Vec<Oid>>>()
                    })
                else {
                    return Some(bad());
                };
                let objs = self.get_objects(&ids, max_bytes);
                answer(Response::ok(Value::map([(
                    0,
                    Value::Array(objs.into_iter().map(Value::bytes).collect()),
                )])))
            }
            op::PUT_OBJECTS => {
                let Some(objs) = objects_of(b, 0).filter(|o| o.len() <= MAX_PUT_OBJECTS) else {
                    return Some(bad());
                };
                let mut stored = Vec::new();
                let results: Vec<Value> = objs
                    .iter()
                    .map(|o| {
                        Value::Uint(match self.insert_bytes(o, Source::Peer(peer)) {
                            Ok(new) if !new.is_empty() => {
                                stored.extend(new);
                                status::OK
                            }
                            Ok(_) => status::DUPLICATE,
                            Err(TrustError::Admission(mm_admission::Error::BadSignature)) => {
                                status::INVALID_SIGNATURE
                            }
                            // Our disk failed, not the object.
                            Err(TrustError::Db(_) | TrustError::Io(_)) => status::INTERNAL,
                            Err(_) => status::INVALID_OBJECT,
                        })
                    })
                    .collect();
                Served {
                    response: Response::ok(Value::map([(0, Value::Array(results))])),
                    stored,
                }
            }
            _ => return None,
        })
    }
}

/// Whether `code` is a mesh-state operation this module serves.
pub fn is_trust_op(code: u64) -> bool {
    matches!(code, op::STATE_DELTA | op::GET_OBJECTS | op::PUT_OBJECTS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mm_admission::trust::{NO_VOUCHER, Sender, Undecided};

    fn id(tag: u8, i: u32) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0] = tag;
        b[28..].copy_from_slice(&i.to_be_bytes());
        b
    }

    /// A `last_good` link of `key`, vouched for by `vouchers`.
    fn last_good(key: Kid, oid: Oid, vouchers: &[Kid]) -> MissingLink {
        MissingLink {
            oid,
            key,
            last_good: oid,
            undecided: Undecided::default(),
            kind: LinkKind::LastGood,
            senders: vec![Sender::Own],
            vouchers: vouchers.to_vec(),
        }
    }

    fn alert(links: Vec<MissingLink>) -> AlertList {
        let rank = MissingLink::fetch_order(&links)
            .into_iter()
            .enumerate()
            .map(|(i, o)| (o, i))
            .collect();
        alert_links(links, &rank)
    }

    /// `n` keys under `t` whose walks break, tagged `tag`: they come first
    /// of `t`'s group.
    fn walks(tag: u8, n: u32, t: Kid) -> impl Iterator<Item = MissingLink> {
        (0..n).map(move |i| MissingLink {
            kind: LinkKind::Walk,
            senders: Vec::new(),
            ..last_good(Kid(id(tag, i)), Oid(id(tag, i)), &[t])
        })
    }

    const MAX: usize = MAX_ALERT_KEYS_PER_GROUP;

    /// A thief of operator key `t` mints 4096 keys, each with one made-up
    /// `last_good` (the last with two) and ids that sort first, and 32
    /// operator keys whose walks break; `t`'s own honest `last_good`, an
    /// honest key's under operator key `o`, and a key's that nobody with
    /// standing vouches for wait too. The alert listed 4132 links; now it
    /// lists `t`'s own key and 15 of the walk keys (walk links first, but
    /// after `t`'s own), the honest key and the unvouched one, and counts
    /// the other 4113 keys under `t`.
    #[test]
    fn minted_keys_add_at_most_a_group_of_keys_to_the_alert() {
        let (t, o) = (Kid(id(0x80, 0)), Kid(id(0x81, 0)));
        let (honest, lone) = (Kid(id(0xf0, 0)), Kid(id(0xf1, 0)));
        let n = 4096u32;
        let mut links: Vec<MissingLink> = (0..n)
            .map(|i| last_good(Kid(id(1, i)), Oid(id(1, i)), &[t]))
            .collect();
        links.push(last_good(Kid(id(1, n - 1)), Oid(id(3, 0)), &[t]));
        links.extend(walks(2, 32, t));
        links.push(last_good(t, Oid(id(0xfe, 1)), &[t]));
        links.push(last_good(honest, Oid(id(0xfe, 2)), &[o]));
        links.push(last_good(lone, Oid(id(0xfe, 3)), &[NO_VOUCHER]));
        let a = alert(links);
        let keys: BTreeSet<Kid> = a.listed.iter().map(|m| m.key).collect();
        assert_eq!(keys.len(), MAX + 2);
        assert_eq!(a.listed.len(), MAX + 2);
        assert_eq!(keys, a.counts.keys().copied().collect());
        for k in [t, honest, lone] {
            assert!(keys.contains(&k), "{k} hidden");
        }
        assert!(
            keys.iter()
                .filter(|k| ![t, honest, lone].contains(k))
                .all(|k| k.0[0] == 2),
            "{keys:?}"
        );
        let left = n as usize + 33 - MAX;
        assert_eq!(
            a.unlisted,
            BTreeMap::from([(
                t,
                UnlistedKeys {
                    keys: left,
                    links: left + 1,
                }
            )])
        );
        assert_eq!((a.unlisted_keys, a.unlisted_links), (left, left + 1));
        assert!(
            a.listed
                .iter()
                .all(|m| m.senders.is_empty() && m.vouchers.is_empty())
        );
    }

    /// A key that the thief also vouches for (it endorsed its NodeCert)
    /// is listed in its honest voucher's group, though the thief's group
    /// lists others; the keys only the thief's group holds, past its
    /// first [`MAX_ALERT_KEYS_PER_GROUP`], are counted there, the listed
    /// key not among them.
    #[test]
    fn a_key_in_two_groups_is_listed_if_either_lists_it() {
        let (t, o) = (Kid(id(0x80, 0)), Kid(id(0x81, 0)));
        let honest = Kid(id(0xf0, 0));
        let mut links: Vec<MissingLink> = (0..64)
            .map(|i| last_good(Kid(id(1, i)), Oid(id(1, i)), &[t]))
            .collect();
        links.extend(walks(2, MAX as u32, t));
        links.push(last_good(honest, Oid(id(0xfe, 2)), &[o, t]));
        let a = alert(links);
        assert!(a.listed.iter().any(|m| m.key == honest));
        assert_eq!(a.counts.len(), MAX + 1);
        assert_eq!(a.unlisted[&t].keys, 64);
        assert_eq!(a.unlisted_keys, 64);
    }

    /// An honest operator `o` with more keys missing links than a group
    /// lists: which of them are listed is the same when a thief of `t`
    /// endorses the last of them and mints keys of its own. Ranked by the
    /// whole fetch order, the endorsed key took a turn in `t`'s group too,
    /// came ahead of `o`'s other keys, and pushed the last listed one out.
    #[test]
    fn a_thief_moves_no_key_of_another_group() {
        let (t, o) = (Kid(id(0x80, 0)), Kid(id(0x81, 0)));
        let honest: Vec<Kid> = (0..MAX as u32 + 4).map(|i| Kid(id(0x40, i))).collect();
        let links = |thief: bool| {
            let mut out: Vec<MissingLink> = honest
                .iter()
                .enumerate()
                .map(|(i, k)| {
                    let last = i + 1 == honest.len();
                    let v: &[Kid] = if thief && last { &[o, t] } else { &[o] };
                    last_good(*k, Oid(id(0x40, i as u32)), v)
                })
                .collect();
            if thief {
                // Ids that sort after the endorsed key's, so it comes
                // first of `t`'s group.
                out.extend((0..64).map(|i| last_good(Kid(id(0x90, i)), Oid(id(0x90, i)), &[t])));
            }
            out
        };
        let first = |a: &AlertList| -> BTreeSet<Kid> {
            a.counts
                .keys()
                .filter(|k| honest[..MAX].contains(k))
                .copied()
                .collect()
        };
        let (before, after) = (alert(links(false)), alert(links(true)));
        assert_eq!(first(&before), honest[..MAX].iter().copied().collect());
        assert_eq!(first(&after), first(&before));
        assert_eq!(before.unlisted[&o].keys, 4);
    }
}
